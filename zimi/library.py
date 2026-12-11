"""Library management for Zimi — auto-update, downloads, catalog, and thumb proxy.

Extracted from server.py to keep the main module focused on core ZIM operations.
All server state (ZIM_DIR, locks, caches) is accessed via ``zimi.server`` to
maintain a single source of truth.
"""

import atexit
import calendar
import collections
import datetime
import glob
import gzip
import hashlib
import ipaddress
import json
import logging
import math
import os
import re
import shutil
import socket
import ssl
import stat
import threading
import time
import xml.etree.ElementTree as ET
import http.client
import urllib.error
import urllib.request
from typing import NamedTuple
from urllib.parse import urlparse, urlencode, quote

import zimi.server as _srv
from zimi import renames as _renames
from zimi.safety import join_inside, loggable

log = logging.getLogger("zimi")

# Identify ourselves to Kiwix (and mirror) operators: real version plus a
# contact URL, so fleet traffic is attributable and they can reach us if a
# release ever misbehaves. Every outbound request Zimi makes uses this.
USER_AGENT = "Zimi/%s (+https://github.com/epheterson/Zimi)" % getattr(
    _srv, "ZIMI_VERSION", "unknown"
)


# Hosts we trust to serve ZIM and .torrent companion URLs. Kiwix runs
# multiple origins (`download.kiwix.org` for direct, `lbo.download.kiwix.org`
# load-balanced, plus the Wikimedia dumps mirror for Wikimedia ZIMs). We
# accept ANY subdomain of `kiwix.org`, plus the Wikimedia kiwix path on
# `dumps.wikimedia.org`. Everything else is rejected so an attacker can't
# inject metadata via a third-party URL.
_TRUSTED_KIWIX_HOST_SUFFIXES = (".kiwix.org",)
_TRUSTED_KIWIX_EXACT_HOSTS = ("kiwix.org",)
_TRUSTED_MIRROR_PREFIXES = ("https://dumps.wikimedia.org/kiwix/",)


def _is_lan_host(host):
    """True if `host` is an IP literal safe to pull a peer ZIM from.

    Peers advertise IP literals via mDNS (unauthenticated multicast), so a
    malicious responder could name any address. We allow only private
    (RFC1918) and loopback IPs and explicitly reject link-local — that blocks
    the cloud-metadata endpoint (169.254.169.254) and any public host, so a
    pill click can't be turned into an SSRF against off-LAN targets. A
    hostname (non-literal) is rejected outright so nothing re-resolves later.

    We also accept the 100.64.0.0/10 CGNAT/overlay range (Tailscale, ZeroTier)
    under the same trust knob as the inbound gate (_is_trusted_net in http.py,
    ZIMI_TRUST_CGNAT): a tailnet peer that Zimi already trusts for
    management must be pullable too, or LAN peer-sharing silently breaks over
    the tailnet. Reusing http's CGNAT_NET + flag (read through the module so
    ZIMI_TRUST_CGNAT / test monkeypatching is honored live, and lazily to avoid
    an import cycle) keeps the outbound pull gate and inbound trust tier
    symmetric. Note this stays stricter than _is_trusted_net, which accepts
    link-local — the SSRF metadata block above must hold on the pull side.
    """
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if ip.is_link_local:
        return False
    if ip.is_private or ip.is_loopback:
        return True
    from zimi import http as _http

    return _http._TRUST_CGNAT and ip in _http.CGNAT_NET


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects. Used wherever following one would be an SSRF
    risk: Kiwix thumbnail fetches and LAN peer pulls. A peer that passed the
    LAN-host check can't 302 us to an off-LAN target after the fact — the
    redirect surfaces as a normal HTTPError the caller treats as a failure."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url, code, "Redirect blocked", headers, fp
        )


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler)


class _KiwixRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow redirects only to trusted Kiwix hosts. Used for thumbnail
    fetches: Kiwix redirects library.kiwix.org → opds.library.kiwix.org, so a
    blanket no-redirect policy breaks every catalog thumbnail. We follow the
    redirect when it stays on *.kiwix.org and block it otherwise, so a
    redirect to an arbitrary/internal host still can't be used for SSRF."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        host = (urlparse(newurl).hostname or "").lower()
        if host == "kiwix.org" or host.endswith(".kiwix.org"):
            return super().redirect_request(req, fp, code, msg, headers, newurl)
        raise urllib.error.HTTPError(
            req.full_url, code, "Redirect blocked (non-Kiwix host)", headers, fp
        )


_KIWIX_REDIRECT_OPENER = urllib.request.build_opener(_KiwixRedirectHandler)


class _PublicOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only to a public address. An import from a URL while
    anyone can manage Zimi: the URL's own host is checked before the request,
    and this keeps a public URL from bouncing the fetch into the operator's
    own network."""

    def __init__(self, guard):
        super().__init__()
        self.guard = guard

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if self.guard.refuses(urlparse(newurl).hostname or ""):
            raise urllib.error.HTTPError(
                req.full_url, code, "Redirect blocked (private address)", headers, fp
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _refuse_private_peer(conn):
    """After connecting: the address actually reached, not the one a name
    resolved to at the check (a name can answer public, then private). A
    tunnel's peer is the proxy, which resolves the name itself."""
    if getattr(conn, "_tunnel_host", None):
        return
    peer = ipaddress.ip_address(conn.sock.getpeername()[0].split("%")[0])
    from zimi import netguard as _ng

    if _ng.is_private_address(peer):
        conn.sock.close()
        raise OSError("connection to a private address refused")


class _PublicHTTPConnection(http.client.HTTPConnection):
    def connect(self):
        super().connect()
        _refuse_private_peer(self)


class _PublicHTTPSConnection(http.client.HTTPSConnection):
    def connect(self):
        super().connect()
        _refuse_private_peer(self)


class _PublicOnlyHTTPHandler(urllib.request.HTTPHandler):
    """urllib's HTTP handler that connects only to public addresses."""

    def http_open(self, req):
        return self.do_open(_PublicHTTPConnection, req)


class _PublicOnlyHTTPSHandler(urllib.request.HTTPSHandler):
    """urllib's HTTPS handler that connects only to public addresses, for
    the first request and every redirect."""

    def https_open(self, req):
        return self.do_open(_PublicHTTPSConnection, req, context=self._context)


def _imports_public_only():
    """Whether an import may reach only public addresses: the web captures'
    rule (manage._create_allows_private), so private ones only when an admin
    allowed them, and never while the password to manage is off."""
    from zimi import manage as _mng

    return not _mng._create_allows_private()


def _is_trusted_kiwix_url(url):
    """Return True if `url` points to a known-good Kiwix-controlled host.

    Requires https — http URLs are rejected even on trusted hosts so a
    network-level attacker can't downgrade and inject metadata.
    """
    if not url:
        return False
    for prefix in _TRUSTED_MIRROR_PREFIXES:
        if url.startswith(prefix):
            return True
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    if parsed.scheme != "https":
        return False
    host = parsed.hostname
    if not host:
        return False
    host = host.lower()
    if host in _TRUSTED_KIWIX_EXACT_HOSTS:
        return True
    return any(host.endswith(suffix) for suffix in _TRUSTED_KIWIX_HOST_SUFFIXES)


# ============================================================================
# Auto-Update
# ============================================================================

# If ZIMI_AUTO_UPDATE env var is set, it's an admin override (UI locked).
# If not set, the UI controls it and settings persist to disk.
_auto_update_env_locked = "ZIMI_AUTO_UPDATE" in os.environ


def _auto_update_config_path():
    """Where auto-update settings persist. A function, not a constant: the data
    dir isn't final at import time (CLI flag, desktop settings), and freezing
    this path is how a repointed data dir used to end up split in two."""
    return os.path.join(_srv.ZIMI_DATA_DIR, "auto_update.json")


def _load_auto_update_config():
    """Load auto-update settings. Env var overrides; otherwise use persisted config."""
    # Look up through _srv so test monkey-patches on server.py propagate
    locked = getattr(_srv, "_auto_update_env_locked", _auto_update_env_locked)
    config_path = _auto_update_config_path()
    if locked:
        enabled = os.environ.get("ZIMI_AUTO_UPDATE", "0") == "1"
        freq = os.environ.get("ZIMI_UPDATE_FREQ", "weekly")
        return enabled, freq
    try:
        with open(config_path, encoding="utf-8") as f:
            cfg = json.loads(f.read())
            return cfg.get("enabled", False), cfg.get("frequency", "weekly")
    except (OSError, json.JSONDecodeError, KeyError):
        return False, "weekly"


def _read_auto_update_file():
    """The persisted auto-update file as a dict ({} when absent or unreadable)."""
    try:
        with open(_auto_update_config_path(), encoding="utf-8") as f:
            cfg = json.loads(f.read())
        return cfg if isinstance(cfg, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


# One writer at a time for the auto-update file: the settings and the skips are
# each a read, merge and write of the same file.
_auto_update_file_lock = threading.Lock()


def _save_auto_update_config(enabled, freq):
    """Persist auto-update settings to disk, keeping the ZIMs it skips."""
    with _auto_update_file_lock:
        cfg = _read_auto_update_file()
        cfg.update(enabled=enabled, frequency=freq)
        _srv._atomic_write_json(_auto_update_config_path(), cfg)


def _load_auto_update_skips():
    """Short names of the ZIMs the auto-updater leaves alone (#34)."""
    names = _read_auto_update_file().get("skip")
    return (
        frozenset(n for n in names if isinstance(n, str))
        if isinstance(names, list)
        else frozenset()
    )


def set_auto_update_skip(name, skip):
    """Leave one ZIM out of (or back in) the auto-updater. A person's Update
    still works on it; only the unattended pass passes it over."""
    with _auto_update_file_lock:
        skips = set(_srv._auto_update_skips)
        skips.add(name) if skip else skips.discard(name)
        cfg = _read_auto_update_file()
        cfg["skip"] = sorted(skips)
        _srv._atomic_write_json(_auto_update_config_path(), cfg)
        _srv._auto_update_skips = frozenset(skips)


_auto_update_enabled, _auto_update_freq = False, "weekly"  # defaults; loaded by _init()
_auto_update_last_check = None
_auto_update_thread = None

_FREQ_SECONDS = {"daily": 86400, "weekly": 604800, "monthly": 2592000}


def _auto_update_loop(initial_delay=0):
    """Background thread that checks for and applies ZIM updates.

    Reads _auto_update_enabled / _auto_update_freq via _srv so that
    manage.py's runtime toggles (which write to server.py's namespace)
    are visible immediately. Without this, the loop would read stale
    values from library.py's own module namespace.
    """
    if initial_delay > 0:
        log.info("Auto-update: first check in %ds", initial_delay)
        for _ in range(initial_delay):
            if not getattr(_srv, "_auto_update_enabled", _auto_update_enabled):
                return
            time.sleep(1)
    log.info(
        "Auto-update enabled: checking every %s",
        getattr(_srv, "_auto_update_freq", _auto_update_freq),
    )
    while getattr(_srv, "_auto_update_enabled", _auto_update_enabled):
        try:
            _srv._auto_update_last_check = time.time()
            updates = _check_updates()
            if updates:
                log.info("Auto-update: %d updates available", len(updates))
                for upd in updates:
                    url = upd.get("download_url")
                    if not url:
                        continue
                    if upd.get("name") in _srv._auto_update_skips:
                        log.info(
                            "Auto-update: skipping %s (opted out)", upd.get("name")
                        )
                        continue
                    # Strip .meta4 suffix to get the actual filename
                    raw_name = url.rsplit("/", 1)[-1] if "/" in url else url
                    if raw_name.endswith(".meta4"):
                        raw_name = raw_name[: -len(".meta4")]
                    filename = raw_name
                    # Skip if already downloading this file
                    with _download_lock:
                        already = any(
                            d["filename"] == filename and not d.get("done")
                            for d in _active_downloads.values()
                        )
                    if already:
                        log.info(
                            "Auto-update: skipping %s (already downloading)", filename
                        )
                        continue
                    # Skip if file already exists on disk (prevents infinite re-download loop)
                    if os.path.exists(os.path.join(_srv.ZIM_DIR, filename)):
                        log.info("Auto-update: skipping %s (already on disk)", filename)
                        continue
                    # StreetZim's builds live on the Internet Archive, a plain
                    # HTTPS fetch of a .zim: the import path, as on first download.
                    if url.startswith("https://archive.org/"):
                        dl_id, err = _start_import(url)
                    else:
                        dl_id, err = _start_download(url)
                    if err:
                        log.warning(
                            "Auto-update download failed for %s: %s",
                            upd.get("name", "?"),
                            err,
                        )
                    else:
                        log.info(
                            "Auto-update started download: %s (id=%s)",
                            upd.get("name", "?"),
                            dl_id,
                        )
            else:
                log.info("Auto-update: all ZIMs up to date")
        except Exception as e:
            log.warning("Auto-update check failed: %s", e)
        # Sleep in 60s chunks so we can exit cleanly; re-read frequency each cycle
        freq = getattr(_srv, "_auto_update_freq", _auto_update_freq)
        interval = _FREQ_SECONDS.get(freq, 604800)
        for _ in range(max(interval // 60, 1)):
            if not getattr(_srv, "_auto_update_enabled", _auto_update_enabled):
                break
            time.sleep(60)


# ============================================================================
# Library Management
# ============================================================================

_active_downloads = (
    {}
)  # {id: {"url": ..., "filename": ..., "pid": ..., "started": ...}}
_download_counter = 0
_download_lock = threading.Lock()

# Concurrent-download cap authority lives in p2p (get_max_active_downloads);
# _max_concurrent() below delegates. Items beyond the cap queue in
# _download_queue, smallest-first.
_download_queue = []  # [dl, ...] sorted: known sizes ascending, unknown sizes last


# ----------------------------------------------------------------------------
# Global download-speed throttle
# ----------------------------------------------------------------------------
# The BT session enforces its own download_rate_limit; HTTP downloads share
# the same global cap (p2p.get_download_limit_kb) via a token bucket held
# across every download thread — so N concurrent HTTP pulls sum to the cap,
# not N × the cap. 0 = unlimited.
class _DownloadThrottle:
    """Shared byte-rate limiter across all HTTP download threads.

    ``consume`` accounts ``nbytes`` against a token bucket refilled at
    ``rate_bps`` bytes/sec and returns how long the caller should sleep to
    stay under the rate. Pure arithmetic (clock injectable) so the pacing
    math is unit-testable without real sleeps. ``rate_bps <= 0`` disables it.
    """

    def __init__(self, clock=time.monotonic):
        self._lock = threading.Lock()
        self._clock = clock
        self._tokens = 0.0
        self._last = None

    def reset(self):
        with self._lock:
            self._tokens = 0.0
            self._last = None

    def consume(self, nbytes, rate_bps):
        if rate_bps <= 0:
            return 0.0
        with self._lock:
            now = self._clock()
            if self._last is None:
                # Start with a full one-second burst so a fresh (or reset)
                # bucket doesn't stall the very first chunk.
                self._last = now
                self._tokens = rate_bps
            # Refill, capping the burst allowance at one second's worth so a
            # long idle can't bank unlimited credit.
            self._tokens += (now - self._last) * rate_bps
            self._last = now
            if self._tokens > rate_bps:
                self._tokens = rate_bps
            self._tokens -= nbytes
            if self._tokens >= 0:
                return 0.0
            return -self._tokens / rate_bps


_download_throttle = _DownloadThrottle()

# The download cap lives in a prefs file; re-reading it per 64 KB chunk is
# needless I/O. Cache it briefly so a live change still lands within ~2s.
_rate_cache = {"ts": 0.0, "bps": 0}
_RATE_CACHE_TTL = 2.0


def _download_rate_bps():
    """Current global download cap in bytes/sec (0 = unlimited), cached ~2s."""
    now = time.monotonic()
    if now - _rate_cache["ts"] > _RATE_CACHE_TTL:
        try:
            from zimi import p2p as _p2p

            _rate_cache["bps"] = max(0, _p2p.get_download_limit_kb()) * 1024
        except Exception:
            _rate_cache["bps"] = 0
        _rate_cache["ts"] = now
    return _rate_cache["bps"]


# ----------------------------------------------------------------------------
# Scheduled downloads — optional night-window queueing
# ----------------------------------------------------------------------------
# When enabled, downloads started OUTSIDE the configured local-time window are
# held in the queue with a "scheduled" marker instead of starting immediately;
# a background watcher promotes them once the window opens. Disabled by default
# (new downloads start right away — the pre-existing behavior). Times are
# minutes-since-local-midnight; a window may span midnight (start > end).
_DEFAULT_WINDOW_START = "01:00"
_DEFAULT_WINDOW_END = "07:00"
# Trickle cap (KB/s) applied to seeding when uploads are restricted to the
# window and we're outside it. A low positive floor, not 0 — 0 means
# "unlimited" everywhere else in the rate plumbing, which would be the opposite
# of a trickle.
_DEFAULT_UPLOAD_TRICKLE_KB = 50
_schedule_watcher_thread = None
# Last (restrict, in_window) tuple pushed to the BT session by the upload
# restrictor, so a 60s tick only touches libtorrent on an actual transition.
_upload_window_applied = None


def _download_schedule_config_path():
    """Where the download window persists. A function, not a constant, for the
    same reason as _auto_update_config_path(): ZIMI_DATA_DIR can move after
    import and every piece of state has to move with it."""
    return os.path.join(_srv.ZIMI_DATA_DIR, "download_schedule.json")


def _parse_hhmm(s):
    """'HH:MM' -> minutes since midnight, or None if malformed."""
    m = re.match(r"^([01]?\d|2[0-3]):([0-5]\d)$", str(s or "").strip())
    if not m:
        return None
    return int(m.group(1)) * 60 + int(m.group(2))


def _fmt_hhmm(minutes):
    """Minutes since midnight -> 'HH:MM'."""
    minutes = int(minutes) % 1440
    return f"{minutes // 60:02d}:{minutes % 60:02d}"


def _in_window(now_min, start_min, end_min):
    """True if now_min falls inside [start, end). Equal bounds = always open
    (a degenerate 24h window). Spans midnight when start > end."""
    if start_min == end_min:
        return True
    if start_min < end_min:
        return start_min <= now_min < end_min
    return now_min >= start_min or now_min < end_min


def _load_download_schedule():
    """Return {'enabled', 'start', 'end'} for the download window.

    ZIMI_DL_WINDOW='HH:MM-HH:MM' locks the window and forces scheduling on;
    otherwise the persisted config (default: disabled, 01:00-07:00)."""
    env_win = os.environ.get("ZIMI_DL_WINDOW", "").strip()
    if env_win and "-" in env_win:
        a, b = env_win.split("-", 1)
        if _parse_hhmm(a) is not None and _parse_hhmm(b) is not None:
            return {
                "enabled": True,
                "start": a.strip(),
                "end": b.strip(),
                "locked": True,
                "upload_restrict": False,
                "upload_trickle_kb": _DEFAULT_UPLOAD_TRICKLE_KB,
            }
    cfg_path = _download_schedule_config_path()
    try:
        with open(cfg_path, encoding="utf-8") as f:
            cfg = json.loads(f.read())
        start = cfg.get("start", _DEFAULT_WINDOW_START)
        end = cfg.get("end", _DEFAULT_WINDOW_END)
        if _parse_hhmm(start) is None:
            start = _DEFAULT_WINDOW_START
        if _parse_hhmm(end) is None:
            end = _DEFAULT_WINDOW_END
        try:
            trickle = max(
                1, int(cfg.get("upload_trickle_kb", _DEFAULT_UPLOAD_TRICKLE_KB))
            )
        except (ValueError, TypeError):
            trickle = _DEFAULT_UPLOAD_TRICKLE_KB
        return {
            "enabled": bool(cfg.get("enabled", False)),
            "start": start,
            "end": end,
            "locked": False,
            "upload_restrict": bool(cfg.get("upload_restrict", False)),
            "upload_trickle_kb": trickle,
        }
    except (OSError, json.JSONDecodeError, ValueError):
        return {
            "enabled": False,
            "start": _DEFAULT_WINDOW_START,
            "end": _DEFAULT_WINDOW_END,
            "locked": False,
            "upload_restrict": False,
            "upload_trickle_kb": _DEFAULT_UPLOAD_TRICKLE_KB,
        }


def _save_download_schedule(
    enabled, start, end, upload_restrict=None, upload_trickle_kb=None
):
    """Persist the download window. Returns False if the config is env-locked
    or the write fails.

    The upload-window fields (restrict seeding to the window + the trickle cap)
    are UI-only — no env lock — and preserved when the caller passes None, so a
    window edit doesn't clobber the seeding policy and vice versa.
    """
    cur = _load_download_schedule()
    if cur.get("locked"):
        return False
    if upload_restrict is None:
        upload_restrict = cur["upload_restrict"]
    if upload_trickle_kb is None:
        upload_trickle_kb = cur["upload_trickle_kb"]
    try:
        trickle = max(1, int(upload_trickle_kb))
    except (ValueError, TypeError):
        trickle = _DEFAULT_UPLOAD_TRICKLE_KB
    cfg_path = _download_schedule_config_path()
    try:
        _srv._atomic_write_json(
            cfg_path,
            {
                "enabled": bool(enabled),
                "start": start,
                "end": end,
                "upload_restrict": bool(upload_restrict),
                "upload_trickle_kb": trickle,
            },
        )
        # A policy change is a transition — push the right cap now instead of
        # waiting up to a full tick for the watcher to notice.
        _apply_upload_window(force=True)
        return True
    except OSError as e:
        log.warning("could not persist download schedule: %s", e)
        return False


def _now_local_minutes():
    lt = time.localtime()
    return lt.tm_hour * 60 + lt.tm_min


def _within_download_window(now_min=None):
    """True when downloads may start NOW. Always True when scheduling is off,
    or when the window is malformed (never trap downloads on bad config)."""
    sched = _load_download_schedule()
    if not sched["enabled"]:
        return True
    start = _parse_hhmm(sched["start"])
    end = _parse_hhmm(sched["end"])
    if start is None or end is None:
        return True
    if now_min is None:
        now_min = _now_local_minutes()
    return _in_window(now_min, start, end)


def _schedule_defers_now():
    """True when a newly-started download should be held for the window
    instead of starting immediately."""
    return _load_download_schedule()["enabled"] and not _within_download_window()


def _in_window_now(sched=None, now_min=None):
    """Raw window membership, IGNORING the ``enabled`` flag.

    The upload restrictor has its own toggle (``upload_restrict``) over the same
    window bounds, so it can't reuse ``_within_download_window`` (which
    short-circuits to True when download-queueing is off). Malformed bounds → in
    window (never throttle on bad config)."""
    sched = sched or _load_download_schedule()
    start = _parse_hhmm(sched["start"])
    end = _parse_hhmm(sched["end"])
    if start is None or end is None:
        return True
    if now_min is None:
        now_min = _now_local_minutes()
    return _in_window(now_min, start, end)


def _apply_upload_window(force=False):
    """Push the correct upload cap to the BT session for the current window.

    When ``upload_restrict`` is on and we're OUTSIDE the window, seeding is
    trickled to ``upload_trickle_kb``; inside the window (or when the option is
    off) the normal up limit is restored. Idempotent — only touches libtorrent
    on a state change, so a 60s tick is free when nothing moved."""
    global _upload_window_applied
    from zimi import p2p as _p2p

    sched = _load_download_schedule()
    restrict = sched["upload_restrict"]
    inside = _in_window_now(sched)
    state = (restrict, inside)
    if not force and state == _upload_window_applied:
        return
    _upload_window_applied = state
    if restrict and not inside:
        _p2p.set_upload_window_cap(sched["upload_trickle_kb"])
    else:
        _p2p.set_upload_window_cap(None)


def _download_schedule_status():
    """Serialize the schedule config for the /manage/download-schedule endpoint."""
    from zimi import p2p as _p2p

    sched = _load_download_schedule()
    return {
        "enabled": sched["enabled"],
        "start": sched["start"],
        "end": sched["end"],
        "locked": sched["locked"],
        "in_window": _within_download_window(),
        # The global download-speed cap lives with the BT down limit — one
        # number governs every transport (see p2p.get_download_limit_kb).
        "download_kb": _p2p.get_download_limit_kb(),
        "download_kb_locked": _p2p.is_bt_down_env_locked(),
        # Upload-window restrictor: throttle seeding to a trickle outside the
        # window. Shares the window bounds above but is independently toggled.
        "upload_restrict": sched["upload_restrict"],
        "upload_trickle_kb": sched["upload_trickle_kb"],
        "upload_kb": _p2p.get_bt_up_limit_kb(),
        "upload_kb_locked": _p2p.is_bt_up_env_locked(),
        # How many downloads run at once, HTTP and BitTorrent alike.
        "max_active_downloads": _p2p.get_max_active_downloads(),
        "max_active_downloads_locked": _p2p.is_max_active_downloads_env_locked(),
        # Whether a download moves off a download mirror that has become slow.
        "move_off_slow_mirrors": _p2p.get_move_off_slow_mirrors(),
        # True right now: uploads are actively trickled (restrict on + outside).
        "upload_throttled": sched["upload_restrict"] and not _in_window_now(sched),
    }


def _download_schedule_tick():
    """One watcher pass: release scheduled downloads once the window is open and
    keep the upload cap in step with the window. Cheap no-op otherwise.
    Extracted so tests can drive it without the loop."""
    if _within_download_window():
        with _download_lock:
            if _download_queue:
                _drain_queue()
    _apply_upload_window()


def _download_schedule_loop(interval=60):
    """Background watcher that opens the gate when the window arrives.

    Ticks every ``interval`` seconds. Laptop-sleep resilient: a missed window
    start just means scheduled downloads begin at the next tick inside the
    window, not that they're lost. Runs for the process lifetime (daemon)."""
    while True:
        try:
            _download_schedule_tick()
        except Exception as e:
            log.debug("download schedule tick failed: %s", e)
        time.sleep(interval)


def start_download_scheduler():
    """Start the singleton schedule watcher thread (idempotent)."""
    global _schedule_watcher_thread
    if _schedule_watcher_thread and _schedule_watcher_thread.is_alive():
        return
    _schedule_watcher_thread = threading.Thread(
        target=_download_schedule_loop, daemon=True, name="download-scheduler"
    )
    _schedule_watcher_thread.start()
    # Set the upload cap to match wherever the window sits right now, so a
    # process that boots outside its window starts throttled without waiting a
    # full tick.
    try:
        _apply_upload_window(force=True)
    except Exception as e:
        log.debug("initial upload-window apply failed: %s", e)


def _max_concurrent():
    """Concurrent-download cap. Authority lives in p2p (legacy
    ZIMI_MAX_CONCURRENT_DOWNLOADS > ZIMI_BT active= > persisted UI pref >
    default) so the BitTorrent settings card and this download queue read one
    number. Invalid/zero values clamp to a safe minimum there."""
    from zimi import p2p as _p2p

    return _p2p.get_max_active_downloads()


def drain_download_queue():
    """Promote queued downloads into freshly-available slots — e.g. right
    after the concurrency cap is raised in the UI, when nothing else would
    trigger a drain until a download finishes. Safe to call any time."""
    with _download_lock:
        _drain_queue()


def _active_count():
    """Number of in-flight downloads (not done). Hold _download_lock when calling."""
    return sum(1 for d in _active_downloads.values() if not d.get("done"))


# Filenames of pending downloads a restart is resuming paused, for
# _enqueue_or_start to start paused. Guarded by _download_lock.
_resuming_paused = set()


def _launch_download(dl):
    """Move dl into an active slot and spawn its thread. Hold _download_lock."""
    dl.pop("scheduled", None)
    _active_downloads[dl["id"]] = dl
    threading.Thread(target=_download_thread, args=(dl,), daemon=True).start()


def _insert_into_queue(dl):
    """Insert dl into the queue, known sizes ascending, unknown sizes last.
    Hold _download_lock."""
    sz = dl.get("size_bytes")
    pos = len(_download_queue)
    if sz is not None:
        for i, q in enumerate(_download_queue):
            qsz = q.get("size_bytes")
            if qsz is None or sz < qsz:
                pos = i
                break
    _download_queue.insert(pos, dl)


def _enqueue_or_start(dl):
    """Either start the download immediately or place it in the queue.

    Returns True if queued, False if started. Caller must hold _download_lock.
    A download a restart resumes paused (`_resuming_paused`) starts paused, and
    asks for nothing until it is resumed.
    When download scheduling is on and we're outside the window, the download
    is queued as ``scheduled`` regardless of free slots — the watcher (or the
    window opening) releases it later.
    """
    if dl.get("filename") in _resuming_paused:
        dl["paused"] = True
        dl["_paused_at_start"] = True
        # Its row shows the partial it goes on from, though nothing has
        # been asked of anyone yet.
        try:
            dl["downloaded_bytes"] = os.path.getsize(dl["dest"] + ".tmp")
        except OSError:
            pass  # no partial yet
    if _schedule_defers_now():
        dl["scheduled"] = True
        _insert_into_queue(dl)
        _persist_pending_downloads()
        return True
    if _active_count() < _max_concurrent():
        _launch_download(dl)
        _persist_pending_downloads()
        return False
    _insert_into_queue(dl)
    _persist_pending_downloads()
    return True


def _drain_queue():
    """Promote eligible queued downloads into active slots while there's room.

    Caller must hold _download_lock. Items marked ``scheduled`` stay put while
    we're outside the download window; everything else promotes as before.
    """
    in_window = _within_download_window()
    i = 0
    while _active_count() < _max_concurrent() and i < len(_download_queue):
        dl = _download_queue[i]
        if dl.get("scheduled") and not in_window:
            i += 1
            continue
        _download_queue.pop(i)
        _launch_download(dl)


# Refuse downloads that would obviously fill the disk: the expected size
# plus a safety floor must fit in free space. The floor is shared with
# the seeding pause in p2p (canonical definition lives there).
from zimi.p2p import DISK_FLOOR_BYTES as _DISK_FLOOR_BYTES


def _bytes_left(dest, size):
    """What a download of `size` bytes to `dest` still has to fetch: a
    resumable partial (`dest`.tmp) already holds its bytes."""
    try:
        have = os.path.getsize(dest + ".tmp")
    except OSError:
        have = 0
    return max(0, size - have)


def _refuse_for_disk_space(size_bytes, dest=None):
    """Return an error string when there's no room, else None.

    A resumable partial (.tmp) already occupies its bytes — count only
    what's left to fetch, or a 90%-done resume gets refused for the
    space it has already used."""
    from zimi import p2p as _p2p

    try:
        usage = shutil.disk_usage(_srv.ZIM_DIR)
    except OSError:
        return None  # can't tell — don't block
    needed = int(size_bytes or 0)
    if needed and dest:
        needed = _bytes_left(dest, needed)
    if needed and usage.free < needed + _DISK_FLOOR_BYTES:
        return "Not enough disk space (%s free, %s needed)" % (
            _fmt_gb(usage.free),
            _fmt_gb(needed + _DISK_FLOOR_BYTES),
        )
    # Absolute floor for unknown sizes. The percent-based seeding
    # threshold is wrong here: 5% of a big drive is 100+ GB of free
    # space, which refused perfectly safe downloads (found when the
    # suite ran on a nearly-full Mac).
    if usage.free < _DISK_FLOOR_BYTES:
        return "Disk space is critically low"
    return None


def _fmt_gb(n):
    return _srv.format_bytes(n)


def _torrent_info_hash(data):
    """Infohash (hex sha1 of the bencoded info dict) from raw .torrent
    bytes. Minimal bencode scanner — no external deps. Returns None on
    malformed input."""
    import hashlib as _hl

    def _span(i):
        """End index of the bencoded element starting at i."""
        c = data[i : i + 1]
        if c == b"i":
            return data.index(b"e", i) + 1
        if c in (b"l", b"d"):
            i += 1
            while data[i : i + 1] != b"e":
                i = _span(i)
            return i + 1
        if c.isdigit():
            colon = data.index(b":", i)
            return colon + 1 + int(data[i:colon])
        raise ValueError("bad bencode")

    try:
        if data[:1] != b"d":
            return None
        i = 1
        while data[i : i + 1] != b"e":
            key_end = _span(i)
            key = data[i:key_end]
            val_end = _span(key_end)
            if key == b"4:info":
                return _hl.sha1(data[key_end:val_end]).hexdigest()
            i = val_end
        return None
    except (ValueError, IndexError, RecursionError):
        # RecursionError: absurdly nested (hostile) input — skip this file
        return None


_magnets_ensured = False
_magnets_lock = threading.Lock()

# One-way latch: may ensure_magnets_for_installed() touch the network when
# the caller didn't say? False for the entire boot window by construction —
# the only code that flips it is maintenance_catalog_refresh(), which runs
# exclusively on the jittered 12h maintenance loop, hours after startup.
# WHY a latch instead of a parameter at the call sites: the boot call and
# the maintenance call in server.py are textually identical
# (ensure_magnets_for_installed() with no arguments), and server.py cannot
# be edited from a magnet bugfix without dragging the whole startup path
# into review. The latch encodes "a maintenance pass has happened" — the
# earliest moment the 1.8.2 politeness contract allows background traffic.
_magnet_network_ok = False


def ensure_magnets_for_installed(spacing=0.4, network_ok=None):
    """Every user keeps the catalog + a magnet per installed ZIM; only
    mirrors keep the .torrent files themselves (Eric's split). For
    installed ZIMs with no recorded infohash, extract the infohash from an
    archived .torrent when one is on disk (fully offline), else download
    the catalog's matching .torrent — network permitting. Keeps the
    torrent bytes on disk only in mirror mode. Once per run, politely
    paced; re-arms itself whenever work remains.

    Network discipline (the 1.8.2 promise: an idle instance makes zero
    catalog requests — and boot makes zero network requests, period):

    * The catalog is NEVER fetched from here. The filename -> torrent-URL
      map comes exclusively from browse pages already cached on disk
      (_cached_catalog_zim_urls), stale included. A ZIM the user already
      holds has a fixed dated filename, so even a weeks-old page maps it
      correctly; at worst the entry is absent and resolution waits for
      the next trigger. This function historically called
      _fetch_kiwix_catalog at boot, which made every default install hit
      library.kiwix.org seconds after start — the exact traffic the
      1.8.2 gating was built to eliminate.

    * .torrent downloads happen only when network_ok resolves True:
      passed explicitly by _kick_magnet_resolution (the catalog was just
      fetched over the network for a real reason — piggyback on that
      moment), or via the _magnet_network_ok maintenance latch. The boot
      call passes nothing and predates the first maintenance pass, so it
      is offline by construction and still harvests archived .torrent
      files — which is all boot-time seeding of already-known torrents
      needs."""
    global _magnets_ensured
    from zimi import p2p as _p2p

    if _magnets_ensured or not _p2p.is_torrent_enabled():
        return 0
    if network_ok is None:
        network_ok = _magnet_network_ok
    # The piggyback thread and the maintenance pass can overlap; whoever
    # holds the lock does the (paced, slow) work, the loser walks away —
    # same non-blocking pattern as _mirror_sync_lock.
    if not _magnets_lock.acquire(blocking=False):
        return 0
    try:
        return _ensure_magnets_locked(spacing, network_ok, _p2p)
    finally:
        _magnets_lock.release()


def _ensure_magnets_locked(spacing, network_ok, _p2p):
    global _magnets_ensured
    _magnets_ensured = True

    manifest_path = _torrents_manifest_path()
    manifest = _get_torrent_metadata()
    installed = {
        os.path.basename(path)
        for path in glob.glob(os.path.join(_srv.ZIM_DIR, "*.zim"))
    }
    missing = [
        f for f in sorted(installed) if not (manifest.get(f) or {}).get("info_hash")
    ]
    if not missing:
        return 0

    # Exact-filename matches from catalog pages already on disk — never a
    # fetch, stale is fine (see docstring).
    catalog_urls = {f: u + ".torrent" for f, u in _cached_catalog_zim_urls().items()}

    keep_files = _p2p.is_mirror_enabled()
    tdir = os.path.join(_srv.ZIMI_DATA_DIR, "bt", "torrents")
    updated = 0
    unresolved = 0
    for filename in missing:
        data = None
        archived = os.path.join(tdir, filename + ".torrent")
        if os.path.isfile(archived):
            try:
                with open(archived, "rb") as f:
                    data = f.read()
            except OSError:
                data = None
        elif network_ok and filename in catalog_urls:
            try:
                req = urllib.request.Request(
                    catalog_urls[filename], headers={"User-Agent": USER_AGENT}
                )
                with urllib.request.urlopen(
                    req, timeout=20, context=_srv.SSL_CTX
                ) as resp:
                    data = resp.read(8 * 1024 * 1024)
            except Exception:
                data = None
            time.sleep(spacing)
        if not data:
            unresolved += 1
            continue
        info_hash = _torrent_info_hash(data)
        if not info_hash:
            unresolved += 1
            continue
        entry = dict(manifest.get(filename) or {})
        entry["info_hash"] = info_hash
        entry["magnet"] = "magnet:?xt=urn:btih:" + info_hash
        entry.setdefault("torrent_url", catalog_urls.get(filename, ""))
        entry.setdefault("added", time.time())
        if keep_files and not os.path.isfile(archived):
            try:
                os.makedirs(tdir, exist_ok=True)
                with open(archived + ".tmp", "wb") as f:
                    f.write(data)
                os.replace(archived + ".tmp", archived)
                entry["torrent_file"] = archived
            except OSError:
                pass
        manifest[filename] = entry
        updated += 1
    if updated:
        os.makedirs(os.path.dirname(manifest_path), exist_ok=True)
        _srv._atomic_write_json(manifest_path, manifest)
        log.info("Magnet manifest: %d installed ZIM(s) added", updated)
    if unresolved:
        # Re-arm the once-per-run guard: work remains, whether because
        # this was the offline boot pass, no catalog page is cached yet,
        # or a .torrent fetch failed transiently. The next trigger — a
        # real catalog fetch (piggyback) or the maintenance pass — gets
        # to retry instead of the manifest silently never completing.
        # ZIMs that simply aren't in the Kiwix catalog (self-built) stay
        # "unresolved" forever; each retry costs one glob and a dict
        # lookup, no network, so that steady state is harmless.
        _magnets_ensured = False
        log.debug(
            "Magnet manifest: %d pending (network_ok=%s, %d catalog URLs cached)",
            unresolved,
            network_ok,
            len(catalog_urls),
        )
    return updated


def _torrents_manifest_path():
    return os.path.join(_srv.ZIMI_DATA_DIR, "bt", "torrents.json")


def _record_torrent_metadata(filename, *, info_hash, torrent_url, staging_dir):
    """Post-world resilience: keep everything needed to re-seed or share a
    ZIM without internet. The manifest maps filename -> infohash/magnet +
    torrent URL; the .torrent file itself, when a copy was left in staging,
    is preserved under ZIMI_DATA_DIR/bt/torrents/."""
    manifest_path = _torrents_manifest_path()
    os.makedirs(os.path.dirname(manifest_path), exist_ok=True)
    try:
        with open(manifest_path, encoding="utf-8") as f:
            manifest = json.load(f)
    except (OSError, ValueError):
        manifest = {}
    entry = {
        "info_hash": info_hash or "",
        "torrent_url": torrent_url or "",
        "added": time.time(),
    }
    if info_hash:
        entry["magnet"] = "magnet:?xt=urn:btih:" + info_hash
    # Preserve any .torrent file left in staging (staging/<name>.torrent)
    tdir = os.path.join(_srv.ZIMI_DATA_DIR, "bt", "torrents")
    for cand in (
        os.path.join(staging_dir, filename + ".torrent"),
        os.path.join(staging_dir, os.path.splitext(filename)[0] + ".torrent"),
    ):
        if os.path.isfile(cand):
            os.makedirs(tdir, exist_ok=True)
            kept = os.path.join(tdir, filename + ".torrent")
            try:
                shutil.copyfile(cand, kept)
                entry["torrent_file"] = kept
            except OSError:
                pass
            break
    manifest[filename] = entry
    _srv._atomic_write_json(manifest_path, manifest)


def _get_torrent_metadata():
    """The saved filename -> {info_hash, magnet, torrent_url, ...} map."""
    try:
        with open(_torrents_manifest_path(), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


# ── Seed intent ledger ──
# The old sidecar's session resume proved lossy: a restart could silently
# drop a live seed (the session stored a .torrent URL and trusted the sidecar
# to re-materialize it — observed failing in production with no error logged).
# libtorrent's fastresume is sturdier, but Zimi therefore still
# keeps its OWN record of which files it intends to seed, and re-adds any
# that are missing after startup. Intent is added when a seed is created and
# removed by every deliberate stop (policy stop, mirror off, user stop,
# retire of a deleted file) — so a restart can never lose a seed, and a stop
# is never resurrected.


# One coarse lock around every ledger read->mutate->write. Writers live on
# the startup thread, the 30s accounting daemon, settings-change threads,
# the stop-action handler, download completions, and the atexit flush —
# unserialized, two of them doing load/modify/save would silently drop each
# other's updates (a recorded intent vanishing is precisely the failure the
# ledger exists to prevent). Cadence is seconds-scale, so contention is nil.
_seed_ledger_lock = threading.Lock()


def _seed_ledger_path():
    return os.path.join(_srv.ZIMI_DATA_DIR, "bt", "seeds.json")


def _seed_ledger():
    try:
        with open(_seed_ledger_path(), encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def record_seed(filename, origin="download"):
    """Note that Zimi intends `filename` to be seeding.

    origin distinguishes mirror-sync seeds from personal post-download
    seeds, so Mirror-off can stop exactly the seeds Mirror created. The
    entry also accumulates uploaded bytes across sessions — Zimi enforces
    the ratio cap itself in the ledger (see apply_seed_policy), the sole
    cap authority now that seeds run uncapped at the engine layer."""
    try:
        with _seed_ledger_lock:
            ledger = _seed_ledger()
            if filename not in ledger:
                ledger[filename] = {
                    "added": time.time(),
                    "origin": origin,
                    "uploaded": 0,
                }
                os.makedirs(os.path.dirname(_seed_ledger_path()), exist_ok=True)
                _srv._atomic_write_json(_seed_ledger_path(), ledger)
    except Exception as e:
        log.debug("seed ledger record failed for %s: %s", filename, e)


def seed_ledger_snapshot():
    """Read-only copy of the seed intent ledger: {filename: entry}. Entries
    carry cumulative cross-session upload in ``uploaded`` and ``origin``
    (``mirror``|``download``). Used by /manage/seeding to show lifetime
    uploaded bytes rather than just this session's."""
    with _seed_ledger_lock:
        return {k: dict(v) for k, v in _seed_ledger().items()}


def restore_seed_intents(intents, overwrite=False):
    """Restore seed-intent entries from a full-server backup.

    ``overwrite`` replaces the whole ledger; otherwise incoming entries are
    merged in (union by filename, incoming wins on conflict) so a restore never
    drops a seed this machine already intends. Entries whose ZIM is absent are
    harmless — reseed_from_ledger drops them at startup. Returns how many
    entries were added/updated."""
    if not isinstance(intents, dict):
        return 0
    clean = {
        k: v for k, v in intents.items() if isinstance(k, str) and isinstance(v, dict)
    }
    try:
        with _seed_ledger_lock:
            ledger = {} if overwrite else _seed_ledger()
            before = dict(ledger)
            ledger.update(clean)
            os.makedirs(os.path.dirname(_seed_ledger_path()), exist_ok=True)
            _srv._atomic_write_json(_seed_ledger_path(), ledger)
            return sum(1 for k, v in clean.items() if before.get(k) != v)
    except Exception as e:
        log.debug("seed ledger restore failed: %s", e)
        return 0


def unrecord_seed(filename):
    """A deliberate stop: this file should NOT come back at startup."""
    try:
        with _seed_ledger_lock:
            ledger = _seed_ledger()
            if filename in ledger:
                del ledger[filename]
                _srv._atomic_write_json(_seed_ledger_path(), ledger)
    except Exception as e:
        log.debug("seed ledger unrecord failed for %s: %s", filename, e)


def bt_work_waiting():
    """Has the BitTorrent engine anything to do at boot: torrents it was
    running when the server stopped (their resume files come back with the
    session), seeds someone kept, or Mirror mode? With none of those the
    engine waits for the first download, so an idle Zimi joins no swarm and
    no DHT (Eric, 2026-09-28: "i'm not positive how i feel about unexpected
    network calls from zimi")."""
    from zimi import p2p as _p2p

    if not _p2p.is_torrent_enabled():
        return False
    if _p2p.is_mirror_enabled():
        return True
    if _p2p.is_seeding_enabled() and _seed_ledger():
        return True
    try:
        names = os.listdir(_p2p.resume_dir(_srv.ZIMI_DATA_DIR))
    except OSError:
        return False
    return any(n.endswith(".fastresume") for n in names)


def reseed_from_ledger():
    """Re-add any intended seed that isn't live — run after startup.

    Sources resolve exactly like _seed_after_http_download: the preserved
    local .torrent first, then the recorded URL. Entries whose ZIM is gone
    are dropped (the delete already happened; intent follows the file).
    Returns how many seeds were re-added."""
    from zimi import p2p as _p2p

    backend = _p2p.peek_backend()
    if backend is None:
        return 0
    if backend.external:
        try:
            backend.lift_limits()
        except Exception as e:
            log.debug("reseed: could not lift the client's limits: %s", e)
    if not _p2p.is_seeding_enabled():
        return 0
    mirror = _p2p.is_mirror_enabled()
    cap = _p2p.get_seed_ratio_cap()
    if not mirror and cap <= 0:
        return 0
    ledger = _seed_ledger()
    if not ledger:
        return 0
    try:
        managed = set()
        for raw in backend.list_managed():
            for f in raw.get("files", []):
                if f.get("path"):
                    managed.add(os.path.basename(f["path"]))
    except Exception:
        return 0
    if backend.external and not backend.sees_library():
        # Intents stay: switching back, or mapping the library, seeds them.
        log.info(
            "%d seed(s) wait: %s cannot see the library (Settings > BitTorrent:"
            " map %s to seed them in place)",
            sum(1 for f in ledger if f not in managed),
            backend.name,
            _srv.ZIM_DIR,
        )
        return 0
    meta_all = _get_torrent_metadata()
    readded = 0
    for filename in list(ledger):
        if filename in managed:
            continue
        if not os.path.exists(os.path.join(_srv.ZIM_DIR, filename)):
            unrecord_seed(filename)
            continue
        meta = meta_all.get(filename) or {}
        source = meta.get("torrent_file")
        if not (source and os.path.isfile(source)):
            source = meta.get("torrent_url")
        if not source:
            log.debug("reseed: no torrent source recorded for %s", filename)
            continue
        try:
            # Verify the file we already have, then seed — never fetch.
            # That's libtorrent's native behavior when save_path points at
            # the existing file; Zimi enforces the ratio cap in the ledger.
            backend.add_torrent(source, dest_dir=_srv.ZIM_DIR, options=None)
            readded += 1
        except Exception as e:
            log.debug("reseed of %s failed: %s", filename, e)
    if readded:
        log.info("Restored %d seed(s) from the intent ledger", readded)
    return readded


_PENDING = "downloads.json"
# Where the pending downloads go while a downloads.json Zimi could not read
# could not be set aside either: Zimi never writes over that file.
_BESIDE = _PENDING + ".new"
# A downloads.json Zimi could not read, or that listed a record in a shape it
# never saves, is set aside under this name and the UTC time
# ("downloads.json.corrupt-20261205T101530Z", then "-2", "-3" ... in the same
# second), so its pending downloads can still be recovered by hand.
_COPY_PREFIX = _PENDING + ".corrupt-"
_COPY_NAME_RE = re.compile(r"^downloads\.json\.corrupt-(\d{8}T\d{6}Z)(?:-(\d+))?$")
_COPY_TIME_FORMAT = "%Y%m%dT%H%M%SZ"
COPIES_KEPT = 3
# A copy Zimi could not parse keeps every partial download this long after it
# was set aside, as Zimi cannot tell which it lists; then the 24 h stale
# sweep and the cleanup apply again.
UNPARSED_COPY_KEEPS_PARTIALS_SECONDS = 7 * 86400
# The clock copies are named and aged by.
_clock = time.time
# With that clock right, a copy named up to this far after it keeps its
# name; one named later is renamed for now (_load_copies).
_COPY_CLOCK_SLACK_SECONDS = 86400
# A clock earlier than this (2026-12-01, before this Zimi was released) is
# behind: a device that starts before its clock is set (1970). A copy's own
# file times cannot tell: one set aside while the clock was ahead has them
# as far ahead as its name.
_CLOCK_FLOOR = calendar.timegm((2026, 12, 1, 0, 0, 0))

# Which file holds the pending downloads this run: None until a read has
# judged downloads.json (the next read is then a startup read), _PENDING, or
# _BESIDE once downloads.json could be neither read nor set aside.
_pending_file = None


class _BesideThisRun:
    """What this run knows of downloads.json.new (_beside_run; a restart
    starts afresh: _forget_pending_file)."""

    def __init__(self):
        # Whether this run has saved what it adds (_settle_beside): a later
        # startup read leaves it alone.
        self.taken = False
        # Whether this run has said it could not save what it adds.
        self.unsaved_said = False
        # The downloads.json Zimi saves downloads.json.new over this run
        # (_BESIDE): its stamp (_over_stamp), saved with each save of
        # downloads.json.new, so a later start knows that list is the newer.
        self.over = None
        # Whether one Zimi could not read is left in place this run (it
        # could not be set aside, or is not dealt with until a list is
        # saved): it keeps every partial while it is.
        self.left_unread = False
        # Whether this run tried to set aside one Zimi cannot read, and could
        # not: a later startup read neither tries again nor says it again.
        self.unread_not_set_aside = False


_beside_run = _BesideThisRun()

# The copies set aside, by name: (the filenames their records name, or None
# when Zimi could not parse the copy; when it was set aside). Read from disk
# once, when first needed, and kept up to date as Zimi sets one aside or
# deletes one, so the disk-usage panel reads no copy on its request path.
_copies = None
_copies_lock = threading.Lock()

# Pending downloads the last restart left for a later run (a peer not back
# yet, or Zimi offline), by filename. Not running, so only this keeps them in
# the file whenever it is saved. Callers hold _download_lock.
_kept_pending = {}


def _pending_downloads_path():
    """The file the pending downloads are read from and saved to this run."""
    return os.path.join(_srv.ZIMI_DATA_DIR, _pending_file or _PENDING)


def _forget_pending_file():
    """Forget what this run knows about downloads.json and its copies (as a
    restart does)."""
    global _pending_file, _copies, _beside_run
    _pending_file = None
    _beside_run = _BesideThisRun()
    with _copies_lock:
        _copies = None


def _persist_pending_downloads():
    """Snapshot every not-yet-finished download so a restart can resume
    them (queue and active slots are otherwise memory-only), and the ones
    the last restart left for a later run. Callers hold _download_lock; the
    write is atomic and tiny. It never raises: the file is only what a
    restart goes by, so a save that fails never fails a download."""
    try:
        _write_pending_downloads()
    except Exception as e:
        log.warning("pending downloads not saved (%s)", type(e).__name__)


def _write_pending_downloads(also=()):
    """Save every pending download, and `also` (records as read from a file
    set aside) for any download not otherwise pending. Whether it was saved."""
    from zimi import mirrorrank

    items = []
    here = set()
    kept = []  # the downloads saved
    for dl in list(_active_downloads.values()) + list(_download_queue):
        here.add(dl.get("filename"))
        # NOMAD owns a job it was handed: it keeps going across our restarts.
        if dl.get("done") or dl.get("cancelled") or dl.get("_source") == "nomad":
            continue
        kept.append(dl)
        items.append(
            {
                # The .meta4 URL re-resolves fresh mirrors on resume
                "url": dl.get("_meta4") or dl["url"],
                "filename": dl["filename"],
                # Only a size the next start reads back: one asked for in
                # another shape counts as unknown rather than make the
                # whole file corrupt.
                "size_bytes": _size_or_unknown(dl.get("size_bytes")),
                "source": dl.get("_source", ""),
                "peer_name": dl.get("peer_name", ""),
                # A download that names its file's checksum keeps it across a restart, so the resumed file is
                # still checked (Almanac HD's release file).
                "sha256": dl.get("_sha256") or None,
                # How much of the partial has passed its piece checks: a
                # restart trusts it rather than read it all again.
                "verified_bytes": dl.get("_verified_bytes"),
                # The download mirror picked by hand (None: the ranking's
                # choice), and whether it is locked.
                "mirror": dl.get("_hand_picked"),
                "mirror_locked": bool(dl.get("mirror_locked")),
                # The download sources dropped for a bad piece: never asked
                # again for this download, a restart included.
                "dropped": sorted(dl.get("_mirror_dropped", ())),
                # Paused by hand: it stays paused after a restart, and asks
                # for nothing until it is resumed.
                "paused": bool(dl.get("paused")),
                # What its own mirror probes measured: after a restart it
                # still goes by them while they are fresh. Only those of
                # the download mirrors its .meta4 lists, once it has read it.
                "probed": mirrorrank.probe_results_to_save(
                    dl.get("_probed"), dl.get("mirrors") if dl.get("_metalink") else None
                ),
            }
        )
    for filename in list(_kept_pending):
        if filename in here:
            del _kept_pending[filename]  # started again this run: that one counts
        else:
            items.append(_kept_pending[filename])
    pending = here | set(_kept_pending)
    items += [it for it in also if it.get("filename") not in pending]
    saved = {"pending": items}
    if _pending_file == _BESIDE and _beside_run.over is not None:
        saved["over"] = _beside_run.over
    # What each download's next save of its piece checks counts from: what
    # this one said, written or not (a disk that refuses it is asked again
    # only after as much again, not on every read).
    for dl, item in zip(kept, items):  # (the downloads saved come first)
        dl["_verified_saved"] = item["verified_bytes"]
    return _srv._atomic_write_json(_pending_downloads_path(), saved)


def _save_pending_downloads():
    """Save the pending downloads now, from a thread that does not hold
    _download_lock."""
    with _download_lock:
        _persist_pending_downloads()


def resume_pending_downloads():
    """Re-submit downloads that were pending when the server stopped.

    Each entry goes back through its own validated entry point (catalog /
    peer / import), so trust checks re-run and .zim.tmp partials resume
    via the normal range machinery. Returns how many were resubmitted.
    """
    # A startup read: what it lists is what this start goes by, so a file it
    # cannot read is set aside rather than counted as unknown.
    items = _read_pending_downloads(at_startup=True)

    # The manifest is NOT deleted up front: a crash during the resume
    # window must not lose every pending transfer. The single rewrite at
    # the end (under the lock) is the source of truth.
    def _already_pending(filename):
        with _download_lock:
            if any(
                d.get("filename") == filename and not d.get("done")
                for d in _active_downloads.values()
            ):
                return True
            return any(q.get("filename") == filename for q in _download_queue)

    # Peer entries need mDNS to have found the peer again — discovery
    # starts in the same breath as this call, so give it a moment rather
    # than dropping the transfer (resume runs on a background thread).
    from zimi import p2p_discovery as _disc

    if any(it.get("source") == "peer" for it in items) and _disc.is_share_enabled():
        wanted = {it.get("peer_name") for it in items if it.get("source") == "peer"}
        deadline = time.time() + 30
        while time.time() < deadline:
            present = {p.get("name") for p in (_disc.get_peers() or [])}
            if wanted <= present:
                break
            time.sleep(2)

    resumed = 0
    kept = []
    for it in items:
        try:
            filename = it.get("filename", "?")
            if _already_pending(filename):
                continue
            if it.get("paused") is True:
                # Whichever entry point it goes back through, it starts paused.
                with _download_lock:
                    _resuming_paused.add(filename)
            if it.get("source") == "peer" and it.get("peer_name"):
                dl_id, err = _start_peer_download(
                    it["peer_name"], filename, it.get("size_bytes")
                )
                if not dl_id:
                    # Peer not back yet — keep the entry for the next
                    # restart instead of silently discarding the transfer.
                    kept.append(it)
                    log.info("Peer resume deferred for %s: %s", filename, err)
                    continue
            elif it.get("source") == "almanac_hd":
                # Through its own entry point: the release, its checksum and the outbound setting are asked afresh.
                from zimi import almanachd

                dl_id, err = almanachd.start(None, saved=it)
                if err in ("installed", "never"):
                    continue
            elif _offline_refusal():
                # Waits for a run that may use the internet, rather than
                # being dropped from the list.
                kept.append(it)
                log.info("Not resuming %s while offline", filename)
                continue
            elif _is_trusted_kiwix_url(it.get("url", "")):
                dl_id, err = _start_download(
                    it["url"],
                    it.get("size_bytes"),
                    verified_bytes=it.get("verified_bytes"),
                    mirror=it.get("mirror"),
                    mirror_locked=it.get("mirror_locked"),
                    probed=it.get("probed"),
                    dropped=it.get("dropped"),
                )
            else:
                dl_id, err = _start_import(it["url"], it.get("size_bytes"))
            if dl_id:
                resumed += 1
            elif err:
                log.info("Not resuming %s: %s", filename, err)
        except Exception as e:
            log.warning("Resume failed for %s: %s", it.get("filename"), e)
        finally:
            with _download_lock:
                _resuming_paused.discard(it.get("filename"))
    # Single atomic rewrite, entirely under the lock: active/queued
    # entries from the resubmissions plus the deferred (kept) ones, which
    # every later save keeps too. A download completing concurrently can't
    # be resurrected as pending, because nothing here reads the file back.
    with _download_lock:
        _kept_pending.update((k.get("filename"), k) for k in kept)
        _persist_pending_downloads()
    if resumed:
        log.info("Resumed %d pending download(s) from the previous run", resumed)
    return resumed


def _pending_download_filenames():
    """Filenames recorded in downloads.json — these resume on next start, so
    their partials are still wanted even before the resume actually fires.
    None when the file could not be read just now (_read_pending_downloads)."""
    items = _read_pending_downloads()
    if items is None:
        return None
    return {it["filename"] for it in items if it.get("filename")}


def _is_text(value):
    return isinstance(value, str)


def _is_text_or_none(value):
    return value is None or isinstance(value, str)


def is_whole_size(value):
    """A number of bytes: a whole number, not negative, that a float holds."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        as_float = float(value)
    except OverflowError:
        return False
    return as_float >= 0 and as_float.is_integer()  # neither holds for inf or nan


def _is_size_or_none(value):
    """A size in bytes (a real number, finite and not negative), or None."""
    if value is None:
        return True
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return value >= 0 and (isinstance(value, int) or math.isfinite(value))


def _size_or_unknown(value):
    """`value` when it is a whole number of bytes (is_whole_size), else
    None: a size Zimi cannot vouch for counts as unknown."""
    return value if is_whole_size(value) else None


# Each field of a pending download that a restart reads, and the shapes Zimi
# saves it in. A field may be missing; in any other shape the record is not
# one Zimi saved. Two are left out, as a restart already reads any value of
# them safely and counts one that makes no sense as none: how much of the
# partial passed its piece checks ("verified_bytes": then it is checked from
# the start) and the download's own probe results ("probed").
_SAVED_FIELDS = {
    "url": _is_text,
    "filename": _is_text,
    "source": _is_text,
    "peer_name": _is_text,
    "sha256": _is_text_or_none,
    "mirror": _is_text_or_none,
    "mirror_locked": lambda value: isinstance(value, bool),
    "paused": lambda value: isinstance(value, bool),
    "size_bytes": _is_size_or_none,
    "dropped": lambda value: isinstance(value, list) and all(_is_text(url) for url in value),
}


def _saved_as_zimi_saves(record):
    """Whether `record` is a pending download in the shape Zimi saves one."""
    return isinstance(record, dict) and all(
        fits(record[key]) for key, fits in _SAVED_FIELDS.items() if key in record
    )


def _read_pending_downloads(at_startup=False):
    """The pending-download records saved in downloads.json ([] with none,
    None when what it lists is not known for this read only).

    Every reader of the file goes through here, and nothing ever holds it. A
    record with a field in a shape Zimi never saves is dropped on its own; a
    size that is not a whole number of bytes counts as none. A file that lists
    such a record, cannot be parsed (not JSON, nested too deep, a number past
    what Python reads, the wrong shape at the top) or is not a file, or one
    that cannot be read at startup (`at_startup`: the resume's read, or the
    first read of the run, the startup sweep's), is set aside as a copy
    (_set_aside) and a fresh one written. A file that cannot be read later in
    the run (too many open files) counts as unknown for that read only (None):
    every partial is kept for it (classify_partials), and nothing is set aside.
    A file that vanishes between a refused open and a look at it is missing.
    """
    global _pending_file
    at_startup = at_startup or _pending_file is None
    if _pending_file == _BESIDE:
        # Every partial is kept while the file is left in place, so what
        # this one lists only matters to the resume.
        return list(_load_pending(_pending_downloads_path()).records)
    path = os.path.join(_srv.ZIMI_DATA_DIR, _PENDING)
    while True:
        # Read and parse without the download lock: the disk-usage request
        # path comes here, and downloads must not wait for a disk read.
        loaded = _load_pending(path)
        clean = loaded.kind == _READ and not loaded.bad
        beside_due = at_startup and not _beside_run.taken and os.path.lexists(os.path.join(_srv.ZIMI_DATA_DIR, _BESIDE))
        if clean and not beside_due:
            _pending_file = _PENDING
            return loaded.records
        if loaded.kind == _MISSING and not at_startup:
            return []
        if loaded.kind == _REFUSED and not at_startup:
            log.info("downloads.json could not be read just now (%s)", loaded.why)
            return None
        with _download_lock:  # no save lands between this check and the move
            if _identity(_stat(path)) != _identity(loaded.seen):
                continue  # a save replaced it meanwhile, or another reader set it aside: read again
            if clean:
                # Read at startup, with a list saved beside it.
                _pending_file = _PENDING
                records, from_beside = _take_in_beside(loaded)
                _settle_beside(from_beside, records, _write_pending_downloads(also=records))
                return records
            return _set_aside(path, loaded, at_startup)


# What _load_pending found at a pending downloads file (_Loaded.kind).
_READ = "read"
_MISSING = "missing"
_REFUSED = "refused"  # a file that could not be read
_CORRUPT = "corrupt"  # anything else


class _Loaded(NamedTuple):
    """What a pending downloads file holds (_load_pending)."""

    # _READ, _MISSING, _REFUSED or _CORRUPT.
    kind: str
    # What os.stat said of it (None when missing).
    seen: object = None
    # Read: its records in the shape Zimi saves, how many others it lists,
    # and every filename its records name (else None).
    records: tuple = ()
    bad: int = 0
    filenames: frozenset = None
    # Refused: the error's name; corrupt: why.
    why: str = None
    # Read, at downloads.json.new: the downloads.json it was saved over (its
    # _over_stamp), or None.
    over: dict = None
    # Read or corrupt: its bytes (None when it could not be read at all).
    raw: bytes = None


def _load_pending(path):
    """What the pending downloads file at `path` holds (_Loaded)."""
    seen = raw = None
    try:
        with open(path, "rb") as f:
            seen = os.fstat(f.fileno())
            raw = f.read()
        found = json.loads(raw)
    except OSError as e:
        seen = _stat(path)
        if seen is None:
            return _Loaded(_MISSING)  # not there, or gone between the open and the look
        # Not a file at all (Windows refuses to open a directory with
        # PermissionError, elsewhere IsADirectoryError): corrupt.
        if stat.S_ISREG(seen.st_mode):
            return _Loaded(_REFUSED, seen, why=type(e).__name__)
        return _Loaded(_CORRUPT, seen, why="not a file")
    except (ValueError, RecursionError):  # RecursionError: nested too deep to read
        return _Loaded(_CORRUPT, seen, why="not a list of pending downloads", raw=raw)
    records = found.get("pending", []) if isinstance(found, dict) else None
    if not isinstance(records, list):
        return _Loaded(_CORRUPT, seen, why="not a list of pending downloads", raw=raw)
    good = [_with_size_checked(it) for it in records if _saved_as_zimi_saves(it)]
    over = found.get("over") if isinstance(found.get("over"), dict) else None
    return _Loaded(_READ, seen, good, len(records) - len(good), _filenames_named(records), over=over, raw=raw)


def _with_size_checked(record):
    """`record` with a size that is not a whole number of bytes as none."""
    if "size_bytes" not in record:
        return record  # kept as it was saved
    return {**record, "size_bytes": _size_or_unknown(record["size_bytes"])}


def _filenames_named(records):
    """Every filename the records name, whatever shape the rest of them is in."""
    return frozenset(
        it["filename"] for it in records if isinstance(it, dict) and isinstance(it.get("filename"), str)
    )


def _set_aside(path, loaded, at_startup):
    """Move downloads.json (what _load_pending found in it: `loaded`)
    aside as a copy, write a fresh one, say so once, and return the records
    this read goes by. Callers hold _download_lock.

    When it cannot be moved, it is left as it is, never written over, and the
    pending downloads are saved to downloads.json.new instead. At startup,
    when downloads.json lists nothing Zimi can read (it is missing, cannot be
    parsed or cannot be read), a readable downloads.json.new (saved by a run
    that could not set the file aside) is what the start goes by: it then
    takes downloads.json's place when it can. One Zimi cannot read is set
    aside as a copy (_set_unread_beside_aside), or, when downloads.json
    cannot be moved, saved over. A downloads.json Zimi can read
    is what the start goes by, with what only the list beside it names added
    (_take_in_beside)."""
    global _pending_file
    data = _srv.ZIMI_DATA_DIR
    kind = loaded.kind
    records = list(loaded.records)
    from_beside = None
    if at_startup and kind == _READ:
        records, from_beside = _take_in_beside(loaded)
    copy = None
    if kind != _MISSING:
        copy = _move_aside_as_copy(path, loaded.filenames)[0]
    moved = kind == _MISSING or copy is not None
    if not moved:
        # What downloads.json.new holds from now on is newer than this file:
        # the records it is saved with hold all this file's good ones. Only
        # at startup: what a later read finds in it enters the next save
        # alone, not the queue, so later saves may not stand in for it.
        _beside_run.over = _over_stamp(loaded) if at_startup else None
    if from_beside is not None and not moved:
        # The list is saved to downloads.json.new itself.
        _keep_beside_before_saving_over_it(from_beside, records)
    beside = None
    if at_startup and kind != _READ:
        on_beside = _load_pending(os.path.join(data, _BESIDE))
        if on_beside.kind == _READ:
            beside = records = list(on_beside.records)
            if kind == _REFUSED and not moved:
                # Zimi cannot tell what this file lists: the list beside it
                # stands in for it only where it already did (saved over it
                # as it may still be).
                _beside_run.over = on_beside.over
        elif on_beside.kind != _MISSING and moved:
            # One Zimi cannot read is set aside as a copy now.
            _set_unread_beside_aside(on_beside)
        elif on_beside.kind != _MISSING:
            # One Zimi cannot read, with downloads.json left in place: this
            # run's saves go to downloads.json.new, over it (what it lists
            # is lost then). Until a save goes over it, it stays as it is.
            _unread_beside_stays()
    _pending_file = _PENDING if moved else _BESIDE
    if kind == _MISSING and beside is None:
        return []
    written = _write_pending_downloads(also=records)
    if not written and kind == _READ and (from_beside is None or not from_beside.in_place):
        # This file's records live only in memory now (the resume goes by
        # the list beside it as it is): no later save this run, without
        # them, may stand in for it. (Going by the list beside it in its
        # place, none of them is wanted: later saves still stand in for it.)
        _beside_run.over = None
    if from_beside is not None and moved:
        _settle_beside(from_beside, records, written)
    # Its list now in downloads.json, the one beside it goes. (After startup
    # none is left beside a file Zimi saves to.)
    if moved and beside is not None and written:
        _drop_beside()
    if kind == _MISSING:
        log.warning("downloads.json is missing: Zimi resumes from downloads.json.new")
        return records
    if kind == _READ:
        said = "downloads.json lists %d pending download(s) in a shape Zimi never saves, which do not resume" % loaded.bad
    else:
        said = "downloads.json could not be read (%s): no downloads resume from it" % loaded.why
    if copy:
        said += ", and it is kept as %s" % copy
    else:
        said += "; it could not be set aside, so Zimi leaves it as it is and saves to downloads.json.new"
    if beside is not None:
        said += "; Zimi resumes from downloads.json.new"
    log.warning(said)
    return records


def _set_unread_beside_aside(on_beside):
    """At startup, with downloads.json missing or set aside: move
    downloads.json.new (`on_beside`, what _load_pending found in it), which
    Zimi cannot read either, aside as a copy, so, as any copy Zimi could not
    parse, it keeps every partial for UNPARSED_COPY_KEEPS_PARTIALS_SECONDS.
    One that cannot be set aside stays as it is (_unread_beside_stays). Says
    so once a run. Callers hold _download_lock."""
    if _beside_run.unread_not_set_aside:
        return
    said = "downloads.json.new could not be read (%s)" % on_beside.why
    copy, err = _move_aside_as_copy(os.path.join(_srv.ZIMI_DATA_DIR, _BESIDE), None)
    if copy:
        said += ", and is kept as %s" % copy
    else:
        _beside_run.unread_not_set_aside = True
        _unread_beside_stays()
        said += "; it could not be set aside (%s), so it stays as it is" % err
    log.warning(said)


def _unread_beside_stays():
    """downloads.json.new, which Zimi cannot read, is left in place this
    run. As Zimi cannot tell which partials it names, every partial is kept
    while it is (classify_partials)."""
    _beside_run.left_unread = True


def _drop_beside():
    """Delete downloads.json.new, at startup, once its list has taken
    downloads.json's place: a later start must never go by it, and a later
    startup read this run leaves it alone."""
    _beside_run.taken = True
    try:
        os.remove(os.path.join(_srv.ZIMI_DATA_DIR, _BESIDE))
    except OSError as e:
        log.warning("downloads.json.new, now saved as downloads.json, could not be deleted (%s)", type(e).__name__)
    else:
        log.info("downloads.json.new is deleted: its list is saved as downloads.json")


def _take_in_beside(loaded):
    """At startup, with downloads.json read (`loaded`, what _load_pending
    found in it): a downloads.json.new beside it was saved by a run that
    could not read downloads.json, or could not set it aside, so it may list
    downloads that file does not. Those are added to downloads.json's good
    records. For a download both list, the record of the file saved later
    goes (downloads.json's, when they were saved at the same time). One
    saved over downloads.json as it is now (a run that could not set it
    aside: its `over`) is newer than all of it, and is what the start goes
    by on its own: a download only downloads.json lists was finished or
    cancelled since. Returns (the records the start goes by, what it took
    in: a _TakenIn, or None when nothing is beside it). Once they are
    saved, _settle_beside deals with the list beside it. Callers hold
    _download_lock."""
    own = list(loaded.records)
    beside = _load_pending(os.path.join(_srv.ZIMI_DATA_DIR, _BESIDE))
    if beside.kind == _MISSING:
        return own, None
    in_place = _is_over(beside.over, loaded)
    records = [] if in_place else list(own)
    newer = beside.kind == _READ and beside.seen.st_mtime_ns > loaded.seen.st_mtime_ns
    index_of = {it.get("filename"): i for i, it in enumerate(records)}
    added_from_beside = set()
    for it in beside.records:
        filename = it.get("filename")
        if filename in added_from_beside:
            continue  # once, though it lists a download twice
        added_from_beside.add(filename)
        if filename not in index_of:
            index_of[filename] = len(records)
            records.append(it)
        elif newer:
            records[index_of[filename]] = it
    listed = {it.get("filename") for it in own}
    added = sum(1 for it in records if it.get("filename") not in listed)
    return records, _TakenIn(beside, added, in_place)


class _TakenIn(NamedTuple):
    """What a start took in from downloads.json.new (_take_in_beside)."""

    # What _load_pending found in it.
    beside: _Loaded
    # How many downloads it adds to downloads.json.
    added: int
    # Whether it is used in downloads.json's place (saved over it as it is
    # now): none of downloads.json's records is among what the start goes by.
    in_place: bool


def _all_saved(beside, records):
    """Whether every download the list beside downloads.json (`beside`, a
    _Loaded) lists is among `records`, and it lists nothing else: a copy of
    it would keep no partial more. (A download's record may differ, as a
    run saved it later or an older Zimi earlier: one record of it is kept.)"""
    saved = {it.get("filename") for it in records}
    return beside.kind == _READ and not beside.bad and beside.filenames <= saved


def _said_of_beside(from_beside):
    """What the log says downloads.json.new (`from_beside`, a _TakenIn) adds to
    downloads.json."""
    beside = from_beside.beside
    if beside.kind != _READ:
        return "downloads.json.new could not be read (%s): it adds nothing to downloads.json" % beside.why
    if from_beside.in_place:
        said = "downloads.json.new is used in place of downloads.json, the list it was saved over"
    else:
        said = "downloads.json.new adds %d pending download(s) to downloads.json" % from_beside.added
    if beside.bad:
        said += " and lists %d pending download(s) in a shape Zimi never saves, which do not resume" % beside.bad
    return said


def _settle_beside(from_beside, records, written):
    """Once the records the start goes by (`records`, with what it took in
    from the list beside downloads.json: `from_beside`, from _take_in_beside; None
    when there is none) are saved to downloads.json (`written`: whether
    they were), the list beside it goes: set
    aside as a copy, so the partials it names stay while the copy is kept,
    or deleted when downloads.json lists everything it does. One that cannot
    be moved is emptied, so a download cancelled or finished this run does
    not come back from it; one Zimi cannot read stays as it is. Until the
    records are saved it stays as it is, for the next start. Says so once a
    run. Callers hold _download_lock."""
    if from_beside is None:
        return
    beside = from_beside.beside
    if beside.kind != _READ and _beside_run.unread_not_set_aside:
        return  # tried and said already this run: it stays as it is
    path = os.path.join(_srv.ZIMI_DATA_DIR, _BESIDE)
    said = _said_of_beside(from_beside)
    if not written:
        if beside.kind != _READ:
            _unread_beside_stays()
        if not _beside_run.unsaved_said:
            _beside_run.unsaved_said = True
            log.warning("%s, which could not be saved: it stays for the next start", said)
        return
    _beside_run.taken = True
    err = None
    if _all_saved(beside, records):
        try:
            os.remove(path)
        except OSError as e:
            err = type(e).__name__
        else:
            said += ", and is deleted: downloads.json lists all it does"
    else:
        copy, err = _move_aside_as_copy(path, beside.filenames)
        if copy:
            said += ", and is kept as %s" % copy
    if err and beside.kind != _READ:
        # What it lists may still be recovered by hand: it stays.
        _unread_beside_stays()
        said += "; it could not be set aside (%s), so it stays as it is" % err
    elif err:
        if _srv._atomic_write_json(path, {"pending": []}):
            said += "; it could not be set aside (%s), so Zimi empties it" % err
        else:
            said += "; it could be neither set aside (%s) nor emptied, so the next start adds from it again" % err
    log.warning(said)


def _keep_beside_before_saving_over_it(from_beside, records):
    """With downloads.json left in place, the records the start goes by
    (`records`, with what it took in from the list beside it: `from_beside`) are
    saved to downloads.json.new itself: unless they hold all it lists, it is
    copied aside first, byte for byte (moved, when it cannot be copied: a
    directory, or a file Zimi may not read), so the partials it names stay
    while the copy is kept. Says so once. Callers hold _download_lock."""
    beside = from_beside.beside
    path = os.path.join(_srv.ZIMI_DATA_DIR, _BESIDE)
    said = _said_of_beside(from_beside)
    if _all_saved(beside, records):
        log.warning("%s, and is saved again with it", said)
        return
    # One that cannot be copied otherwise (a full disk) stays as it is, for
    # a save that may fail.
    copy, err = _copy_aside(path, beside.filenames)
    if err and (beside.kind == _REFUSED or not stat.S_ISREG(beside.seen.st_mode)):
        copy, err = _move_aside_as_copy(path, beside.filenames)
    if copy:
        log.warning("%s, and is kept as %s", said, copy)
    else:
        log.warning("%s, and could not be kept as a copy (%s)", said, err)


def _move_aside_as_copy(path, filenames):
    """Move the pending downloads file at `path` (`filenames`: what its
    records name, None when it could not be parsed) aside as a copy, and
    delete the oldest copies beyond the last COPIES_KEPT. Returns (the
    copy's name, None), or (None, the error's name) when it cannot be moved.
    """
    data = _srv.ZIMI_DATA_DIR
    copy = _name_for_a_copy(data)
    try:
        os.replace(path, os.path.join(data, copy))
    except OSError as e:
        return None, type(e).__name__
    return _kept_as_copy(data, copy, filenames)


def _copy_aside(path, filenames):
    """Copy the pending downloads file at `path` (`filenames`: as
    _move_aside_as_copy) aside, leaving it where it is, and delete the
    oldest copies beyond the last COPIES_KEPT. Returns (the copy's name,
    None), or (None, the error's name) when it cannot be copied."""
    data = _srv.ZIMI_DATA_DIR
    copy = _name_for_a_copy(data)
    # A copy is written under a name no copy has first, so one cut short
    # (a full disk) never counts as one.
    copying = os.path.join(data, copy + ".part")
    try:
        shutil.copyfile(path, copying)
        os.replace(copying, os.path.join(data, copy))
    except OSError as e:
        _delete_cut_short(copying)
        return None, type(e).__name__
    return _kept_as_copy(data, copy, filenames)


def _name_for_a_copy(data):
    """A name for a copy set aside now, newer than every copy in `data`."""
    _load_copies()  # those named in the future renamed first, so this one is the newest
    return _new_copy_name(data)


def _kept_as_copy(data, copy, filenames):
    """Note the copy just set aside as `copy`, and delete the oldest copies
    beyond the last COPIES_KEPT; (its name, None)."""
    _copy_set_aside(copy, filenames)
    _prune_copies(data)
    return copy, None


def _new_copy_name(data):
    """A name for a copy of downloads.json set aside now, that nothing in
    `data` has."""
    stamp = time.strftime(_COPY_TIME_FORMAT, time.gmtime(_clock()))
    name, n = _COPY_PREFIX + stamp, 1
    while os.path.lexists(os.path.join(data, name)):
        n += 1
        name = "%s%s-%d" % (_COPY_PREFIX, stamp, n)
    return name


def _copy_set_aside_at(name):
    """When the copy called `name` was set aside (epoch seconds, with its
    place among copies set aside in the same second), or None when `name` is
    not one."""
    m = _COPY_NAME_RE.match(name)
    if not m:
        return None
    try:
        at = calendar.timegm(time.strptime(m.group(1), _COPY_TIME_FORMAT))
    except ValueError:
        return None
    return at, int(m.group(2) or 1)


def _copy_set_aside(name, filenames):
    """Note a copy just set aside (`filenames`: what its records name, None
    when it could not be parsed)."""
    with _copies_lock:
        if _copies is not None:
            _copies[name] = (filenames, _copy_set_aside_at(name)[0])


def _prune_copies(data):
    """Delete the oldest copies beyond the last COPIES_KEPT."""
    try:
        names = [n for n in os.listdir(data) if _copy_set_aside_at(n)]
    except OSError:
        return
    names.sort(key=_copy_set_aside_at)
    for name in names[: max(0, len(names) - COPIES_KEPT)]:
        copy = os.path.join(data, name)
        try:
            if os.path.isdir(copy) and not os.path.islink(copy):
                os.rmdir(copy)  # only an empty one: what is in a directory is not Zimi's to delete
            else:
                os.remove(copy)
        except OSError as e:
            log.debug("Old copy %s not deleted: %s", name, type(e).__name__)
            continue
        with _copies_lock:
            if _copies is not None:
                _copies.pop(name, None)


def _filenames_in_copy(path):
    """What the records of the copy at `path` name, or None when Zimi cannot
    parse it."""
    return _load_pending(path).filenames


def _load_copies():
    """Read the copies set aside into _copies, once a run (until
    _forget_pending_file). With Zimi's clock right (not before
    _CLOCK_FLOOR), one named more than a day later than it (a clock that
    was ahead when it was set aside) is renamed for now, so it keeps
    partials no longer than 7 days from when Zimi first found it, and is
    pruned as the copy it is; when it cannot be renamed, it counts as set
    aside now, this run, and the log says so. One named less than a day
    ahead keeps its name, and counts as set aside now. With the clock
    behind (a device that starts before its clock is set), none is
    renamed: one named for a time later than the clock counts as set aside
    no later than now or its file's time. A copy cut short (Zimi stopped
    while writing it, under its name and ".part": _copy_aside) is deleted;
    none is written before this, the run's first look."""
    global _copies
    with _copies_lock:
        if _copies is not None:
            return
        data = _srv.ZIMI_DATA_DIR
        try:
            names = os.listdir(data)
        except OSError:
            names = []
        for name in names:
            if name.endswith(".part") and _copy_set_aside_at(name[: -len(".part")]):
                _delete_cut_short(os.path.join(data, name))
        now = _clock()
        clock_right = now >= _CLOCK_FLOOR
        _copies = {}
        for when, name in sorted((_copy_set_aside_at(n), n) for n in names if _copy_set_aside_at(n)):
            filenames = _filenames_in_copy(os.path.join(data, name))
            at = when[0]
            if at > now:
                if not clock_right:
                    at = min(at, max(now, _changed_at(os.path.join(data, name))))
                else:
                    ahead, at = at - now, now
                    if ahead > _COPY_CLOCK_SLACK_SECONDS:
                        name = _renamed_for_now(data, name)
            _copies[name] = (filenames, at)


def _renamed_for_now(data, name):
    """Rename the copy called `name`, named for a time after now, for now;
    its name from now on (the one it had, when it cannot be renamed)."""
    renamed = _new_copy_name(data)
    try:
        os.replace(os.path.join(data, name), os.path.join(data, renamed))
    except OSError as e:
        log.warning(
            "%s is named for a time after now and could not be renamed (%s): it counts as set aside now",
            name,
            type(e).__name__,
        )
        return name
    log.info("%s is named for a time after now: it is renamed %s", name, renamed)
    return renamed


def _delete_cut_short(path):
    """Delete the copy cut short at `path` (a directory there stays)."""
    try:
        os.remove(path)
    except OSError as e:
        log.debug("Copy cut short %s not deleted: %s", os.path.basename(path), type(e).__name__)


def _changed_at(path):
    """When the file at `path` last changed (its data, or, where the system
    keeps it, its name: a move), as its own times say; 0 when it cannot be
    looked at."""
    try:
        seen = os.lstat(path)
    except OSError:
        return 0
    # Windows' st_ctime is when the file was made, which a save also is.
    return max(seen.st_mtime, seen.st_ctime)


def _kept_by_copies():
    """What the copies keep: (the filenames their records name, whether a
    copy Zimi could not parse keeps every partial)."""
    _load_copies()
    with _copies_lock:
        copies = list(_copies.values())
    now = _clock()
    named, keep_all = set(), False
    for filenames, at in copies:
        if filenames is None:
            keep_all = keep_all or now - at < UNPARSED_COPY_KEEPS_PARTIALS_SECONDS
        else:
            named |= filenames
    return named, keep_all


def _stat(path):
    """What os.stat says of `path`, or None when there is nothing there."""
    try:
        return os.stat(path)
    except OSError:
        return None


def _over_stamp(loaded):
    """What a downloads.json.new saved over the downloads.json Zimi found
    as `loaded` (a _Loaded, not missing) records of it ("over"), to tell at
    a later start whether that file is still as it was (_is_over): its
    bytes' sha-256 and size, which a copy or a disk mounted again keeps.
    None when Zimi could not read its bytes."""
    if loaded.raw is None:
        return None
    return {"sha256": hashlib.sha256(loaded.raw).hexdigest(), "size": len(loaded.raw)}


def _is_over(stamp, loaded):
    """Whether `stamp` (an "over" a downloads.json.new was saved with) is
    of downloads.json as Zimi read it now (`loaded`, a _Loaded)."""
    return stamp is not None and stamp == _over_stamp(loaded)


def _identity(seen):
    """Which file `seen` (what os.stat said, or None) describes: a save
    replaces the file with a new one, so this changes with every save."""
    return seen and (seen.st_dev, seen.st_ino, seen.st_size, seen.st_mtime_ns)


def classify_partials():
    """Split ZIM_DIR's ``*.zim.tmp`` partials into ``(protected, orphaned)``.

    Protection is *state-based*, never based on a file's age or size: a partial
    ``<name>.zim.tmp`` is protected only when a download record still wants it —
    an entry in the active table (including a failed-but-retryable one that the
    UI still shows a Retry button for; Retry resumes it from the partial via
    Range), a queued entry, or a pending entry that resumes on next start. A
    cancelled download is not protected: its partial is deleted when its
    download thread ends (at once, for a queued one; _remove_cancelled_partial). A
    bare ``.zim.tmp`` with no matching download record is *orphaned* — the only
    thing cleanup targets — regardless of how recent it is. Each list holds
    ``{filename, size_bytes, age_hours}`` dicts.
    """
    with _download_lock:
        # Include done-with-error entries: those are the "Download failed /
        # Retry" state, still tracked and resumable, so their partials stay
        # wanted. Only a cancelled download disowns its partial.
        wanted = {
            d["filename"]
            for d in _active_downloads.values()
            if not d.get("cancelled") and d.get("filename")
        }
        wanted |= {q["filename"] for q in _download_queue if q.get("filename")}
    listed = _pending_download_filenames()
    copied, keep_every = _kept_by_copies()
    # What it lists is not known just now, or a copy or a file left in place
    # may list any of them.
    keep_all = listed is None or keep_every or _pending_file == _BESIDE or _beside_run.left_unread
    wanted |= (listed or set()) | copied

    protected, orphaned = [], []
    try:
        names = os.listdir(_srv.ZIM_DIR)
    except OSError:
        return protected, orphaned
    now = time.time()
    for f in names:
        if not f.endswith(".zim.tmp"):
            continue
        fpath = os.path.join(_srv.ZIM_DIR, f)
        try:
            size = os.path.getsize(fpath)
            age_hours = (now - os.path.getmtime(fpath)) / 3600
        except OSError:
            continue
        info = {"filename": f, "size_bytes": size, "age_hours": round(age_hours, 1)}
        base = f[: -len(".tmp")]  # "<name>.zim.tmp" → "<name>.zim"
        if keep_all or base in wanted:
            protected.append(info)
        else:
            orphaned.append(info)
    return protected, orphaned


def _cancel_download(dl_id):
    """Cancel an active or queued download. Returns (status, code).

    status: "cancelling" | "removed" | "not_found" | "already_done"
    """
    with _download_lock:
        # Queued items: just drop
        for i, q in enumerate(_download_queue):
            if q["id"] == dl_id:
                del _download_queue[i]
                _remove_cancelled_partial(q)
                _persist_pending_downloads()
                return "removed", 200
        dl = _active_downloads.get(dl_id)
        if not dl:
            return "not_found", 404
        if dl.get("done"):
            return "already_done", 400
        dl["cancelled"] = True
        _persist_pending_downloads()
    return "cancelling", 200


def _remove_cancelled_partial(dl):
    """Delete the partial of `dl`, a cancelled download no thread is writing,
    unless another download of the same file has taken it up since (a
    Download click right after Cancel). Callers hold _download_lock."""
    if _live_download_id_locked(dl["filename"]):
        return
    try:
        os.remove(dl["dest"] + ".tmp")
    except FileNotFoundError:
        pass  # none yet, or already renamed into place
    except OSError as e:
        log.warning("Partial of cancelled %s not deleted: %s", loggable(dl["filename"]), type(e).__name__)


def _start_scheduled_now(dl_id):
    """Override the schedule for one queued item: start it now if a slot is
    free, else clear its ``scheduled`` marker so it drains like any normal
    queued download. Returns (status, code).

    status: "started" | "queued" | "already_active" | "not_found"
    """
    with _download_lock:
        for i, q in enumerate(_download_queue):
            if q["id"] == dl_id:
                q.pop("scheduled", None)
                if _active_count() < _max_concurrent():
                    _download_queue.pop(i)
                    _launch_download(q)
                    _persist_pending_downloads()
                    return "started", 200
                _persist_pending_downloads()
                return "queued", 200
        dl = _active_downloads.get(dl_id)
        if dl and not dl.get("done"):
            return "already_active", 200
    return "not_found", 404


def _switch_to_direct(dl_id):
    """Abandon the BitTorrent transfer for an active download and pull it
    over HTTP instead. Returns (status, code).

    status: "switching" | "not_found" | "already_done" | "not_bt"

    Cooperative, like _cancel_download: sets a flag the BT poll loop observes
    and then bails to the HTTP mirror loop. A no-op for downloads that aren't
    currently on the BT transport.
    """
    with _download_lock:
        dl = _active_downloads.get(dl_id)
        if not dl:
            return "not_found", 404
        if dl.get("done"):
            return "already_done", 400
        if dl.get("_source") != "bt":
            return "not_bt", 400
        dl["switch_direct"] = True
    return "switching", 200


def _set_hand_pick(dl, url, locked):
    """`url` is the hand pick now, locked or not."""
    dl["_hand_picked"] = url
    dl["mirror_locked"] = locked


def _clear_hand_pick(dl):
    """The hand pick is over, and the lock with it: the lock ends with the pick."""
    _set_hand_pick(dl, None, False)


def _where_it_is(dl):
    """The download mirror the download is on, shown on, or will start on (a
    hand pick saved before a restart), or None."""
    return dl.get("_connected_to") or dl.get("_mirror_url") or dl.get("_hand_picked")


def _lock_where(dl, target, locked):
    """Lock on, or off, for `target`, which counts as hand-picked from then on;
    with no target, nothing to lock."""
    if target:
        _set_hand_pick(dl, target, locked)
    else:
        _clear_hand_pick(dl)


def _next_move(dl):
    """The download mirror a mirror move asked for goes to, or None, and
    why, when Zimi made the move on its own ("slow"), else None.

    For Fastest, every download mirror is timed again. The move stays asked
    for while that probe runs, so a Lock or a pick meanwhile applies to where
    the download goes: a pick replaces it, and a Lock locks the winner.
    """
    with _download_lock:  # read and taken together: a click cannot land between
        move_to = dl.pop("_move_to", None)
        reason = dl.pop("_move_reason", None)  # a move Zimi made on its own says why
        if move_to != "fastest":
            return move_to, reason
        dl["_move_to"] = move_to  # stays asked for while its probe runs
        dl["_fastest_probe"] = True
    winner = None
    try:
        dl["mirrors"] = _rank_download_mirrors(dl, asked=True)
        dropped = dl.get("_mirror_dropped", ())
        winner = next((u for u in dl["mirrors"] if u not in dropped), None)
    except Exception as e:
        # Like the probe at the start: never fails the download or costs it
        # its bytes. It stays where it is.
        log.debug("mirror probe failed for %s: %r", dl["filename"], e)
    with _download_lock:
        dl.pop("_fastest_probe", None)
        move_to = dl.pop("_move_to", None)
        if move_to != "fastest":
            return move_to, None  # changed while the probe ran
        if not dl.pop("_lock_next", False):
            return winner, None
        # Lock ticked before the probe ended: on the winner, or with none,
        # where the download stays; never on nothing.
        _lock_where(dl, winner or _where_it_is(dl), True)
        _persist_pending_downloads()
    return winner, None


def _to_front(url, urls):
    """`urls` with `url` moved to the front, the rest in their order."""
    return [url] + [u for u in urls if u != url]


def _lock_where_going(dl, locked):
    """Lock on, or off, for the download mirror in use, or the one a move
    asked for is going to (after Fastest, whichever its probe finds)."""
    going = dl.get("_move_to")
    if going == "fastest":
        if not locked:
            dl.pop("_lock_next", None)
            _clear_hand_pick(dl)  # Fastest left no hand pick
            return
        dl["_lock_next"] = True
        # Until the probe picks, locked where the download is: a restart
        # meanwhile keeps the lock there rather than lose it.
        going = None
    else:
        dl.pop("_lock_next", None)
    _lock_where(dl, going or _where_it_is(dl), locked)


def _wake_read(dl):
    """A running download blocked in a read (a stalled download mirror) is
    woken at once to make its mirror move; a paused one moves on resume."""
    sock = dl.get("_reading")
    if sock is not None and not dl.get("paused"):
        dl["_woken"] = True
        try:
            # The plain socket's shutdown: the TLS layer is left to the reader.
            socket.socket.shutdown(sock, socket.SHUT_RDWR)
        except OSError:
            pass


def _change_mirror(dl_id, mirror, locked=None):
    """Move a running HTTP download to another of its download mirrors (a
    mirror move). Returns (status, code).

    status: "moving" | "not_found" | "already_done" | "not_http" | "not_listed"
    | "bad_lock" | "nothing_asked"

    `mirror` None with `locked` true or false: Lock alone, on the download
    mirror in use, or the one a move asked for is going to.

    Cooperative, like _switch_to_direct: sets a flag the read loop observes;
    the download carries on from its verified bytes on the new mirror.
    """
    with _download_lock:
        dl = _active_downloads.get(dl_id)
        if not dl:
            return "not_found", 404
        if dl.get("done"):
            return "already_done", 400
        if dl.get("_source", "http") not in ("", "http") or not dl.get("_metalink"):
            # Only a Kiwix HTTP download has download mirrors to move between.
            return "not_http", 400
        if locked is not None and not isinstance(locked, bool):
            return "bad_lock", 400
        if mirror is None and locked is None:
            return "nothing_asked", 400
        if mirror is None:
            _lock_where_going(dl, locked)
            _persist_pending_downloads()
            return "moving", 200
        if mirror != "fastest" and (
            mirror not in dl.get("mirrors", []) or mirror in dl.get("_mirror_dropped", ())
        ):
            # A download mirror that sent a bad piece is never asked again.
            return "not_listed", 400
        # A move the person asks for is no move Zimi made on its own: the
        # notice of the last one goes, and a slow move not yet made is off.
        dl["last_move"] = None
        dl.pop("_move_reason", None)
        if mirror == "fastest":
            # The fastest is Zimi's pick, not a hand pick: nothing to lock.
            # A probe already running is that test: no second one.
            if not dl.get("probing"):
                dl["_move_to"] = mirror
                _wake_read(dl)
            elif dl.get("_fastest_probe") or dl.get("_slow_probe"):
                # Fastest's own probe: its winner, after a pick meanwhile.
                # The slow-mirror rule's probe tests only the unmeasured: once
                # it ends, Fastest tests them all and moves to its winner.
                dl["_move_to"] = mirror
            else:
                # The probe a download starts with is that test: its ranking
                # decides, and a pick meanwhile is off.
                dl.pop("_move_to", None)
            # A pick Fastest calls off is shown no longer: the download mirror
            # the bytes come from is (none, before the first connection).
            if dl.get("_connected_to"):
                dl["_mirror_url"] = dl["_connected_to"]
            else:
                dl.pop("_mirror_url", None)
            dl.pop("_lock_next", None)
            _clear_hand_pick(dl)
        else:
            in_use = mirror == dl.get("_connected_to")
            if in_use and not dl.get("_woken"):
                dl.pop("_move_to", None)  # picked again: a move asked for is off
            else:
                # (the one in use, once a move has woken its read, reconnects
                # rather than count the cut as its failure)
                dl["_move_to"] = mirror
                _wake_read(dl)
            dl.pop("_lock_next", None)
            # Shown as the one in use at once, though a paused download moves
            # only when it resumes.
            dl["_mirror_url"] = mirror
            # (Lock left out: it stays as it is)
            _set_hand_pick(dl, mirror, dl.get("mirror_locked", False) if locked is None else locked)
        _persist_pending_downloads()  # a restart keeps the pick and its lock
    return "moving", 200


KIWIX_OPDS_BASE = "https://library.kiwix.org/catalog/search"

# Server-side catalog cache: {cache_key: (timestamp, total, items)}
_opds_cache = {}
_opds_lock = threading.Lock()
_OPDS_CACHE_TTL = 86400  # 24 hours — catalog changes rarely
_OPDS_DISK_KEYS_MAX = 40  # main browse pages; enough for full offline browse

# Post-world resilience: the last good catalog persists to disk and is
# served (marked stale) when Kiwix is unreachable — the library must stay
# browsable with zero internet. When a stale copy was served, this holds
# its fetch timestamp for the API response.
_catalog_stale_ts = None
_opds_disk_loaded = False

# Stale-while-revalidate: cache keys with a background refresh in flight, so
# concurrent requests for the same stale page share one Kiwix round trip
# instead of stampeding it. `_OPDS_BG_REFRESH` is a test seam — set False to
# keep the stale-serve path fully synchronous (no threads spawned).
_opds_refreshing = set()
_OPDS_BG_REFRESH = True

# HTTP validators (ETag / Last-Modified) per catalog cache key, plus any
# server-granted TTL longer than ours. With a cached body to fall back on,
# a stale page revalidates with a conditional GET and a 304 answer costs
# Kiwix a header exchange instead of a full ~570 KB page. Kept in a sidecar
# file so the on-disk catalog cache format stays unchanged.
_opds_validators = {}

# After a failed Kiwix round trip, hold off background revalidation for a
# cooldown window: stale-serving callers would otherwise re-kick a doomed
# refresh on every request while Kiwix (or the network) is down.
_opds_last_fail = 0.0
_OPDS_FAIL_COOLDOWN = 300  # seconds

# The standing 12h maintenance refresh only runs for instances that actually
# consume the catalog: Mirror mode, auto-update, or a user who browsed the
# catalog recently. An idle unattended Zimi makes zero kiwix.org requests.
_catalog_last_used = 0.0
_CATALOG_USED_WINDOW = 7 * 86400  # a week of quiet = stop standing refreshes


def _catalog_cache_path():
    return os.path.join(_srv.ZIMI_DATA_DIR, "catalog_cache.json")


def _validators_path():
    return os.path.join(_srv.ZIMI_DATA_DIR, "catalog_validators.json")


def _load_opds_disk_cache():
    """Merge the persisted catalog into the in-memory cache once."""
    global _opds_disk_loaded
    if _opds_disk_loaded:
        return
    _opds_disk_loaded = True
    try:
        with open(_catalog_cache_path(), encoding="utf-8") as f:
            data = json.load(f)
        with _opds_lock:
            for key, (ts, total, items) in data.items():
                _opds_cache.setdefault(key, (ts, total, items))
        if data:
            log.info("Catalog cache loaded from disk (%d queries)", len(data))
    except (OSError, ValueError):
        pass
    try:
        with open(_validators_path(), encoding="utf-8") as f:
            vals = json.load(f)
        with _opds_lock:
            for key, v in vals.items():
                if isinstance(v, dict):
                    _opds_validators.setdefault(key, v)
    except (OSError, ValueError):
        pass


def _is_browse_key(key):
    """Main catalog browse pages (empty query) — the offline backbone."""
    return key.startswith("|")


def _persist_opds_cache():
    """Write cache entries to disk (atomic, size-capped). Browse pages are
    the offline catalog backbone — they persist ahead of one-off search
    keys regardless of freshness, or heavy searching would quietly evict
    the post-world copy."""
    try:
        with _opds_lock:
            entries = list(_opds_cache.items())
        entries.sort(key=lambda kv: (not _is_browse_key(kv[0]), -kv[1][0]))
        kept = dict(entries[:_OPDS_DISK_KEYS_MAX])
        _srv._atomic_write_json(_catalog_cache_path(), kept)
        # Validators only matter for pages we still hold a body for; prune
        # to the persisted set so the sidecar cannot grow unbounded.
        with _opds_lock:
            vals = {k: v for k, v in _opds_validators.items() if k in kept}
        _srv._atomic_write_json(_validators_path(), vals)
    except OSError as e:
        log.debug("catalog cache persist failed: %s", e)


def _catalog_zim_urls(items):
    """filename -> canonical .zim URL for catalog items. Kiwix advertises
    mirrored .meta4 links, sometimes with query strings — strip both so the
    basename matches the installed file exactly. (Shared by the magnet
    manifest, mirror sync, and the torrent archive — this mapping used to
    be copy-pasted at all three sites.)"""
    urls = {}
    for it in items or []:
        u = (it.get("download_url") or "").split("?")[0]
        if u.endswith(".meta4"):
            u = u[: -len(".meta4")]
        if u.endswith(".zim"):
            urls[os.path.basename(u)] = u
    return urls


def _cached_catalog_zim_urls():
    """The filename -> .zim URL map answerable with ZERO network: the union
    of every catalog browse page already cached (memory or the persisted
    disk copy), stale included. This is the stale-only sibling of
    _fetch_kiwix_catalog — that function always falls through to a fetch on
    a cold or expired cache, which is exactly what background machinery
    must never trigger. Reading all cached browse pages (not just page 0)
    also covers installs whose entry sits past the first 500 catalog items,
    which the old single-page lookup silently missed."""
    _load_opds_disk_cache()
    with _opds_lock:
        pages = [v for k, v in _opds_cache.items() if _is_browse_key(k)]
    urls = {}
    for _ts, _total, items in pages:
        urls.update(_catalog_zim_urls(items))
    return urls


def _kick_magnet_resolution():
    """A catalog page was just fetched over the network for a real reason
    (user browsing, auto-update, mirror sync, a wanted maintenance
    refresh). That is the polite moment to also resolve missing magnets:
    the instance is demonstrably not idle, and the freshly cached page is
    the URL source, so no extra catalog request is ever made. Runs the
    paced .torrent downloads in a background thread so the catalog caller
    never waits on them; the guards stay synchronous and cheap (one glob,
    one small JSON read) so instances with nothing missing — and the test
    suite's ZIM-less fixtures — never spawn a thread at all. Returns the
    Thread when one was started (test seam), else None."""
    from zimi import p2p as _p2p

    if _magnets_ensured or not _p2p.is_torrent_enabled():
        return None
    manifest = _get_torrent_metadata()
    if not any(
        not (manifest.get(os.path.basename(p)) or {}).get("info_hash")
        for p in glob.glob(os.path.join(_srv.ZIM_DIR, "*.zim"))
    ):
        return None

    def _run():
        try:
            ensure_magnets_for_installed(network_ok=True)
        except Exception as e:
            log.debug("magnet piggyback failed: %s", e)

    t = threading.Thread(target=_run, daemon=True, name="magnet-resolve")
    t.start()
    return t


def _thumb_dir():
    """Lazily create and return thumbnail cache directory."""
    d = os.path.join(_srv.ZIMI_DATA_DIR, "thumbs")
    os.makedirs(d, exist_ok=True)
    return d


_THUMB_MAX_BYTES = 2 * 1024 * 1024  # ceiling on one cached catalog thumbnail


def _fetch_thumb(url):
    """Fetch a thumbnail from Kiwix, caching to disk. Returns (bytes, content_type) or (None, None)."""
    # Only allow library.kiwix.org
    if not url.startswith("https://library.kiwix.org/"):
        return None, None
    # Use URL hash as filename
    import hashlib as _hl

    key = _hl.md5(url.encode()).hexdigest()
    cache_path = os.path.join(_thumb_dir(), key)
    meta_path = cache_path + ".meta"
    # Serve from disk cache if exists
    if os.path.exists(cache_path) and os.path.exists(meta_path):
        with open(meta_path, encoding="utf-8") as f:
            ct = f.read().strip() or "image/png"
        with open(cache_path, "rb") as f:
            return f.read(), ct
    # Cache miss means the network, so the air-gap switch decides here — the
    # catalog grid asks for dozens of these at once, and ZIMI_OFFLINE promises
    # no packets leave the box, not that they leave and time out.
    from zimi import p2p as _p2p

    if _p2p.is_offline():
        log.debug("Offline: skipping thumbnail fetch for %s", loggable(url))
        return None, None
    # Fetch from Kiwix. Follow redirects only within *.kiwix.org (Kiwix
    # redirects library → opds); a redirect off-Kiwix is blocked (SSRF).
    try:
        opener = _KIWIX_REDIRECT_OPENER
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with opener.open(req, timeout=10) as resp:
            ct = resp.headers.get("Content-Type", "image/png")
            # Only serve image content types
            if not ct.startswith("image/"):
                return None, None
            # Read one byte past the ceiling so an oversized body is detected
            # and dropped rather than written into the cache dir.
            data = resp.read(_THUMB_MAX_BYTES + 1)
            if len(data) > _THUMB_MAX_BYTES:
                log.debug(
                    "Thumbnail over %d bytes, dropped: %s",
                    _THUMB_MAX_BYTES,
                    loggable(url),
                )
                return None, None
        # Write to disk cache
        with open(cache_path, "wb") as f:
            f.write(data)
        with open(meta_path, "w", encoding="utf-8") as f:
            f.write(ct)
        return data, ct
    except Exception as e:
        log.debug("Failed to fetch thumbnail from %s: %s", loggable(url), loggable(e))
        return None, None


def _clear_thumb_cache():
    """Remove all cached thumbnails."""
    d = os.path.join(_srv.ZIMI_DATA_DIR, "thumbs")
    if os.path.isdir(d):
        shutil.rmtree(d, ignore_errors=True)


def _kick_catalog_refresh(query, lang, count, start, _internal=False):
    """Spawn at most one background thread per cache key to revalidate a stale
    catalog page against Kiwix. Concurrent callers hitting the same stale page
    share the single in-flight refresh — no thundering herd on Kiwix. No-op
    when background refresh is disabled, and backs off for a cooldown after a
    failed round trip so an outage is not retried hot on every stale serve."""
    if not _OPDS_BG_REFRESH:
        return
    from zimi import p2p as _p2p

    # ZIMI_OFFLINE promises no packets leave the box: what is here is served
    # and nothing goes to check it.
    if _p2p.is_offline():
        return
    if time.time() - _opds_last_fail < _OPDS_FAIL_COOLDOWN:
        return
    cache_key = f"{query}|{lang}|{count}|{start}"
    with _opds_lock:
        if cache_key in _opds_refreshing:
            return
        _opds_refreshing.add(cache_key)

    def _run():
        try:
            _fetch_kiwix_catalog(
                query, lang, count, start, _background=True, _internal=_internal
            )
        except Exception as e:
            log.debug("background catalog refresh failed: %s", e)
        finally:
            with _opds_lock:
                _opds_refreshing.discard(cache_key)

    threading.Thread(target=_run, name="catalog-refresh", daemon=True).start()


# ── The full catalog, and where it comes from ──────────────────────────────
#
# Three states, and a person is always in exactly one:
#
#   never online          the snapshot that ships in the package
#   online once, now not  the cached catalog, dated
#   online                the live fetch
#
# The handover is one rule: a successful live fetch replaces the cache
# WHOLESALE, and the cache outranks the shipped snapshot from then on. The
# snapshot is never written to, never merged into, and never consulted again
# once a cache exists. Eric, 2026-09-16: "we update on first load or when first
# getting internet seamlessly and store the new cache instead."
#
# Merging would be worse than either: a library half of which is six months old
# with nothing to say which half.
#
# This is separate from the page cache above (catalog_cache.json), which keys
# on query+offset and is capped at 40 keys. That is a cache of REQUESTS, so
# what survives offline depends on which pages somebody happened to browse. The
# full catalog is one file, written once, holding every entry.


def _full_catalog_path():
    return os.path.join(_srv.ZIMI_DATA_DIR, "catalog_full.json")


def persist_full_catalog(items):
    """Write the whole catalog to disk, replacing whatever was there.

    Called after a successful full fetch. Best-effort: a machine that cannot
    write its data directory still browses fine from the live fetch, it just
    will not survive going offline.
    """
    if not items:
        return False
    path = _full_catalog_path()
    try:
        _srv._atomic_write_json(
            path,
            {"fetched_at": time.time(), "count": len(items), "items": items},
        )
    except (OSError, ValueError) as e:
        log.debug("could not cache the full catalog: %s", e)
        return False
    # _atomic_write_json logs and returns on failure rather than raising, so
    # the only honest way to report success is to look. Claiming a cache that
    # is not there would promise offline survival this machine does not have.
    if not os.path.exists(path):
        return False
    log.info("Full catalog cached (%d entries)", len(items))
    return True


def _load_full_catalog():
    """(items, fetched_at) from disk, or (None, 0)."""
    try:
        with open(_full_catalog_path(), encoding="utf-8") as f:
            data = json.load(f)
        items = data.get("items")
        if isinstance(items, list) and items:
            return items, float(data.get("fetched_at") or 0)
    except (OSError, ValueError, TypeError):
        pass
    return None, 0


def maybe_persist_full_catalog(total):
    """Assemble the whole catalog out of the page cache and write it down.

    Costs no network. The browse pages the UI just walked are already in
    ``_opds_cache``, so once they cover ``total`` entries the full catalog can
    be stitched together from memory and persisted. That is what makes a
    machine that is online once stay useful forever after.

    Runs on the caller's thread only long enough to notice it has everything;
    the write itself is small and atomic. Returns True when it wrote.
    """
    if not total:
        return False
    with _opds_lock:
        pages = [
            (key, entry) for key, entry in _opds_cache.items() if _is_browse_key(key)
        ]
    seen, items = set(), []
    for _key, (_ts, _total, page_items) in pages:
        for item in page_items or []:
            name = item.get("name")
            if name and name not in seen:
                seen.add(name)
                items.append(item)
    # Only when the cache genuinely covers the catalog. A partial write would
    # be worse than none: it would satisfy offline_catalog() forever with half
    # a library and no sign that it was half.
    if len(items) < total:
        return False
    return persist_full_catalog(items)


def _offline_catalog_stamped():
    """The best catalog available without touching the network.

    Returns ``(items, source, as_of, stamp)`` where stamp is the epoch seconds
    of what it hands back (when the cache was fetched, or the snapshot's build
    date; 0 when unknown), found from the same one read, and source is "cache", "snapshot" or
    "none", and as_of is an ISO date for the UI to show, or "".

    Cache first, always: it is the fresher of the two and it is what the
    handover rule promises. The snapshot is the floor, not a supplement.
    """
    items, fetched_at = _load_full_catalog()
    if items:
        as_of = ""
        if fetched_at:
            as_of = datetime.datetime.fromtimestamp(fetched_at).date().isoformat()
        return items, "cache", as_of, fetched_at

    from zimi import catalog_snapshot

    if catalog_snapshot.available():
        # The snapshot stores an icon's CONTENT HASH, not a URL: the URL it
        # came from points at a server this machine cannot reach, which is the
        # whole situation. Hand the UI a local path instead, so the same
        # rendering code works without knowing where the catalog came from.
        #
        # Copied, not mutated: entries() returns the module's own list.
        shipped = []
        for entry in catalog_snapshot.entries():
            item = dict(entry)
            digest = item.pop("icon", "")
            if digest:
                item["icon_url"] = "/catalog-icon/" + digest
            shipped.append(item)
        built = catalog_snapshot.built_at()
        stamp = 0
        if built:
            try:
                stamp = datetime.datetime.fromisoformat(built).timestamp()
            except ValueError:
                pass
        return shipped, "snapshot", built, stamp
    return [], "none", "", 0


def offline_catalog():
    """``(items, source, as_of)`` of the best catalog without the network (see _offline_catalog_stamped)."""
    items, source, as_of, _stamp = _offline_catalog_stamped()
    return items, source, as_of


def _offline_catalog_stamp():
    """Epoch seconds of the catalog offline_catalog() would hand back: when the
    cache was fetched, or the snapshot's build date. 0 when unknown."""
    return _offline_catalog_stamped()[3]


def _offline_catalog_matching_stamped(query):
    """``(items, stamp)``: the catalog on disk (or the package's snapshot),
    narrowed to `query`, and its stamp, from one read."""
    items, _source, _as_of, stamp = _offline_catalog_stamped()
    if not query:
        return items, stamp
    needle = query.lower()
    return [
        it
        for it in items
        if needle in str(it.get("title", "")).lower()
        or needle in str(it.get("name", "")).lower()
    ], stamp


def _offline_catalog_matching(query):
    """The catalog on disk (or the package's snapshot), narrowed to `query`."""
    return _offline_catalog_matching_stamped(query)[0]


def _fetch_kiwix_catalog(
    query="", lang="eng", count=20, start=0, _background=False, _internal=False
):
    """Fetch and parse the Kiwix OPDS catalog. Returns (total, items, error).
    Results are cached server-side (24h TTL) to avoid hammering Kiwix.

    Politeness: requests go out gzip-encoded (a 500-entry page is ~44 KB
    compressed vs ~570 KB raw) and, when a cached body exists, conditionally
    (If-None-Match / If-Modified-Since). Kiwix's Varnish answers 304 when
    nothing changed, so a routine revalidation costs them almost nothing.
    A server Cache-Control max-age longer than our TTL is honored.
    `_internal=True` marks machinery calls (maintenance, auto-update, magnet
    manifest, mirror archive) so they neither count as user catalog activity
    nor trigger the thumbnail prefetch.

    Stale-while-revalidate: when a cached copy exists but has expired, the
    stale copy is returned *immediately* (marked stale for the client) and a
    single background thread revalidates it against Kiwix, so the catalog UI
    never blocks on a NAS→Kiwix round trip. A cold cache (no copy at all) still
    fetches synchronously. Background refreshes pass `_background=True` to skip
    the stale-serve shortcut and actually hit the network."""
    global _catalog_stale_ts, _opds_last_fail, _catalog_last_used
    _load_opds_disk_cache()
    if not _background and not _internal:
        # A real consumer (catalog UI via /manage/catalog) touched the
        # catalog: keep the standing maintenance refresh alive for a while.
        _catalog_last_used = time.time()
    cache_key = f"{query}|{lang}|{count}|{start}"
    serve_stale = None
    with _opds_lock:
        cached = _opds_cache.get(cache_key)
        validators = dict(_opds_validators.get(cache_key) or {})
        if cached:
            ts, total, items = cached
            # Honor a server-granted TTL when it is longer than our default
            # (today Kiwix sends max-age=0, so this is our 24h).
            ttl = max(_OPDS_CACHE_TTL, validators.get("ttl") or 0)
            if time.time() - ts < ttl:
                _catalog_stale_ts = None
                return total, items, None
            # Expired but present. Foreground callers get it instantly
            # (stale-while-revalidate); a background refresh falls through to
            # actually re-fetch. Expired entries are kept as the offline
            # fallback — deleted only once a fresh fetch replaces them.
            if not _background:
                _catalog_stale_ts = ts
                serve_stale = (total, items)
        # Cap: evict only one-off search keys. Browse pages are the
        # offline catalog and must survive any amount of searching.
        if len(_opds_cache) > 100:
            for k in [k for k in _opds_cache if not _is_browse_key(k)]:
                del _opds_cache[k]

    if serve_stale is not None:
        # Hand back the stale copy now; revalidate in the background.
        _kick_catalog_refresh(query, lang, count, start, _internal=_internal)
        return serve_stale[0], serve_stale[1], None

    if not _background and not _internal:
        # Cold: nothing cached for this page yet. The catalog on disk (or the
        # snapshot in the package) answers now and the live one is fetched
        # behind it, the same stale-while-revalidate as an expired page. The
        # first browse used to wait on Kiwix (Eric: "if catalog is baked in
        # and cached why did it take a while when I clicked maps").
        fallback, fallback_stamp = _offline_catalog_matching_stamped(query)
        if fallback:
            _catalog_stale_ts = fallback_stamp or time.time()
            _kick_catalog_refresh(query, lang, count, start, _internal=_internal)
            return len(fallback), fallback[start : start + count], None

    from zimi import p2p as _p2p

    if _p2p.is_offline():
        # The network is not an option: the snapshot answers (matched as the
        # cold path above matches it), or nothing does.
        fallback = _offline_catalog_matching(query)
        return (
            len(fallback),
            fallback[start : start + count],
            None if fallback else "offline",
        )

    params = {"count": str(count), "start": str(start)}
    if query:
        params["q"] = query
    if lang:
        params["lang"] = lang
    url = KIWIX_OPDS_BASE + "?" + urlencode(params)

    headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "gzip"}
    if cached:
        # Only revalidate when a cached body exists to fall back on; a 304
        # with nothing cached would leave us empty-handed.
        if validators.get("etag"):
            headers["If-None-Match"] = validators["etag"]
        if validators.get("last_modified"):
            headers["If-Modified-Since"] = validators["last_modified"]
    try:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=15, context=_srv.SSL_CTX) as resp:
            xml_bytes = resp.read()
            resp_headers = getattr(resp, "headers", None)
        if (
            resp_headers is not None
            and (resp_headers.get("Content-Encoding") or "").lower() == "gzip"
        ):
            xml_bytes = gzip.decompress(xml_bytes)
        if resp_headers is not None:
            _note_opds_response_headers(cache_key, resp_headers)
    except urllib.error.HTTPError as e:
        if e.code == 304 and cached:
            # Not modified: the cached copy is still current. Refresh its
            # TTL and keep serving it; Kiwix paid only a header exchange.
            ts, total, items = cached
            with _opds_lock:
                _opds_cache[cache_key] = (time.time(), total, items)
            _catalog_stale_ts = None
            _persist_opds_cache()
            # A 304 is still a real network round trip made for a real
            # reason — as valid a piggyback moment as a 200 (below).
            _kick_magnet_resolution()
            return total, items, None
        _opds_last_fail = time.time()
        log.warning("OPDS fetch failed: %s", e)
        if cached:
            ts, total, items = cached
            _catalog_stale_ts = ts
            log.info("Serving stale catalog from %s", time.ctime(ts))
            return total, items, None
        return 0, [], "Catalog fetch failed"
    except Exception as e:
        _opds_last_fail = time.time()
        log.warning("OPDS fetch failed: %s", e)
        if cached:
            # Offline: a day-old catalog beats an error page (post-world:
            # this is how the library stays browsable with no internet).
            ts, total, items = cached
            _catalog_stale_ts = ts
            log.info("Serving stale catalog from %s", time.ctime(ts))
            return total, items, None
        return 0, [], "Catalog fetch failed"

    # Parse OPDS (Atom) XML
    ns = {
        "atom": "http://www.w3.org/2005/Atom",
        "opds": "http://opds-spec.org/2010/catalog",
        "dc": "http://purl.org/dc/terms/",
    }
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError as e:
        log.warning("OPDS parse failed: %s", e)
        return 0, [], "Catalog parse failed"

    # Total results — Kiwix puts this in the Atom namespace (not OpenSearch)
    atom_ns = ns["atom"]
    total_el = root.find(f"{{{atom_ns}}}totalResults")
    if total_el is None:
        total_el = root.find(".//{http://a9.com/-/spec/opensearch/1.1/}totalResults")
    try:
        total = int(total_el.text or "0") if total_el is not None else 0
    except (ValueError, TypeError):
        total = 0

    # Build set of installed filename bases (date-stripped) for accurate matching
    local_bases = set()
    from zimi import libfolders

    # A ZIM in another program's folder is installed too: the catalog says so
    # instead of offering a second copy of it.
    for path in glob.glob(os.path.join(_srv.ZIM_DIR, "*.zim")) + libfolders.zim_paths():
        base, _ = _srv._extract_zim_date(os.path.basename(path))
        local_bases.add(base.lower())
    items = []
    for entry in root.findall("atom:entry", ns):
        name = ""
        title = ""
        summary = ""
        language = ""
        category = ""
        author = ""
        date = ""
        article_count = 0
        media_count = 0
        size_bytes = 0
        download_url = ""
        icon_url = ""

        # Most fields are in the Atom namespace (default)
        _t = lambda tag: entry.findtext(f"{{{atom_ns}}}{tag}") or ""
        name = _t("name")
        title = _t("title")
        summary = _t("summary")
        language = _t("language")
        category = _t("category")
        try:
            article_count = int(_t("articleCount"))
        except (ValueError, TypeError):
            pass
        try:
            media_count = int(_t("mediaCount"))
        except (ValueError, TypeError):
            pass

        # Author is nested: <author><name>...</name></author>
        author_el = entry.find("atom:author/atom:name", ns)
        if author_el is not None and author_el.text and author_el.text != "-":
            author = author_el.text

        # Date from dc:issued
        date_el = entry.find("dc:issued", ns)
        if date_el is not None and date_el.text:
            date = date_el.text[:10]  # Just YYYY-MM-DD

        for link in entry.findall("atom:link", ns):
            rel = link.get("rel", "")
            href = link.get("href", "")
            ltype = link.get("type", "")
            if (
                rel == "http://opds-spec.org/acquisition/open-access"
                and ltype == "application/x-zim"
            ):
                download_url = href
                try:
                    size_bytes = int(link.get("length", "0"))
                except (ValueError, TypeError):
                    pass
            elif rel == "http://opds-spec.org/image/thumbnail":
                icon_url = (
                    "https://library.kiwix.org" + href if href.startswith("/") else href
                )
        # The icon shipped with the snapshot loads at once and offline; the
        # live one is one round trip to Kiwix per picture.
        from zimi import catalog_snapshot

        shipped_icon = catalog_snapshot.icon_for(name)
        if shipped_icon:
            icon_url = "/catalog-icon/" + shipped_icon

        # Determine if installed by matching download URL filename against local ZIMs
        installed = False
        if download_url:
            dl_fn = download_url.split("/")[-1]
            dl_base, _ = _srv._extract_zim_date(dl_fn)
            installed = dl_base.lower() in local_bases

        # Normalize language to 2-letter codes (OPDS uses 3-letter)
        if language:
            norm_parts = []
            for lp in language.split(","):
                lp = lp.strip().lower()
                if lp:
                    norm_parts.append(_srv._ISO639_3_TO_1.get(lp, lp))
            language = ",".join(norm_parts)
        items.append(
            {
                "name": name,
                "title": title,
                "summary": summary,
                "language": language,
                "category": category,
                "author": author,
                "date": date,
                "article_count": article_count,
                "media_count": media_count,
                "size_bytes": size_bytes,
                "download_url": download_url,
                "icon_url": icon_url,
                "installed": installed,
            }
        )

    with _opds_lock:
        _opds_cache[cache_key] = (time.time(), total, items)
    _catalog_stale_ts = None
    _persist_opds_cache()
    if not _internal:
        # Warm thumbnails only off user-facing fetches; headless machinery
        # (maintenance, auto-update) should not pull images nobody views.
        _prefetch_thumbs(items)
    # The catalog just crossed the network for a real reason — resolve any
    # missing magnets off the back of it (never triggers its own catalog
    # fetch; see _kick_magnet_resolution). Deliberately NOT on the
    # stale-serve or failure paths above: those make no successful network
    # contact, so they earn no follow-on traffic.
    _kick_magnet_resolution()
    return total, items, None


def _note_opds_response_headers(cache_key, headers):
    """Record HTTP validators and any server-granted TTL for a catalog page.

    Kiwix's Varnish sends an ETag and max-age=0/must-revalidate today; if it
    ever grants a max-age longer than our 24h TTL we honor theirs instead."""
    try:
        val = {}
        etag = headers.get("ETag")
        if etag:
            val["etag"] = etag
        lm = headers.get("Last-Modified")
        if lm:
            val["last_modified"] = lm
        m = re.search(r"max-age=(\d+)", headers.get("Cache-Control") or "")
        if m and int(m.group(1)) > _OPDS_CACHE_TTL:
            val["ttl"] = int(m.group(1))
        with _opds_lock:
            if val:
                _opds_validators[cache_key] = val
            else:
                _opds_validators.pop(cache_key, None)
    except Exception as e:
        log.debug("catalog validator capture failed: %s", e)


def _catalog_refresh_wanted():
    """Does this instance actually consume a fresh catalog?"""
    from zimi import p2p as _p2p

    if _p2p.is_torrent_enabled() and _p2p.is_mirror_enabled():
        return True  # mirrors hold the full catalog plus the torrent archive
    if getattr(_srv, "_auto_update_enabled", _auto_update_enabled):
        return True  # update checks match installed ZIMs against the catalog
    return (time.time() - _catalog_last_used) < _CATALOG_USED_WINDOW


def maintenance_catalog_refresh():
    """Standing 12h catalog upkeep, gated on actual need.

    Idle instances (no Mirror mode, no auto-update, catalog not browsed in a
    week) skip the fetch entirely, so a fleet of unattended Zimis puts zero
    standing load on kiwix.org. The stale-while-revalidate path still
    refreshes on the next real use, and a needed refresh is a conditional
    request that usually ends in a 304."""
    global _magnet_network_ok
    # Reaching here means a maintenance pass is underway — the earliest
    # moment magnet resolution may use the network. Flipped even when the
    # catalog refresh below is skipped as idle: resolving from a STALE
    # cached page costs kiwix.org zero catalog requests, and the .torrent
    # downloads themselves are finite (once per installed ZIM, then
    # recorded in the manifest forever). What stays forbidden is the boot
    # window — server startup happens daily on desktops; maintenance
    # passes start hours later and are jittered.
    _magnet_network_ok = True
    if not _catalog_refresh_wanted():
        log.debug("maintenance: catalog refresh skipped (idle instance)")
        return False
    _fetch_kiwix_catalog("", "eng", 500, 0, _internal=True)
    return True


_thumb_prefetch_started = False


def _prefetch_thumbs(items, limit=200, spacing=0.15):
    """Warm the thumbnail disk cache in the background so catalog browsing
    doesn't trickle images in one at a time. Once per server run, gently
    paced (~7/s), capped, and skips everything already cached."""
    global _thumb_prefetch_started
    if _thumb_prefetch_started:
        return
    _thumb_prefetch_started = True
    urls = []
    for it in items or []:
        u = it.get("icon_url")
        if u and u.startswith("https://"):  # a shipped icon needs no warming
            urls.append(u)
        if len(urls) >= limit:
            break
    if not urls:
        return

    def _run():
        import hashlib as _hl

        fetched = 0
        for u in urls:
            key = _hl.md5(u.encode()).hexdigest()
            if os.path.exists(os.path.join(_thumb_dir(), key)):
                continue
            data, _ct = _fetch_thumb(u)
            if data:
                fetched += 1
            time.sleep(spacing)
        if fetched:
            log.info("Thumbnail prefetch: %d cached", fetched)

    threading.Thread(target=_run, daemon=True, name="thumb-prefetch").start()


_mirror_sync_lock = threading.Lock()
# Live progress for the settings UI: {"phase": "seeding"|"archiving"|None,
# "done": int, "total": int}
_mirror_progress = {"phase": None, "done": 0, "total": 0}


def _set_mirror_progress(phase, done=0, total=0):
    _mirror_progress["phase"] = phase
    _mirror_progress["done"] = done
    _mirror_progress["total"] = total


def mirror_sync():
    """True mirror mode: seed every installed ZIM, not just ones we
    downloaded over BT. Sources, in order: the saved .torrent files from
    past downloads (works fully offline), then <download_url>.torrent for
    catalog entries whose dated filename exactly matches an installed
    file. The engine hash-checks the existing file and seeds without
    re-downloading. Returns how many torrents were added."""
    from zimi import p2p as _p2p

    if not (_p2p.is_torrent_enabled() and _p2p.is_mirror_enabled()):
        return 0
    if not _mirror_sync_lock.acquire(blocking=False):
        return 0  # already running (startup + toggle + maintenance overlap)
    try:
        return _mirror_sync_locked(_p2p)
    finally:
        _mirror_sync_lock.release()


def _mirror_sync_locked(_p2p):
    if _p2p.should_pause_for_disk_pressure(_srv.ZIM_DIR):
        log.info("Mirror sync skipped: disk pressure")
        return 0
    backend = _p2p.get_backend(data_dir=_srv.ZIMI_DATA_DIR)
    if backend is None:
        return 0

    # What the sidecar already manages, by target file basename
    managed = set()
    try:
        for raw in backend.list_managed():
            for f in raw.get("files", []):
                managed.add(os.path.basename(f.get("path", "")))
    except Exception as e:
        log.debug("mirror: list_managed failed: %s", e)
        return 0

    installed = {
        os.path.basename(path)
        for path in glob.glob(os.path.join(_srv.ZIM_DIR, "*.zim"))
    }
    saved = _get_torrent_metadata()

    # Catalog lookup (stale copy is fine — that's the post-world path)
    catalog_urls = {}
    try:
        _total, items, _err = _fetch_kiwix_catalog("", "eng", 500, 0, _internal=True)
        catalog_urls = _catalog_zim_urls(items)
    except Exception:
        pass

    added = 0
    todo = sorted(installed - managed)
    _set_mirror_progress("seeding", 0, len(todo))
    for _mi, filename in enumerate(todo):
        _set_mirror_progress("seeding", _mi + 1, len(todo))
        source = None
        meta = saved.get(filename) or {}
        tfile = meta.get("torrent_file")
        if tfile and os.path.isfile(tfile):
            source = tfile
        elif meta.get("torrent_url"):
            source = meta["torrent_url"]
        elif filename in catalog_urls:
            source = catalog_urls[filename] + ".torrent"
        if not source:
            continue
        try:
            # Verify the existing file, then seed it — never fetch. That's
            # libtorrent's native behavior when save_path points at the
            # installed file; mirrors seed without a cap.
            backend.add_torrent(source, dest_dir=_srv.ZIM_DIR, options=None)
            added += 1
            record_seed(filename, origin="mirror")
        except Exception as e:
            log.debug("mirror: add %s failed: %s", filename, e)
    _set_mirror_progress(None)
    if added:
        log.info("Mirror mode: seeding %d installed ZIM(s)", added)
    return added


_catalog_torrents_archived = False


def archive_catalog_torrents(spacing=0.4, _max_bytes=5 * 1024 * 1024):
    """Mirror-mode duty: hold the .torrent for EVERY catalog item, not just
    installed ones — ~40-80 MB total for the full Kiwix catalog (measured
    avg ~34 KB each). With the persisted catalog and DHT this makes a
    mirror node a complete post-world index: any ZIM can be fetched,
    verified, and re-seeded with zero internet. Paced politely, skips
    files already archived (dated names make this incremental), runs once
    per server run and only when mirror mode is on."""
    global _catalog_torrents_archived
    from zimi import p2p as _p2p

    if _catalog_torrents_archived:
        return 0
    if not (_p2p.is_torrent_enabled() and _p2p.is_mirror_enabled()):
        return 0
    _catalog_torrents_archived = True

    tdir = os.path.join(_srv.ZIMI_DATA_DIR, "bt", "torrents")
    os.makedirs(tdir, exist_ok=True)

    # Full catalog, all pages (English slice, as before).
    catalog = _full_catalog("eng")
    if not catalog:
        _catalog_torrents_archived = False  # retry next run
        return 0
    urls = {f: u + ".torrent" for f, u in _catalog_zim_urls(catalog).items()}

    fetched = 0
    fetched_bytes = 0
    _todo = sorted(urls.items())
    _set_mirror_progress("archiving", 0, len(_todo))
    for _ai, (filename, turl) in enumerate(_todo):
        _set_mirror_progress("archiving", _ai + 1, len(_todo))
        dest = os.path.join(tdir, filename + ".torrent")
        if os.path.exists(dest):
            continue
        try:
            req = urllib.request.Request(turl, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=20, context=_srv.SSL_CTX) as resp:
                data = resp.read(_max_bytes + 1)
            # bencoded dict or it isn't a torrent (error pages, redirects)
            if not data.startswith(b"d") or len(data) > _max_bytes:
                continue
            tmp = dest + ".tmp"
            with open(tmp, "wb") as f:
                f.write(data)
            os.replace(tmp, dest)
            fetched += 1
            fetched_bytes += len(data)
        except Exception as e:
            log.debug("torrent archive: %s failed: %s", filename, e)
        time.sleep(spacing)
    _set_mirror_progress(None)
    if fetched:
        log.info(
            "Catalog torrent archive: %d fetched (%.1f MB), %d total held",
            fetched,
            fetched_bytes / 1024 / 1024,
            len(os.listdir(tdir)),
        )
    return fetched


def _seed_file(backend, raw, path, *, gone=False):
    """The library file name an engine row seeds, or None. A torrent saved
    in the library seeds that file; a client the operator runs may instead
    seed its own finished copy of one (the library is not mapped), which
    counts as the same seed. ``gone`` asks for those whose library file is
    no longer there, which only the ledger can vouch were seeds."""
    if not path or not path.endswith(".zim"):
        return None
    fname = os.path.basename(path)
    if os.path.normpath(os.path.dirname(path)) == os.path.normpath(_srv.ZIM_DIR):
        return fname if not gone or not os.path.exists(path) else None
    if not backend.external or raw.get("seeder") not in ("true", True):
        return None
    in_lib = os.path.exists(os.path.join(_srv.ZIM_DIR, fname))
    if gone:
        return fname if not in_lib and fname in _seed_ledger() else None
    return fname if in_lib else None


def apply_seed_policy():
    """Make the CURRENT seed settings govern every live library seed — and
    enforce the ratio cap in the ledger, the sole cap authority.

    Seeds run uncapped at the engine layer (a re-seed's engine-side ratio
    would measure upload against THIS SESSION's download, which is zero
    for a hash-checked library file — so any positive engine cap stopped
    the seed the moment a real peer took a piece). This function — at
    startup, on settings changes, and every maintenance pass — does the
    honest bookkeeping instead:

    - adopts live library seeds the ledger doesn't know (pre-ledger
      installs) so they gain intent + accounting;
    - accumulates uploaded bytes per file across sessions in the ledger;
    - stops seeds once cumulative upload >= cap x file size (unless
      Mirror is on — mirrors seed without a cap), removing their intent;
    - with seeding off entirely, stops all library seeds (files and the
      ledger's intent stay; see apply_seed_settings).

    Returns how many seeds were updated or stopped."""
    from zimi import p2p as _p2p

    backend = _p2p.peek_backend()
    if backend is None:
        return 0
    mirror = _p2p.is_mirror_enabled()
    cap = _p2p.get_seed_ratio_cap()
    seeding = _p2p.is_seeding_enabled() and (mirror or cap > 0)
    try:
        entries = backend.list_managed()
    except Exception:
        return 0
    with _seed_ledger_lock:
        ledger = _seed_ledger()
        ledger_dirty = False
        changed = 0
        for raw in entries:
            if raw.get("status") not in (None, "active", "waiting", "paused"):
                continue
            for f in raw.get("files", []):
                fname = _seed_file(backend, raw, f.get("path", ""))
                if not fname:
                    continue
                gid = raw.get("gid", "")
                try:
                    if not seeding:
                        # Stopped, not forgotten: the intent stays, so turning
                        # seeding back on re-seeds it (apply_seed_settings), and
                        # startup leaves it alone while seeding is off.
                        backend.remove(gid, delete_files=True)
                        changed += 1
                        break

                    # Adopt seeds the ledger doesn't know, then account upload.
                    entry = ledger.get(fname)
                    if entry is None:
                        entry = {
                            "added": time.time(),
                            "origin": "mirror" if mirror else "download",
                            "uploaded": 0,
                        }
                        ledger[fname] = entry
                        ledger_dirty = True
                    up_now = int(raw.get("uploadLength", 0) or 0)
                    total = int(raw.get("totalLength", 0) or 0)
                    if entry.get("last_gid") == gid:
                        delta = up_now - int(entry.get("last_up", 0) or 0)
                    else:
                        delta = up_now  # new engine session for this file
                    if delta > 0:
                        entry["uploaded"] = int(entry.get("uploaded", 0) or 0) + delta
                        ledger_dirty = True
                    if entry.get("last_gid") != gid or entry.get("last_up") != up_now:
                        entry["last_gid"] = gid
                        entry["last_up"] = up_now
                        ledger_dirty = True

                    # The cap, in bytes uploaded over the file's lifetime.
                    if not mirror and total > 0 and entry["uploaded"] >= cap * total:
                        backend.remove(gid, delete_files=True)
                        del ledger[fname]
                        ledger_dirty = True
                        changed += 1
                        log.info(
                            "Seed cap reached for %s (%.1fx of %d bytes) — stopped",
                            fname,
                            entry["uploaded"] / total,
                            total,
                        )
                except Exception:
                    pass
                break
        if ledger_dirty:
            try:
                os.makedirs(os.path.dirname(_seed_ledger_path()), exist_ok=True)
                _srv._atomic_write_json(_seed_ledger_path(), ledger)
            except Exception as e:
                log.debug("seed ledger save failed: %s", e)
    if changed:
        log.info(
            "Seed policy pass: %d seed(s) %s",
            changed,
            "stopped" if not seeding else "updated/stopped",
        )
    return changed


# Upload accounting cadence. The engine only counts upload per session, so
# the ledger must sample often to stay truthful: a 12h-only sample lost up to
# 12h of upload at every restart (undercount -> the cap overshoots). At 30s
# the books are near-continuous, cap enforcement reacts within half a
# minute, and a clean shutdown flushes the tail — worst case after a power
# cut is ~30s of unaccounted upload.
_SEED_ACCOUNTING_INTERVAL = 30.0


def apply_seed_settings():
    """The seed settings just changed: govern the live seeds by them, then
    re-add what the ledger intends and is not running (seeding back on, a
    ratio raised). Off then on used to lose every seed for good."""
    changed = apply_seed_policy()
    return changed + reseed_from_ledger()


def seed_accounting_loop():
    """Daemon loop: account upload + enforce the cap every 30s."""
    while True:
        time.sleep(_SEED_ACCOUNTING_INTERVAL)
        try:
            apply_seed_policy()
        except Exception as e:
            log.debug("seed accounting tick failed: %s", e)


def flush_seed_accounting():
    """Final accounting pass before the engine goes down, so a clean
    shutdown loses none of the session's upload. Skips straight out when
    the engine is already dead."""
    from zimi import p2p as _p2p

    backend = _p2p.peek_backend()
    if backend is None or not backend.is_alive():
        return
    try:
        apply_seed_policy()
    except Exception:
        pass


def stop_mirror_seeds():
    """Mirror off: stop the MIRROR seeds, keep everything else.

    Seeds are told apart by their recorded ledger origin, not by any
    engine-side option (every seed runs uncapped now). Regular
    ratio-capped seeding continues untouched, and the ZIMs + torrent
    archive stay on disk — flipping Mirror back on re-seeds instantly.
    Turning a toggle off never deletes a backup."""
    from zimi import p2p as _p2p

    backend = _p2p.peek_backend()
    if backend is None:
        return 0
    removed = 0
    try:
        entries = backend.list_managed()
    except Exception:
        return 0
    # Every seed runs uncapped now (Zimi enforces caps in the ledger), so
    # the old "uncapped = mirror" option test can't discriminate. The
    # ledger's recorded origin can: stop what Mirror created, keep personal.
    ledger = _seed_ledger()
    for raw in entries:
        for f in raw.get("files", []):
            fname = _seed_file(backend, raw, f.get("path", ""))
            if fname:
                if ledger.get(fname, {}).get("origin") == "mirror":
                    try:
                        backend.remove(raw.get("gid", ""), delete_files=True)
                        removed += 1
                        unrecord_seed(fname)
                    except Exception:
                        pass
                break
    if removed:
        log.info("Mirror off: stopped %d mirror seed(s); archive kept", removed)
    return removed


def retire_stale_seeds():
    """Drop sidecar torrents whose library file is gone — an update
    replaced it, or the user deleted the ZIM. Without this, the engine keeps
    advertising (and hash-check failing) old versions forever. Only
    library seeds are touched (an operator's client may seed its own copy
    of one: see _seed_file); staging transfers belong to the download
    machinery. Returns how many were removed."""
    from zimi import p2p as _p2p

    backend = _p2p.peek_backend()
    if backend is None:
        return 0
    removed = 0
    try:
        entries = backend.list_managed()
    except Exception:
        return 0
    for raw in entries:
        for f in raw.get("files", []):
            fname = _seed_file(backend, raw, f.get("path", ""), gone=True)
            if fname:
                try:
                    backend.remove(raw.get("gid", ""), delete_files=True)
                    removed += 1
                    unrecord_seed(fname)
                    log.info("Retired stale seed: %s", fname)
                except Exception:
                    pass
                break
    return removed


def _find_previous_version(filename):
    """Return the newest already-installed version of the same ZIM as
    `filename` (matching base name, different date stamp), or None.

    Uses the same base-name derivation as the update detector in
    _enqueue_zim_download so "is an update" and "which old file to reuse"
    can never disagree. Date-stamped names sort lexically by date, so the
    max is the most recent — the best delta source (closest content).
    """
    # Either date shape: Kiwix's _YYYY-MM and StreetZim's -YYYY-MM-DD.
    name_prefix, date = _srv._extract_zim_date(filename)
    if not date or not os.path.isdir(_srv.ZIM_DIR):
        return None  # not a date-stamped name → no versioned predecessor
    candidates = [
        f
        for f in os.listdir(_srv.ZIM_DIR)
        if f != filename
        and f.endswith(".zim")
        and _srv._extract_zim_date(f)[1] is not None
        and _srv._extract_zim_date(f)[0] == name_prefix
        and os.path.isfile(os.path.join(_srv.ZIM_DIR, f))
    ]
    return max(candidates) if candidates else None


def _prepare_delta_staging(dl, staging_dir):
    """Delta update via BitTorrent piece reuse.

    When updating a ZIM, copy the previous version into the staging dir under
    the NEW filename before the torrent is added. libtorrent then hash-checks
    that pre-seeded file and salvages every piece the two versions share —
    Wikipedia monthlies overlap heavily, so only the changed pieces download.
    Zero new infra: the honest-seeding path already relies on libtorrent
    hash-checking an existing file, so this just points that mechanism at the
    old version.

    Fail-soft by construction: not an update, no predecessor, no disk space,
    an existing staging partial (a resume — never clobber it), or any copy
    error all leave staging untouched, and the caller does a normal full
    download. Sets dl['delta_from'] only when a copy actually happened.
    """
    if not dl.get("is_update"):
        return
    old = _find_previous_version(dl["filename"])
    if not old:
        return
    staged = os.path.join(staging_dir, dl["filename"])
    if os.path.exists(staged):
        return  # a resume already has staged data — don't overwrite it
    old_path = os.path.join(_srv.ZIM_DIR, old)
    try:
        old_size = os.path.getsize(old_path)
    except OSError:
        return
    # A delta copy needs room for a full second copy of the old file in
    # staging (staging may sit on a different filesystem than ZIM_DIR, so
    # measure the staging target, not ZIM_DIR).
    try:
        os.makedirs(staging_dir, exist_ok=True)
        free = shutil.disk_usage(staging_dir).free
    except OSError:
        return
    if free < old_size + _DISK_FLOOR_BYTES:
        log.info(
            "delta-update: not enough staging space to pre-seed %s from %s "
            "(%s free, %s needed) — full download",
            dl["filename"],
            old,
            _fmt_gb(free),
            _fmt_gb(old_size + _DISK_FLOOR_BYTES),
        )
        return
    try:
        # v1: plain copy. A reflink (cp --reflink / clonefile) would make this
        # near-instant and space-free on APFS/btrfs, but shutil.copyfile is
        # portable and correct; reflink is a later optimization.
        shutil.copyfile(old_path, staged)
    except Exception as e:
        log.info(
            "delta-update: pre-seed copy of %s failed (%s) — full download",
            dl["filename"],
            e,
        )
        try:
            os.remove(staged)
        except OSError:
            pass
        return
    dl["delta_from"] = old
    log.info(
        "delta-update: pre-seeded staging for %s from %s (%s) — libtorrent "
        "will salvage unchanged pieces",
        dl["filename"],
        old,
        _fmt_gb(old_size),
    )


# Set by an atexit hook registered in server.py, before the engine is torn
# down. A stopped engine at exit means "resume next start"; a stopped engine
# any other time means somebody turned BitTorrent off, and the download must
# carry on over HTTP.
_exiting = False


def note_exiting():
    global _exiting
    _exiting = True
    _save_verified_at_exit()


def _save_verified_at_exit():
    """Leaving: save the pending downloads with how far each one's piece
    checks got."""
    # How far each download's piece checks got is saved now and then, not
    # after every piece; leaving saves the latest. Only then: with nothing
    # running, the file may hold downloads a restart has yet to resume. A
    # lock held elsewhere at exit must not hang the exit.
    if _download_lock.acquire(timeout=2):
        try:
            if any(
                "_verified_bytes" in dl and not dl.get("done")
                for dl in _active_downloads.values()
            ):
                _persist_pending_downloads()  # never raises
        finally:
            _download_lock.release()


# How many engines one download will try before HTTP: the first, and the
# next two a person switches to while it runs.
ENGINE_RESTARTS = 3
# A client the operator runs (in its own container, behind a VPN) restarts now
# and then: this long of failed status polls in a row before HTTP takes over.
STATUS_FAIL_S = 120


def _try_bt_download(
    backend,
    dl,
    *,
    torrent_url,
    staging_dir,
    poll_interval=2.0,
    no_peers_timeout=60.0,
    no_progress_timeout=180.0,
):
    """Attempt to download via the BT backend, with explicit fallback.

    Returns one of:
      "success"   — file written to dl['dest']; caller is done
      "fallback"  — BT didn't pan out; caller should run the HTTP path
      "cancelled" — user cancelled; backend cleaned up; caller stops
      "stopped"   — the engine was shut down under us (server exiting);
                    caller leaves the record alone, it resumes next start
      "restart"   — the engine was replaced or restarted under us (Settings);
                    caller asks for the engine again and carries on there
      "error"     — terminal (rare); caller should report

    On every poll we update dl with downloaded_bytes / total_bytes /
    bt_peers / bt_info_hash so the existing /manage/downloads UI surfaces
    BT progress without further wiring.
    """
    from zimi import p2p as _p2p

    # Delta update: seed the staging file from the previous version so the
    # hash check below salvages every unchanged piece. Fail-soft — a no-op on
    # anything but a genuine update with room to copy.
    try:
        if not backend.external:  # an external engine saves where it saves
            _prepare_delta_staging(dl, staging_dir)
    except Exception as e:
        log.debug("delta-update pre-seed skipped for %s: %s", dl["filename"], e)

    # Seeding after completion is handled below (re-add against the library
    # path); the download itself needs no per-torrent options — the global
    # rate caps govern bandwidth and the ledger governs the ratio cap.
    try:
        tid = backend.add_torrent(torrent_url, dest_dir=staging_dir, options=None)
    except Exception as e:
        log.warning(
            "BT add_torrent failed for %s: %s — falling back to HTTP", dl["filename"], e
        )
        return "fallback"

    started = time.time()
    was_paused = False
    last_bytes = 0
    last_progress_t = started
    poll_fails = 0
    failing_since = None
    while True:
        if dl.get("cancelled"):
            try:
                backend.remove(tid, delete_files=True)
            except Exception:
                pass
            return "cancelled"

        # User bailed on the swarm — hand off to the HTTP mirror loop. The
        # BT partial lives in the staging dir and can't feed the HTTP resume,
        # so drop it; the caller re-downloads over HTTP into its own .tmp.
        if dl.get("switch_direct"):
            try:
                backend.remove(tid, delete_files=True)
            except Exception:
                pass
            log.info(
                "Switch-to-direct requested for %s — falling back to HTTP",
                dl["filename"],
            )
            return "fallback"

        # Propagate UI pause/resume to the engine — without this, "paused" is a
        # lie: the flag flips in the dl dict while bytes keep flowing.
        if bool(dl.get("paused")) != was_paused:
            was_paused = bool(dl.get("paused"))
            try:
                (backend.pause if was_paused else backend.resume)(tid)
            except Exception as e:
                log.debug("BT pause/resume propagate failed: %s", e)

        # Shutdown, not failure: stop() has written this torrent's resume
        # data and cleared its handle. Falling back here would delete that
        # data and start an HTTP copy of the same file in the seconds before
        # the process exits.
        if not backend.is_alive() or backend.retired:
            if _exiting:
                log.info(
                    "BT engine stopped under %s; it resumes on next start",
                    dl["filename"],
                )
                return "stopped"
            if backend.retired or _p2p.is_torrent_enabled():
                # Another engine took over, or this one restarted (a port
                # change). The torrent stays where it is: the same engine
                # picks it up where it was, and a different one was handed
                # over clean (p2p.switch_engine).
                log.info(
                    "BT engine changed under %s; carrying on with the new one",
                    dl["filename"],
                )
                return "restart"
            # Not exiting: the engine was turned off (or its port changed)
            # from Settings while this download ran. That is what the HTTP
            # fallback is for, as it was before; the partial in staging is
            # not wanted, and neither is its resume data.
            log.warning(
                "BT engine stopped under %s while running; falling back to HTTP",
                dl["filename"],
            )
            try:
                backend.remove(tid, delete_files=True)
            except Exception:
                pass
            return "fallback"
        try:
            status = backend.status(tid)
        except Exception as e:
            if backend.retired:
                return "restart"  # taken apart between the check and the poll
            poll_fails += 1
            failing_since = failing_since or time.monotonic()
            if (
                getattr(backend, "external", False)
                and time.monotonic() - failing_since < STATUS_FAIL_S
            ):
                log.info(
                    "BT status poll failed for %s (%d): %s",
                    dl["filename"],
                    poll_fails,
                    e,
                )
                time.sleep(poll_interval)
                continue
            log.warning(
                "BT status poll failed for %s: %s — falling back", dl["filename"], e
            )
            try:
                backend.remove(tid, delete_files=True)
            except Exception:
                pass
            return "fallback"

        poll_fails, failing_since = 0, None
        if backend.retired:
            return "restart"
        # Surface progress to the existing UI.
        dl["downloaded_bytes"] = status.get("completed_bytes", 0)
        dl["total_bytes"] = status.get("total_bytes", 0)
        dl["bt_peers"] = status.get("peers", 0)
        dl["bt_info_hash"] = status.get("info_hash", "")
        dl["_source"] = "bt"
        # libtorrent verifying what is already on disk. completed_bytes climbs
        # at disk speed while this is set and nothing is arriving, which read
        # as "the download restarted" until the row could say otherwise.
        dl["checking"] = bool(status.get("checking"))

        # Delta salvage: once the hash check finishes, completed_bytes is the
        # fraction libtorrent reused from the pre-seeded old version. Snapshot
        # it once so the UI can show "reused N GB from the previous version".
        if (
            dl.get("delta_from")
            and "reused_bytes" not in dl
            and not status.get("checking")
        ):
            dl["reused_bytes"] = status.get("completed_bytes", 0)
            _total = status.get("total_bytes", 0) or 1
            log.info(
                "delta-update: hash check salvaged %s (%.1f%%) for %s from %s",
                _fmt_gb(dl["reused_bytes"]),
                100.0 * dl["reused_bytes"] / _total,
                dl["filename"],
                dl["delta_from"],
            )

        state = status.get("state")
        if state == "complete":
            try:
                staged = backend.payload_path(tid, dl["filename"], staging_dir)
            except Exception as e:
                log.warning("BT payload lookup failed for %s: %s", dl["filename"], e)
                staged = ""
            if not staged or not os.path.exists(staged):
                log.warning(
                    "BT reported complete but staged file missing: %s"
                    " — falling back%s",
                    staged,
                    (
                        f" (can Zimi see {backend.name}'s download folder? Settings > "
                        "BitTorrent > Folders)"
                        if backend.external
                        else ""
                    ),
                )
                try:
                    backend.remove(tid, delete_files=True)
                except Exception:
                    pass
                return "fallback"
            # Never install a structurally invalid file. Existence and size
            # prove nothing on their own — the corrupt-ZIM class of bug (the
            # old two-phase metadata GID) installed full-size garbage ZIMs
            # before release, so libzim must validate the file first.
            try:
                _srv.open_archive(staged)
            except Exception as e:
                log.warning(
                    "BT staged file failed libzim validation (%s): %s — falling back",
                    dl["filename"],
                    e,
                )
                try:
                    backend.remove(tid, delete_files=True)
                except Exception:
                    pass
                return "fallback"
            try:
                os.makedirs(os.path.dirname(dl["dest"]), exist_ok=True)
                tid = backend.install(tid, staged, dl["dest"]) or tid
            except Exception as e:
                if backend.retired:
                    return "restart"  # the next engine picks it up
                log.warning("BT staging→dest failed for %s: %s", dl["filename"], e)
                # HTTP brings the file now; the engine's torrent must not land
                # on top of it later. Its finished files stay where they are
                # (a move the client never made is not a reason to delete a
                # whole download); remove never touches the library.
                try:
                    backend.remove(tid, delete_files=False)
                except Exception:
                    pass
                log.warning(
                    "BT: %s stays where the engine put it: %s", dl["filename"], staged
                )
                return "fallback"
            # Post-world resilience: remember how to seed this file with
            # zero internet — infohash + .torrent survive in ZIMI_DATA_DIR
            # even after the sidecar forgets the download.
            try:
                _record_torrent_metadata(
                    dl["filename"],
                    info_hash=status.get("info_hash", ""),
                    torrent_url=torrent_url,
                    staging_dir=staging_dir,
                )
            except Exception as e:
                log.debug("torrent metadata save failed: %s", e)
            # Honest seeding: re-add the torrent pointing at the LIBRARY
            # file. The old in-place seed rode an open file handle to a
            # renamed path — it died silently on restart or cross-fs moves.
            # No re-hash needed: libtorrent seeds the existing file when
            # save_path points at it, and libzim just validated it.
            _cap = _p2p.get_seed_ratio_cap()
            _seed = _p2p.is_seeding_enabled() and (_cap > 0 or _p2p.is_mirror_enabled())
            if backend.external:
                # It keeps seeding the file it has (moved into the library, or
                # its own copy); the ledger caps it like any other seed. Not
                # seeding: let it go, and its own copy with it (remove never
                # deletes a library file).
                if _seed:
                    record_seed(dl["filename"])
                    dl["bt_gid"] = tid
                else:
                    try:
                        backend.remove(tid, delete_files=True)
                    except Exception as e:
                        log.debug("external engine remove failed: %s", e)
                return "success"
            # Zimi's "ratio 0" means never seed; the engine seeds without a
            # cap and the ledger enforces the user's. Only mirror mode or a
            # positive cap re-adds the library seed.
            if _seed:
                # Remove the staging torrent FIRST. It still holds this
                # info-hash as an active seeder (now pointing at the moved-away
                # staging path), so adding the library-path torrent before
                # removing it makes the engine reject the add as a duplicate
                # info-hash — the seed was silently never created and the
                # staging torrent snagged "file missing". Remove-then-add.
                try:
                    backend.remove(tid, delete_files=True)
                except Exception as e:
                    log.debug("pre-reseed staging remove failed: %s", e)
                try:
                    _meta = _get_torrent_metadata().get(dl["filename"]) or {}
                    _src = _meta.get("torrent_file") or torrent_url
                    # seed_mode: every piece of this payload was already
                    # hash-verified by the engine during the download and the
                    # file was only MOVED since, so a fresh full re-hash buys
                    # nothing — and on a Pi seeding a multi-GB ZIM from a NAS
                    # mount it pins the disk for minutes right when the
                    # library registers the new ZIM (#51). Still honest:
                    # libtorrent verifies each piece on first upload and
                    # drops out of seed mode on any mismatch. No ratio cap in
                    # options: the engine seeds uncapped and Zimi enforces
                    # the user's cap in apply_seed_policy (a positive engine
                    # cap would measure this session's DOWNLOAD — zero for a
                    # re-seed — and kill the seed on its first uploaded
                    # piece).
                    seed_gid = backend.add_torrent(
                        _src,
                        dest_dir=os.path.dirname(dl["dest"]),
                        options={"seed_mode": True},
                    )
                    if seed_gid:
                        tid = seed_gid  # track the library seed, not staging
                        record_seed(dl["filename"])
                except Exception as e:
                    log.debug("library re-seed failed (%s): %s", dl["filename"], e)
            elif _p2p.is_seeding_enabled():
                # Seeding on but cap 0: leech-only by policy
                try:
                    backend.remove(tid, delete_files=True)
                except Exception:
                    pass
            # Leech-only (seeding disabled): drop the finished torrent.
            if not _p2p.is_seeding_enabled():
                try:
                    backend.remove(tid)
                except Exception:
                    pass
            else:
                dl["bt_gid"] = tid  # keep so /manage/seeding can find it
                log.info(
                    "Seeding %s up to %.1fx ratio",
                    dl["filename"],
                    _p2p.get_seed_ratio_cap(),
                )
            return "success"

        if state == "error":
            log.warning(
                "BT reported error for %s: %s — falling back",
                dl["filename"],
                status.get("error_message", ""),
            )
            try:
                backend.remove(tid, delete_files=True)
            except Exception:
                pass
            return "fallback"

        # Stall detection. Track byte progress so a swarm that connects but
        # never sends data can't hang forever.
        now_t = time.time()
        elapsed = now_t - started
        cb = status.get("completed_bytes", 0)
        total = status.get("total_bytes", 0) or 1
        pct = cb / total
        if was_paused:
            last_progress_t = now_t  # don't count paused time toward a stall
        elif cb > last_bytes:
            last_bytes = cb
            last_progress_t = now_t

        # (a) 0 peers AND <1% progress past the no-peers timeout.
        if (
            not was_paused
            and elapsed >= no_peers_timeout
            and status.get("peers", 0) == 0
            and pct < 0.01
        ):
            log.info(
                "BT stalled for %s after %.0fs (0 peers, %.1f%%) — falling back",
                dl["filename"],
                elapsed,
                pct * 100,
            )
            try:
                backend.remove(tid, delete_files=True)
            except Exception:
                pass
            return "fallback"

        # (b) Peers present but no bytes for no_progress_timeout — a choked or
        # seedless-but-peered swarm dodges the 0-peers check above and would
        # otherwise loop forever showing an honest-looking "0% · 0.0 MB/s".
        if (
            not was_paused
            and pct < 0.999
            and (now_t - last_progress_t) >= no_progress_timeout
        ):
            log.info(
                "BT made no progress for %s in %.0fs (%.1f%%, %d peers) — "
                "falling back",
                dl["filename"],
                now_t - last_progress_t,
                pct * 100,
                status.get("peers", 0),
            )
            try:
                backend.remove(tid, delete_files=True)
            except Exception:
                pass
            return "fallback"

        time.sleep(poll_interval)


def _seed_after_http_download(dl):
    """Seed a file that completed over HTTP, so the BitTorrent toggle keeps
    its promise ("Download AND seed") even when the transport fell back.

    The BT path seeds inline on completion; the HTTP path historically did
    not, so any ZIM whose .torrent had no live seeders (common for niche or
    freshly-updated files — BT stalls after no_peers_timeout and falls back)
    silently never seeded. Best-effort: needs seeding on, a running backend,
    and a resolvable .torrent companion. Hash-checks the finished library
    file, then seeds it — never re-fetches. No-op on any missing piece.
    """
    from zimi import p2p as _p2p

    if not (_p2p.is_torrent_enabled() and _p2p.is_seeding_enabled()):
        return
    cap = _p2p.get_seed_ratio_cap()
    # Zimi's ratio 0 means "never seed" (the engine itself seeds uncapped).
    if cap <= 0 and not _p2p.is_mirror_enabled():
        return
    try:
        backend = _p2p.get_backend(data_dir=_srv.ZIMI_DATA_DIR)
    except Exception:
        backend = None
    if not backend:
        return
    # Torrent source: saved metadata first, then the Kiwix companion URL.
    meta = _get_torrent_metadata().get(dl["filename"]) or {}
    source = meta.get("torrent_file") or meta.get("torrent_url")
    if not source:
        source = _resolve_torrent_url(dl["url"])
    if not source:
        return
    try:
        # No per-torrent options: libtorrent verifies then seeds the file we
        # already have when save_path points at it — never fetches. Zimi
        # enforces the user's cap in the ledger (a positive engine cap would
        # count this session's download = 0 and stop the seed immediately).
        backend.add_torrent(source, dest_dir=_srv.ZIM_DIR, options=None)
        record_seed(dl["filename"])
        log.info(
            "Seeding HTTP-downloaded %s (cap %sx, Zimi-enforced)",
            dl["filename"],
            _p2p.get_seed_ratio_cap(),
        )
    except Exception as e:
        log.debug("post-HTTP seed of %s failed: %s", dl["filename"], e)


def _resolve_torrent_url(url):
    """Return the Kiwix `.torrent` companion URL for a given download URL,
    or None if no plausible companion exists.

    Kiwix publishes `<file>.zim.torrent` next to every `<file>.zim`. We
    trust only Kiwix-controlled hosts to avoid attacker-controlled metadata
    being injected via a third-party URL.
    """
    if not _is_trusted_kiwix_url(url):
        return None
    if url.endswith(".torrent"):
        return url
    if url.endswith(".meta4"):
        url = url[: -len(".meta4")]
    if not url.endswith(".zim"):
        return None
    return url + ".torrent"


def _detect_flavor(filename_or_base):
    """Return 'maxi' / 'nopic' / 'mini' / None for a ZIM file basename.

    Used by _check_updates to constrain matches to the same flavor — never
    propose a mini as the update for an installed maxi (#16).
    """
    if not filename_or_base:
        return None
    s = filename_or_base.lower()
    if "_maxi_" in s or s.endswith("_maxi"):
        return "maxi"
    if "_nopic_" in s or s.endswith("_nopic"):
        return "nopic"
    if "_mini_" in s or s.endswith("_mini"):
        return "mini"
    return None


# Bound on simultaneous Kiwix round trips when a cold _full_catalog() has to
# fetch every page itself. The real catalog has grown past 3,600 entries (8
# pages at count=500) since the ~1,072-entry / 3-page figure the cache-reuse
# fix was measured against — fetching pages one at a time (~2s/page against
# the real Kiwix OPDS endpoint) turned a warm-cache non-issue back into a
# 15s+ "Loading..." on every cold check.
_FULL_CATALOG_MAX_PARALLEL = 6
# Page size for the full-catalog fan-out. The request count and the offset
# stride must stay the same number: if they diverge the pages either overlap or
# leave gaps, and a gap means installed ZIMs silently never get offered an
# update.
_FULL_CATALOG_PAGE_SIZE = 500

# Hard ceiling on the concurrent page-fetch phase. Every page fetch already
# carries its own socket timeout, but a connection whose timeout never fires
# (observed only inside the frozen desktop app) would otherwise wedge a worker
# thread and block the join forever — the "check for updates" flow that never
# finishes. Past this deadline we return whatever pages completed; the workers
# are daemon threads, so an abandoned one can't hold up the process.
_FULL_CATALOG_TOTAL_TIMEOUT = 90.0


def _full_catalog(lang=""):
    """Every catalog entry across all pages, served from the SWR cache when warm.

    Defaults to the SAME (query, lang, count) the browse UI warms — empty lang,
    count 500 — so a manual update check reuses the already-cached catalog and
    makes ZERO network round trips on the common path (the browse view, or a
    prior check, has populated the cache). A warm cache still resolves every
    page from the in-memory dict, so the concurrency below only matters when
    genuinely cold.

    Empty lang (not "eng") also matters for correctness: an eng-filtered catalog
    omits non-English installs (wikipedia_de, wikipedia_he, ...), which would
    then silently never be offered an update. Callers that deliberately want the
    English slice pass lang="eng".

    Pages after the first are fetched concurrently (bounded by
    _FULL_CATALOG_MAX_PARALLEL in-flight requests), not one-at-a-time — on a
    cold cache this turns N sequential Kiwix round trips into ~N/parallelism,
    matching how the browse UI's client-side fetch already parallelizes pages
    (see _fetchCatalogItems in app.js). A page that errors is simply omitted
    rather than truncating the rest of an otherwise-successful fetch.
    """
    total, items, err = _fetch_kiwix_catalog(
        query="", lang=lang, count=_FULL_CATALOG_PAGE_SIZE, start=0, _internal=True
    )
    if err:
        return []
    all_items = list(items or [])
    starts = list(range(len(all_items), total, _FULL_CATALOG_PAGE_SIZE))
    if not starts:
        return all_items

    pages = {}
    sem = threading.Semaphore(_FULL_CATALOG_MAX_PARALLEL)

    def _fetch_page(start):
        try:
            with sem:
                _t, more, page_err = _fetch_kiwix_catalog(
                    query="",
                    lang=lang,
                    count=_FULL_CATALOG_PAGE_SIZE,
                    start=start,
                    _internal=True,
                )
            pages[start] = None if page_err else (more or None)
        except Exception as e:
            # A page that raises is a failed page, not a crashed worker: record
            # the miss and let the rest of the fetch complete.
            log.debug("catalog page fetch raised (start=%d): %s", start, e)
            pages[start] = None

    threads = [
        threading.Thread(target=_fetch_page, args=(start,), daemon=True)
        for start in starts
    ]
    for th in threads:
        th.start()
    # Bounded join: never wait past the overall deadline, so a single wedged
    # page fetch can't hang the whole update check. Threads still running at
    # the deadline are abandoned (daemon) and their pages simply omitted.
    deadline = time.monotonic() + _FULL_CATALOG_TOTAL_TIMEOUT
    for th in threads:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        th.join(timeout=remaining)

    for start in starts:
        page = pages.get(start)
        if page:
            all_items.extend(page)
    return all_items


def _check_streetzim_updates(installed_files):
    """Newer builds of installed StreetZim maps, from StreetZim's own listing.

    Kiwix's catalog knows nothing of them. The installed file's date is to
    the day (osm-hawaii-2026-09-08.zim), and so is the listing's; a newer
    date on the same region is an update, fetched from the Archive through
    the import path like the first download was."""
    from zimi import streetzim

    maps = [f for f in installed_files if f["filebase"].startswith("osm-")]
    if not maps:
        return []
    items, _source, _as_of, _refreshing = streetzim.get()
    by_name = {it.get("name"): it for it in items if it.get("name")}
    updates = []
    for inst in maps:
        base, date = _srv._extract_zim_date(inst["filename"])
        item = by_name.get(base)
        if not item or not item.get("date") or item["date"] <= (date or ""):
            continue
        updates.append(
            {
                "name": inst["name"],
                "installed_file": inst["filename"],
                "installed_date": date,
                "latest_date": item["date"],
                "download_url": item.get("download_url", ""),
                "title": item.get("title", ""),
                "size_bytes": item.get("size_bytes", 0),
            }
        )
    return updates


def _owned_zim_files():
    """The ZIMs Zimi may update, ``{name: path}``: everything except what lives
    in a folder another program owns. Updating replaces a file, and that is not
    Zimi's to do in someone else's folder, unless that program is Project NOMAD
    and does the updating itself (zimi/nomadapi.py)."""
    from zimi import libfolders

    folder_labels = libfolders.labels()
    from zimi import nomadapi

    # Project NOMAD's folder joins in once NOMAD itself does the updating.
    through_nomad = nomadapi.managed()
    return {
        name: path
        for name, path in _srv.get_zim_files().items()
        if libfolders.owner(path, folder_labels) is None
        or (through_nomad and nomadapi.is_nomad_path(path))
    }


def _check_updates():
    """Compare installed ZIMs against Kiwix catalog to find available updates.

    Fetches a large batch from the catalog and matches by base name.
    Returns list of {name, installed_date, latest_date, download_url}.
    """
    zims = _owned_zim_files()
    listed = {z.get("name"): z for z in _srv._zim_list_cache or []}
    # Build lookup: catalog_prefix → (short_name, installed_date, filename)
    # Match by checking if installed filename starts with catalog name + '_'
    installed_files = []
    for name, path in zims.items():
        filename = os.path.basename(path)
        prefix, date = _srv._extract_zim_date(filename)
        if date:
            info = listed.get(name) or {}
            installed_files.append(
                {
                    "name": name,
                    "date": date,
                    "filename": filename,
                    "filebase": filename.replace(".zim", ""),
                    "path": path,
                    "prefix": prefix,
                    "title": info.get("title", ""),
                    "language": _srv._ISO639_3_TO_1.get(
                        info.get("language", ""), info.get("language", "")
                    ),
                    "size_bytes": info.get("size_bytes", 0),
                }
            )

    if not installed_files:
        return []
    updates = _check_streetzim_updates(installed_files)

    # Full catalog across all pages — reuses the browse UI's warm SWR cache
    # (empty lang, count 500), so the common path makes no extra Kiwix requests.
    all_items = _full_catalog()
    if not all_items:
        return updates

    # Build index: for each catalog item, gather candidate prefixes to match
    # installed filenames against. OPDS `name` field can be truncated/
    # inconsistent (e.g. "canadian_prep_winterprepping" for a file actually
    # named "canadian_prepper_winterprepping_en_2026-02.zim"). Falling back to
    # the prefix derived from download_url recovers those cases.
    #
    # Each catalog entry also carries its detected flavor (maxi/nopic/mini/None)
    # so we only suggest same-flavor updates. Crossing flavors would replace a
    # maxi (with images) install with a mini (text-only) — issue #16.
    catalog_index = []
    for item in all_items:
        dl_url = item.get("download_url", "")
        if not dl_url:
            continue
        cat_name = item.get("name", "")
        cat_date = item.get("date", "")[:7] if item.get("date") else ""
        if not cat_date or not cat_name:
            continue
        url_fname = dl_url.rsplit("/", 1)[-1]
        url_fname = re.sub(r"\.meta4$", "", url_fname)
        url_fname = re.sub(r"\.zim$", "", url_fname)
        url_prefix = re.sub(r"_\d{4}-\d{2}$", "", url_fname)
        prefixes = [cat_name]
        if url_prefix and url_prefix != cat_name:
            prefixes.append(url_prefix)
        cat_flavor = _detect_flavor(url_fname)
        catalog_index.append((prefixes, cat_date, cat_flavor, item))

    # For each installed ZIM, find the best catalog match. Match flavor
    # first (only same-flavor updates considered), then longest prefix.
    for inst in installed_files:
        if inst["filebase"].startswith("osm-"):
            continue  # a StreetZim map; found above from its own listing
        inst_flavor = _detect_flavor(inst["filebase"])
        best = None
        best_len = 0
        for prefixes, cat_date, cat_flavor, item in catalog_index:
            if cat_date <= inst["date"]:
                continue
            if cat_flavor != inst_flavor:
                continue
            for p in prefixes:
                if inst["filebase"].startswith(p + "_") and len(p) > best_len:
                    best = (p, cat_date, item)
                    best_len = len(p)
        renamed_to = None
        if not best:
            renamed_to = _renamed_successor(inst, catalog_index, installed_files)
            if renamed_to:
                _, cat_date, item = renamed_to
                best = (renamed_to[0], cat_date, item)
        if best:
            _, cat_date, item = best
            upd = {
                "name": inst["name"],
                "installed_file": inst["filename"],
                "installed_date": inst["date"],
                "latest_date": cat_date,
                "download_url": item.get("download_url", ""),
                "title": item.get("title", ""),
                "size_bytes": item.get("size_bytes", 0),
            }
            if renamed_to:
                # The new file has another name; the download that follows
                # removes this one and carries its settings across.
                upd["renamed_to"] = renamed_to[0]
                new_base = _srv._extract_zim_date(
                    item.get("download_url", "")
                    .rsplit("/", 1)[-1]
                    .replace(".meta4", "")
                )[0]
                _renames.remember(new_base, inst["path"])
            updates.append(upd)

    return updates


def _installed_creator(path):
    """The Creator metadata of an installed ZIM; "" when unreadable."""
    try:
        archive = _srv.open_archive(path)
        if "Creator" in archive.metadata_keys:
            return bytes(archive.get_metadata("Creator")).decode("utf-8", "replace")
    except Exception as e:
        log.debug("could not read the Creator of %s: %s", path, e)
    return ""


def _renamed_successor(inst, catalog_index, installed_files):
    """(prefix, date, item) of the catalog entry an installed ZIM was renamed
    to, unless the library already holds that one."""
    found = _renames.find_successor(
        {**inst, "flavor": _detect_flavor(inst["filebase"])},
        catalog_index,
        creator_of=lambda: _installed_creator(inst["path"]),
    )
    if not found:
        return None
    # Every name the catalog gives that entry (its OPDS name, its file's), since
    # the successor may be installed under either.
    names = next((p for p, _d, _f, i in catalog_index if i is found[2]), [found[0]])
    if any(f["filebase"].startswith(n + "_") for n in {found[0], *names} for f in installed_files):
        return None
    return found


_SHA_CHUNK = 1 << 20  # read a file this much at a time to hash it


def _hashed(path, cancelled=lambda: False):
    """Hex sha256 of the file at `path`, read in chunks (a ZIM can be
    gigabytes); None once `cancelled()` says so, checked before each chunk."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(_SHA_CHUNK), b""):
            if cancelled():
                return None
            h.update(chunk)
    return h.hexdigest()


def _sha256_of(dl, path):
    """Hex sha256 of the file at `path`, read while the row says it is
    checking; None when `dl` is cancelled meanwhile."""
    dl["checking"] = True
    try:
        return _hashed(path, lambda: dl.get("cancelled"))
    finally:
        dl["checking"] = False


class _MendingOutage(ConnectionError):
    """No source answered while a file that did not match its sha-256 was
    fetched again (_whole_file_matches): a passing outage."""


def _whole_file_matches(dl, tmp_dest):
    """Whether the downloaded file matches the whole-file sha-256 its .meta4
    publishes (True when it publishes none). One more full read of the file.

    A file that does not match has every piece checked again (the bytes a
    restart trusted too), and is fetched again from the first bad piece on;
    then it is hashed again. False when it still does not match, or no
    piece is bad to fetch again; None when cancelled meanwhile. When no
    source answers for the fetch again, raises _MendingOutage: a passing
    outage, so the partial, good up to its first bad piece, is kept for
    Retry to go on from, and the row shows what it holds."""
    want = getattr(dl.get("_metalink"), "sha256", None)
    if not want:
        return True
    got = _sha256_of(dl, tmp_dest)
    if got is None:
        return None  # cancelled
    if got == want:
        return True
    metalink = _piece_checksums(dl)
    if not metalink:
        return False
    log.warning("%s does not match its sha-256: checking every piece", loggable(dl["filename"]))
    had = os.path.getsize(tmp_dest)
    dl["_verified_bytes"] = 0  # what a restart trusted is checked too
    _check_partial(dl, None, tmp_dest, metalink)  # cut at the first bad piece
    if dl.get("cancelled"):
        return None
    if os.path.getsize(tmp_dest) == had:
        return False  # every piece passed: nothing to fetch again
    dropped = dl.get("_mirror_dropped", ())
    for url in [u for u in dl.get("mirrors", ()) if u not in dropped] + [dl["url"]]:
        ok = _download_from_url(dl, url, tmp_dest)[0]
        if dl.get("cancelled"):
            return None
        if ok:
            break
    else:
        dl["downloaded_bytes"] = os.path.getsize(tmp_dest)
        raise _MendingOutage("no source answered to mend the file")
    got = _sha256_of(dl, tmp_dest)
    return None if got is None else got == want


def _checksum_ok(dl, path):
    """True unless the download names a checksum (``_sha256``) the file does not have."""
    want = dl.get("_sha256")
    return not want or _hashed(path) == str(want).lower()


# Before the download mirrors that failed get their one more go: time for a
# passing error to pass.
MIRROR_RETRY_WAIT_SECONDS = 5.0

# After a pause, how long a read may wait before the connection counts as
# dead: one a pause left idle can die without a word (a NAT timeout, a
# laptop's sleep), and the usual timeout would sit on it for ten minutes.
PAUSED_READ_TIMEOUT_SECONDS = 30.0

# A connection counts as having lived through a pause once this much has
# arrived since: more than any socket buffer holds, so it is not just bytes
# sent before the mirror hung up. Until then its errors are the pause's.
PAUSE_SURVIVED_BYTES = 8 * 1024 * 1024
# ...or this many of the connection's receive buffers, if more: a host tuned
# for fast, distant links buffers more than the default allows for.
PAUSE_SURVIVED_BUFFERS = 2

# How often a running download saves how far its piece checks have got, for
# a restart to trust: every VERIFIED_SAVE_SECONDS, or sooner once this many
# more bytes are verified, so a restart after a kill checks again at most
# about that much (a fraction of a second of hashing). Not after every piece:
# the file is rewritten whole.
VERIFIED_SAVE_SECONDS = 10.0
VERIFIED_SAVE_BYTES = 128 * 1024 * 1024

# What _download_from_url says when it left its download mirror for a mirror
# move the person asked for, rather than for anything that mirror did.
MIRROR_MOVE = "mirror move"

DOWNLOAD_READ_TIMEOUT_SECONDS = 600
# A running download feeds its download mirror's speed estimate from each
# stint of reading: when its connection ends (a move, an error, a pause, the
# end), and this often on a long run.
STINT_MAX_SECONDS = 600
# A stint shorter than this, or shorter than a piece, says too little.
STINT_MIN_SECONDS = 10
# A stint the speed cap held back for more of its time than this says how
# fast the cap is, not the download mirror: it records nothing.
STINT_MAX_CAPPED = 0.1
DOWNLOAD_READ_BYTES = 65536  # asked of the connection at a time

# The slow-mirror rule: a download mirror whose average speed over the last
# SLOW_WINDOW_SECONDS of reading (paused time left out) is below
# SLOW_FRACTION of what it is expected to do is left for another download
# mirror expected to be at least SLOW_FASTER_BY times what it measured. With
# none, the download stays, and the mirrors are not probed again for this
# for SLOW_REPROBE_SECONDS.
SLOW_WINDOW_SECONDS = 120.0
SLOW_FRACTION = 0.25
SLOW_FASTER_BY = 1.5
SLOW_REPROBE_SECONDS = 600.0
# A download mirror left for slowness is not moved back to for slowness for
# this long (an error or a bad piece may still move the download there).
SLOW_RETURN_SECONDS = 1800.0
# Why Zimi moves a download to another download mirror on its own (the row's
# "Moved from" notice and the download activity log say which; manage.js's
# _DL_MOVE_REASONS names the same ones).
AUTOMATIC_MOVE_REASONS = ("slow", "error", "bad_piece")


def _wait_while_paused(dl):
    """Hold while `dl` is paused (and not cancelled)."""
    while dl.get("paused") and not dl.get("cancelled"):
        time.sleep(0.2)


def _wait_unless_cancelled(dl, seconds):
    """Hold for `seconds`, or until `dl` is cancelled."""
    deadline = time.monotonic() + seconds
    while not dl.get("cancelled") and time.monotonic() < deadline:
        time.sleep(min(0.2, max(0.0, deadline - time.monotonic())))


def _socket_of(resp):
    """The socket under a urllib response, or None. urllib has no public way
    to reach it once open; a response of another shape keeps its defaults."""
    sock = getattr(getattr(getattr(resp, "fp", None), "raw", None), "_sock", None)
    if sock is None:
        log.debug("no socket under the %s response; read timeouts stay as opened", type(resp).__name__)
    return sock


class _PieceCheck:
    """Checks each piece of a file against the SHA-1 its .meta4 publishes, as
    the piece's bytes are written. A piece is whole at its length, or at the
    end of the file for the last, short one."""

    def __init__(self, metalink, start, size):
        self.length = metalink.piece_length
        self.hashes = [h.lower() for h in metalink.piece_hashes]
        self.size = size  # the file's length; 0 when unknown
        self.pos = start  # where the next byte fed lands in the file
        self.verified = start  # the file is proven good up to here
        self.mixed_piece = None  # a piece begun before this download mirror sent the rest
        self._sha = hashlib.sha1()

    def piece_of(self, pos):
        """The index of the piece the byte at `pos` is in."""
        return pos // self.length

    def mixed_piece_passed(self):
        """Whether the piece begun before this download mirror sent the rest,
        if there is one, has passed its check."""
        return self.mixed_piece is None or self.verified > self.mixed_piece * self.length

    def start_again_at(self, pos):
        """Carry on from `pos`, where a piece starts, as if the file ended
        there."""
        self.pos = self.verified = pos
        self.mixed_piece = None
        self._sha = hashlib.sha1()

    def feed(self, data):
        """Hash `data`, the file's bytes from `pos` on. Returns where a piece
        that fails its checksum starts, or None."""
        view = memoryview(data)
        while view:
            end = (self.piece_of(self.pos) + 1) * self.length
            if self.size:
                end = min(end, self.size)
            part = view[: end - self.pos]
            self._sha.update(part)
            self.pos += len(part)
            view = view[len(part) :]
            if self.pos == end:
                index = self.piece_of(end - 1)
                good = index >= len(self.hashes) or self._sha.hexdigest() == self.hashes[index]
                self._sha = hashlib.sha1()
                if not good:
                    return index * self.length
                self.verified = end
        return None


def _piece_checksums(dl):
    """The download's .meta4 when it publishes piece checksums, else None."""
    metalink = dl.get("_metalink")
    if metalink and metalink.piece_length and metalink.piece_hashes:
        return metalink
    return None


def _check_partial(dl, url, tmp_dest, metalink):
    """Check what is on disk past the last piece already proven good, and
    return the piece check to carry on from the end of it.

    Those bytes came from another download mirror, or from before a restart.
    A piece among them that fails its checksum is cut off, with no mirror to
    blame; the last, unfinished piece is noted as begun elsewhere unless this
    mirror sent it.
    """
    have = os.path.getsize(tmp_dest) if os.path.exists(tmp_dest) else 0
    verified_before = dl.get("_verified_bytes") or 0
    start = min(verified_before, have)
    start -= start % metalink.piece_length  # a piece cut short is checked whole
    size = metalink.size or dl.get("size_bytes") or 0
    check = _PieceCheck(metalink, start, size)
    if have > start:
        # The row says it is checking, and how far: for a partial from before
        # a restart, or from before piece checks, that can take a while.
        dl["checking"] = True
        dl["total_bytes"] = size or have
        try:
            with open(tmp_dest, "rb") as f:
                f.seek(start)
                while check.pos < have:
                    _wait_while_paused(dl)
                    if dl.get("cancelled"):
                        break
                    bad = check.feed(f.read(min(_SHA_CHUNK, have - check.pos)))
                    dl["downloaded_bytes"] = check.pos
                    if bad is not None:
                        os.truncate(tmp_dest, bad)
                        check.start_again_at(bad)
                        break
        finally:
            dl["checking"] = False
    dl["_verified_bytes"] = check.verified
    if check.verified != verified_before:
        _save_pending_downloads()  # so a restart need not check it again
    if check.pos > check.verified and dl.get("_tail_from") != url:
        check.mixed_piece = check.piece_of(check.verified)
    return check


_reading_now = set()  # ids of the HTTP downloads reading from a download mirror now
_open_stints = set()  # every _Stint not yet ended, for Quit to end
_stints_lock = threading.Lock()  # a stint ends once: in its download, or at Quit


class _Stint:
    """One stretch of a download reading from one download mirror, timed for
    that mirror's speed estimate. It ends when the connection does, at a
    pause, or after STINT_MAX_SECONDS; paused time is left out, and so is the
    time the speed cap held the download back.

    Only a download mirror of a .meta4 download is measured (not the direct
    URL, a peer or another server). Other HTTP downloads reading meanwhile
    share the bandwidth, so the measurement then counts for less: its blend
    weight is divided by how many were reading at most.
    """

    def __init__(self, dl, url, measures=True):
        """`measures`: False for a stint timed for nothing (it still counts
        as reading)."""
        from zimi import mirrorrank

        metalink = dl.get("_metalink")
        self.counts = measures and bool(metalink) and url in dl.get("mirrors", ())
        self.piece = (metalink and metalink.piece_length) or mirrorrank.DEFAULT_PROBE_BYTES
        self.dl_id, self.url = dl.get("id"), url
        self.started = time.monotonic()
        self.bytes = 0
        self.capped = 0.0  # seconds the speed cap held it back
        self.readers = 1  # the most HTTP downloads reading at once, this one included
        self.over = False
        _reading_now.add(self.dl_id)
        with _stints_lock:
            _open_stints.add(self)

    def read(self, nbytes):
        self.bytes += nbytes
        self.readers = max(self.readers, len(_reading_now))

    def held_back(self, seconds):
        self.capped += seconds

    def due(self):
        """Whether it has run long enough to measure and begin another."""
        return time.monotonic() - self.started >= STINT_MAX_SECONDS

    def end(self, measure=True):
        """The stint is over; a long enough one blends into its download
        mirror's speed estimate. `measure` False: what it measured (None
        when it measures nothing) is returned for _record_stint instead."""
        with _stints_lock:
            if self.over:
                return None
            self.over = True
            _open_stints.discard(self)
        _reading_now.discard(self.dl_id)
        took = time.monotonic() - self.started
        reading = took - self.capped
        measured = None
        if not self.counts or reading < STINT_MIN_SECONDS or self.bytes < self.piece:
            pass
        elif self.capped > STINT_MAX_CAPPED * took:
            pass  # it measured the speed cap
        else:
            measured = (self.url, self.bytes / reading, self.readers)
        if not measure:
            return measured
        _record_stint(measured)
        return None


def _record_stint(measured):
    """Blend what a stint measured, (url, bytes per second, the most HTTP
    downloads reading at once), into its download mirror's speed estimate;
    None: nothing."""
    if measured:
        url, bps, readers = measured
        _record_speed(url, bps, readers)


def _record_speed(url, bps, readers):
    """A measurement of `url`'s download mirror taken while `readers` HTTP
    downloads were reading at most: they share the bandwidth, so it counts
    for less (its blend weight divided by them)."""
    from zimi import mirrorrank

    mirrorrank.record(url, bps, mirrorrank.BLEND_WEIGHT / readers)


def save_measurements_now():
    """Quit: what the running downloads have read so far still measures
    their download mirrors, and the speed estimates are saved (the only
    save of them at exit: the stints end first)."""
    from zimi import mirrorrank

    with _stints_lock:
        stints = list(_open_stints)
    for stint in stints:
        stint.end()
    mirrorrank.save_now()


atexit.register(save_measurements_now)


def save_before_exit():
    """What leaving saves (the exit hooks: note_exiting's save of the pending
    downloads, then save_measurements_now), for an exit that runs no exit
    hooks: the desktop app's restart."""
    _save_verified_at_exit()
    save_measurements_now()


class _SlowWatch:
    """The slow-mirror rule's window over one connection: the average speed
    over the last SLOW_WINDOW_SECONDS of reading, paused time left out, and
    the most HTTP downloads reading at once in that time."""

    def __init__(self):
        self.paused = 0.0  # seconds paused since it began, left out of its clock
        self.restart()

    def _clock(self):
        return time.monotonic() - self.paused

    def restart(self):
        """A fresh window, from now."""
        self.total = 0
        self.readers = 1  # the most reading at once since the last sample
        # (clock, total bytes then, the most reading at once in the stretch it ends)
        self.samples = collections.deque([(self._clock(), 0, 1)])

    def pause(self, seconds):
        self.paused += seconds

    def read(self, nbytes, readers):
        """`nbytes` read, with `readers` HTTP downloads reading now, this one included."""
        self.total += nbytes
        self.readers = max(self.readers, readers)
        now = self._clock()
        if now - self.samples[-1][0] >= SLOW_WINDOW_SECONDS / 20:
            self.samples.append((now, self.total, self.readers))
            self.readers = readers
        # The oldest sample kept is the last one a whole window back.
        while len(self.samples) > 1 and self.samples[1][0] <= now - SLOW_WINDOW_SECONDS:
            self.samples.popleft()

    def speed(self):
        """Bytes per second over the last window, or None until a whole
        window has passed."""
        since, then, _ = self.samples[0]
        took = self._clock() - since
        if took < SLOW_WINDOW_SECONDS:
            return None
        return (self.total - then) / took

    def most_readers(self):
        """The most HTTP downloads reading at once over the last window."""
        return max([self.readers] + [r for _, _, r in list(self.samples)[1:]])


def _expected_speed(dl, url, readers):
    """What `url`'s download mirror is expected to serve this download, in
    bytes per second: its speed estimate (a stale one too), under a speed
    cap no more than the download's share of it with `readers` HTTP
    downloads reading. None: never measured."""
    from zimi import mirrorrank

    expected = mirrorrank.known_speed(url, dl.get("_probed"))
    if expected is None:
        return None
    cap = _download_rate_bps()
    if cap:
        # The cap is one bucket every HTTP download reading draws from.
        expected = min(expected, cap / max(1, readers))
    return expected


def _slow_speed_or_new_window(dl, url, watch):
    """The speed `watch` measured when its window is slow and the
    slow-mirror rule applies to `url` now, else None. When the rule does not
    apply (a locked download, a download mirror never measured, the setting
    off), `watch` also starts a fresh window."""
    from zimi import p2p as _p2p

    measured = watch.speed()
    if measured is None:
        return None
    # (locked: left only on an error)
    expected = None if dl.get("mirror_locked") else _expected_speed(dl, url, watch.most_readers())
    if expected is not None and measured >= SLOW_FRACTION * expected:
        return None  # fast enough: the window slides on
    if expected is not None and _p2p.get_move_off_slow_mirrors():  # (read once a window, when slow)
        return measured
    watch.restart()  # the rule does not apply now: a fresh window
    return None


def _slow_probe_due(dl):
    """Whether the slow-mirror rule may probe the download mirrors again."""
    return time.monotonic() >= dl.get("_slow_probe_after", 0)


def _slow_move_to(dl, url, measured, probe):
    """Where a download measuring `measured` bytes per second on `url`'s
    download mirror moves to for slowness, or None: the download mirrors
    are ranked again (with `probe`, probing the ones with no fresh estimate;
    then not again for SLOW_REPROBE_SECONDS), and the one expected to be
    fastest is taken if it is expected to be SLOW_FASTER_BY times as fast."""
    from zimi import mirrorrank

    if probe:
        dl["_slow_probe_after"] = time.monotonic() + SLOW_REPROBE_SECONDS
        with _download_lock:
            dl["_slow_probe"] = True  # Fastest pressed meanwhile is the person's move
        try:
            dl["mirrors"] = _rank_download_mirrors(dl)
        except Exception as e:
            log.debug("mirror probe failed for %s: %r", dl["filename"], e)
        finally:
            with _download_lock:
                dl.pop("_slow_probe", None)
    now = time.monotonic()
    left_out = {
        url,
        *dl.get("_mirror_failed", ()),
        *dl.get("_mirror_dropped", ()),
        *(u for u, until in dl.get("_left_as_slow", {}).items() if now < until),
    }
    known = mirrorrank.fresh_estimates([u for u in dl.get("mirrors", ()) if u not in left_out], dl.get("_probed"))
    best = max(known, key=lambda u: known[u].bps, default=None)
    if best and known[best].bps >= SLOW_FASTER_BY * measured:
        return best
    return None


def _left_as_slow(dl, url):
    """The download left `url`'s download mirror for slowness: the slow
    window's measured speed blends into its speed estimate, what its own
    probe measured of it no longer counts (that estimate ranks it), and the
    rule does not move back to it for SLOW_RETURN_SECONDS (in memory only:
    a restart forgets that)."""
    measured = dl.pop("_slow_measured", None)
    if measured:
        _record_speed(url, *measured)
    dl.get("_probed", {}).pop(url, None)
    dl.setdefault("_left_as_slow", {})[url] = time.monotonic() + SLOW_RETURN_SECONDS
    _save_pending_downloads()  # a restart now must not bring the probe result back


def _note_move(dl, leaving, to, reason):
    """A mirror move Zimi made on its own, from `leaving` to `to`, for `reason`
    (one of AUTOMATIC_MOVE_REASONS): the row shows it, and the download
    activity log keeps it. Only a move between two download mirrors counts
    (not to or from the direct URL)."""
    mirrors = dl.get("mirrors", ())
    if leaving not in mirrors or to not in mirrors:
        return
    from_host, to_host = urlparse(leaving).netloc, urlparse(to).netloc
    move = {"from_host": from_host, "to_host": to_host, "reason": reason}
    dl["last_move"] = {**move, "at": time.time()}
    _record_download_activity(dl, "mirror_moved", f"{reason}: {from_host} -> {to_host}", move)


def _cut_for_a_move(tmp_dest, check):
    """A mirror move: what is past the last whole piece checked is cut off,
    and the next download mirror sends it again."""
    if check:
        os.truncate(tmp_dest, check.verified)
    return False, MIRROR_MOVE


def _download_from_url(dl, url, tmp_dest, asked_again=False, others_left=False):
    """Attempt to download from a single URL. Returns (success, error_msg).

    Downloads to a .zim.tmp file first. Supports resuming via HTTP Range header.
    On transient failure, keeps the .tmp file for resume on the next mirror.
    `asked_again`: this asks for the rest after a pause may have cut the
    connection. `others_left`: another source is still to be tried. With
    both, the whole file back fails, and the next source goes on from the
    partial; with nothing left, the file starts again.
    """
    dl["_mirror_url"] = url  # track current mirror for UI display
    dl["_connected_to"] = url  # the download mirror the bytes come from
    dl.pop("_woken", None)  # a fresh connection: nothing has woken it
    metalink = _piece_checksums(dl)
    check = _check_partial(dl, url, tmp_dest, metalink) if metalink else None
    existing_size = 0
    if os.path.exists(tmp_dest):
        existing_size = os.path.getsize(tmp_dest)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    if existing_size > 0:
        req.add_header("Range", f"bytes={existing_size}-")
        log.info(
            "Resuming download of %s from %d bytes via %s",
            dl["filename"],
            existing_size,
            urlparse(url).hostname,
        )
    else:
        log.info("Downloading %s from %s", dl["filename"], urlparse(url).hostname)
    try:
        if dl.get("_source") == "peer":
            # Peer pulls are plain HTTP to a LAN IP literal; refuse redirects
            # so a peer can't bounce us off-LAN. No SSL context needed.
            resp = _NO_REDIRECT_OPENER.open(req, timeout=DOWNLOAD_READ_TIMEOUT_SECONDS)
        elif dl.get("_public_only"):
            from zimi import netguard as _ng

            opener = urllib.request.build_opener(
                _PublicOnlyRedirectHandler(_ng.PrivateGuard()),
                _PublicOnlyHTTPHandler(),
                _PublicOnlyHTTPSHandler(context=_srv.SSL_CTX),
            )
            resp = opener.open(req, timeout=DOWNLOAD_READ_TIMEOUT_SECONDS)
        else:
            resp = urllib.request.urlopen(req, timeout=DOWNLOAD_READ_TIMEOUT_SECONDS, context=_srv.SSL_CTX)
    except urllib.error.HTTPError as e:
        if e.code == 416 and existing_size > 0:
            # Range not satisfiable — file already complete
            return True, None
        return False, f"HTTP {e.code} from {urlparse(url).hostname}"
    except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as e:
        return False, f"{type(e).__name__} from {urlparse(url).hostname}: {e}"
    ignored_range = False  # a Range was sent and the whole file came back
    if resp.status == 206:
        content_range = resp.headers.get("Content-Range", "")
        try:
            if "/" in content_range:
                total = int(content_range.split("/")[1])
            else:
                total = existing_size + int(resp.headers.get("Content-Length", 0))
        except (ValueError, IndexError):
            total = existing_size + int(resp.headers.get("Content-Length", 0))
        # Resume sanity: the partial on disk was written toward a known total.
        # If this mirror reports a different total, the remote file changed (or
        # the mirror serves a different build) and appending would splice two
        # files into a corrupt ZIM. Discard the partial and restart this mirror
        # clean rather than resume onto a mismatched file.
        expected = dl.get("size_bytes") or 0
        if expected and total and total != expected:
            resp.close()
            log.warning(
                "Resume size mismatch for %s (partial expected %d, %s has %d) "
                "— discarding partial and restarting clean",
                dl["filename"],
                expected,
                urlparse(url).hostname,
                total,
            )
            try:
                os.remove(tmp_dest)
            except OSError as e:
                # The retry below only works because the partial is gone — with
                # it still on disk we would send Range again, get the same
                # mismatched 206, and recurse until the stack blew.
                log.error("Cannot remove stale partial %s: %s", tmp_dest, e)
                return False, "could not discard mismatched partial download"
            # Re-enter with no partial present → plain GET (200/wb) from zero.
            return _download_from_url(dl, url, tmp_dest)
        dl["total_bytes"] = total
        dl["downloaded_bytes"] = existing_size
        mode = "ab"
    else:
        # With another source left to go on from the partial, keep it; with
        # none, starting again is the way to finish.
        if asked_again and existing_size > 0 and others_left:
            resp.close()
            return False, f"{urlparse(url).hostname} sent the whole file, not the rest"
        total = int(resp.headers.get("Content-Length", 0))
        dl["total_bytes"] = total
        dl["downloaded_bytes"] = 0  # reset: mirror doesn't support resume
        ignored_range = existing_size > 0
        existing_size = 0
        mode = "wb"
    # A download mirror may drop a connection a pause left idle, loudly or in
    # silence. When this one can resume (it answered a Range, or says it takes
    # them and was not just shown ignoring one), a connection that breaks or
    # goes quiet after a pause asks it again for the rest, rather than count
    # that as its failure; one still open just reads on. Once it has carried
    # on for a while, its errors are its own again.
    can_resume = mode == "ab" or (
        not ignored_range and resp.headers.get("Accept-Ranges", "").lower() == "bytes"
    )
    sock = _socket_of(resp)
    dl["_reading"] = sock  # for a mirror move to wake a read that hangs
    after_pause = False
    since_pause = 0
    survived_bytes = PAUSE_SURVIVED_BYTES

    def a_pause_may_have_cut_it():
        return after_pause and can_resume and not dl.get("cancelled")

    if check and mode == "wb":
        check.start_again_at(0)  # the file starts again
        check.size = total or check.size
        dl["_verified_bytes"] = check.verified
        _save_pending_downloads()  # what was verified is being written over
    elif check and total:
        check.size = total
    next_save = time.monotonic() + VERIFIED_SAVE_SECONDS
    bad_piece = None  # where a piece that failed its checksum starts
    # The slow-mirror rule watches a download mirror of a .meta4 download.
    watched = bool(dl.get("_metalink")) and url in dl.get("mirrors", ())
    watch = _SlowWatch()
    try:
        stint = _Stint(dl, url)  # first, so the finally below always ends it
        with open(tmp_dest, mode) as f:
            while not dl.get("cancelled"):
                # Pause = freeze the read loop without releasing the slot. The
                # user can pause some active downloads to give bandwidth to
                # another.
                if dl.get("paused"):
                    # A pause ends a stint (it is not reading), so the time it
                    # takes counts for nothing, even when Quit comes first.
                    stint.end()
                    if check:
                        _save_pending_downloads()  # a pause may be the last of this run
                    paused_at = time.monotonic()
                    _wait_while_paused(dl)
                    watch.pause(time.monotonic() - paused_at)
                    # What arrived during it comes at once and measures
                    # nothing: the next stint starts once that is read.
                    stint = _Stint(dl, url, measures=False)
                    after_pause, since_pause = True, 0
                    if can_resume and sock is not None:
                        # (else nothing could ask it again: no use cutting it short)
                        sock.settimeout(PAUSED_READ_TIMEOUT_SECONDS)
                        # What the system took in during the pause arrives at
                        # once and proves nothing.
                        rcvbuf = sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
                        survived_bytes = max(PAUSE_SURVIVED_BYTES, PAUSE_SURVIVED_BUFFERS * rcvbuf)
                if dl.get("cancelled"):
                    break
                if dl.get("_move_to"):
                    break  # a mirror move, made below once the file is closed
                chunk = resp.read(DOWNLOAD_READ_BYTES)
                if not chunk:
                    break
                f.write(chunk)
                stint.read(len(chunk))
                if stint.due():
                    stint.end()
                    stint = _Stint(dl, url)
                dl["downloaded_bytes"] = dl.get("downloaded_bytes", 0) + len(chunk)
                bad_piece = check.feed(chunk) if check else None
                if check:
                    if check.mixed_piece_passed():
                        dl["_tail_from"] = url  # the bytes after the last whole piece are this one's
                    else:
                        # A piece begun elsewhere is still unfinished: no one
                        # download mirror sent it, whoever sent the start.
                        dl["_tail_from"] = None
                    dl["_verified_bytes"] = check.verified
                    unsaved = check.verified - (dl.get("_verified_saved") or 0)
                    if time.monotonic() >= next_save or unsaved >= VERIFIED_SAVE_BYTES:
                        next_save = time.monotonic() + VERIFIED_SAVE_SECONDS
                        _save_pending_downloads()
                if bad_piece is not None:
                    # Cut the bad piece off; another download mirror sends it.
                    f.truncate(bad_piece)
                    break
                if after_pause:
                    since_pause += len(chunk)
                    if since_pause >= survived_bytes:
                        after_pause = False
                        stint.end()
                        stint = _Stint(dl, url)
                        if sock is not None:
                            sock.settimeout(DOWNLOAD_READ_TIMEOUT_SECONDS)
                # Global download-speed cap (shared across all HTTP pulls).
                delay = _download_throttle.consume(len(chunk), _download_rate_bps())
                if delay > 0:
                    stint.held_back(delay)
                    time.sleep(delay)
                if watched:
                    watch.read(len(chunk), len(_reading_now))
                    measured = _slow_speed_or_new_window(dl, url, watch)
                    if measured is not None:
                        probe = _slow_probe_due(dl)
                        if probe:
                            # A probe meanwhile is not reading. What the
                            # stint measured counts only if the window does not.
                            held = stint.end(measure=False)
                        move_to = _slow_move_to(dl, url, measured, probe)
                        with _download_lock:
                            # (a person's pick goes first; a Lock ticked meanwhile keeps it here)
                            slow_move = bool(move_to and not dl.get("_move_to") and not dl.get("mirror_locked"))
                            if slow_move:
                                dl["_move_to"] = move_to
                                dl["_move_reason"] = "slow"
                                # Measured into the speed estimate of the one it leaves.
                                dl["_slow_measured"] = (measured, watch.most_readers())
                        if slow_move:
                            stint.counts = False  # (the window measures it)
                        elif probe:
                            _record_stint(held)
                        if dl.get("_move_to"):
                            break
                        watch.restart()  # it stays: a fresh window
                        if probe:
                            stint = _Stint(dl, url)
    except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as e:
        stint.end()  # before any new connection below begins its own
        resp.close()
        if dl.get("_move_to") and not dl.get("cancelled"):
            return _cut_for_a_move(tmp_dest, check)  # the move woke the read
        if a_pause_may_have_cut_it():
            return _download_from_url(dl, url, tmp_dest, True, others_left)  # resumes from the partial
        return False, f"Transfer error from {urlparse(url).hostname}: {e}"
    finally:
        stint.end()
        dl.pop("_reading", None)
    resp.close()
    if bad_piece is not None and check.piece_of(bad_piece) == check.mixed_piece:
        # Part of the piece was there before this download mirror sent the rest: no
        # telling who sent it wrong. It is fetched again from here, whole.
        return _download_from_url(dl, url, tmp_dest, asked_again, others_left)
    if bad_piece is not None:
        # Dropped for the rest of this download: it sent bad data once. The
        # direct URL is Kiwix's redirector; the listed download mirror it
        # landed on sent the piece, so that one goes too.
        dl.setdefault("_mirror_dropped", set()).update({url, resp.geturl()})
        _save_pending_downloads()  # a restart must not ask it again either
        return False, f"Bad piece at byte {bad_piece} from {urlparse(url).hostname}"
    if dl.get("cancelled"):
        return True, "Cancelled"
    if dl.get("_move_to"):
        # Asked between reads, or a woken read that ended rather than broke.
        return _cut_for_a_move(tmp_dest, check)
    # Verify size
    if total > 0:
        actual = os.path.getsize(tmp_dest)
        if actual < total and a_pause_may_have_cut_it():
            return _download_from_url(dl, url, tmp_dest, True, others_left)  # resumes from the partial
        if actual != total:
            return (
                False,
                f"Size mismatch from {urlparse(url).hostname}: expected {total}, got {actual}",
            )
    return True, None


def _title_from_filename(filename):
    """Extract a readable title from a ZIM filename for history events."""
    name = re.sub(r"_\d{4}-\d{2}\.zim$", "", filename).replace(".zim", "")
    # Try OPDS cache for a proper title
    for _ts, _total, items in _opds_cache.values():
        for it in items:
            dl_fn = (it.get("download_url") or "").split("/")[-1]
            if dl_fn == filename:
                return {"title": it.get("title", ""), "name": it.get("name", name)}
    # Fallback: humanize filename
    return {"title": name.replace("_", " ").title(), "name": name}


def _download_by_id(dl_id):
    """The download record with this id — active or still queued — or None."""
    with _download_lock:
        dl = _active_downloads.get(dl_id)
        if dl is not None:
            return dl
        return next((q for q in _download_queue if q.get("id") == dl_id), None)


def download_subject(dl):
    """What to call this transfer in the activity journal: the library's title
    for the ZIM if it already knows one, else the name read off the filename.
    Never the path — the journal is read by people, and it travels in backups.
    """
    filename = dl.get("filename", "")
    try:
        for z in _srv._zim_list_cache or []:
            if z.get("file") == filename:
                return z.get("title") or z.get("name") or filename
    except Exception as e:
        log.debug("Could not name %s from the library cache: %s", filename, e)
    named = _title_from_filename(filename)
    return named.get("title") or named.get("name") or filename


def _record_download_activity(dl, outcome, detail="", move=None):
    """File a finished transfer in the activity journal, under whoever asked.

    A download with no actor on it is one the SERVER started: the auto-updater,
    the nightly scheduler, or a resume after a restart (the pending-downloads
    snapshot deliberately keeps only what it takes to restart a transfer, so a
    resumed one is genuinely the server's doing).

    `move`: a mirror move Zimi made on its own ({"reason", "from_host",
    "to_host"}); it moved no file, so no size goes with it, and it is the
    server's doing, whoever started the download.
    """
    tag = dl.get("_activity") or {}
    try:
        from zimi import manage as _manage

        _manage.record_activity(
            tag.get("type") or ("update" if dl.get("is_update") else "download"),
            download_subject(dl),
            outcome=outcome,
            detail=detail,
            actor=None if move else tag.get("actor"),
            size_bytes=None if move else dl.get("total_bytes") or dl.get("size_bytes"),
            move=move,
        )
    except Exception as e:
        log.debug("Could not journal activity for %s: %s", dl.get("filename"), e)


def _remove_renamed_predecessor(dl, removed_versions):
    """The download is the successor of a ZIM renamed upstream: remove the old
    file now the new one is complete. Returns the old file's short name."""
    old_path = dl.get("replaces")
    if not old_path or not os.path.isfile(old_path) or not os.path.isfile(dl["dest"]):
        return None
    old_short = _srv._zim_short_name(old_path)
    try:
        _srv.release_zim_handles([old_short])
        os.remove(old_path)
        removed_versions.append(os.path.basename(old_path))
        log.info("Removed renamed ZIM: %s", os.path.basename(old_path))
    except OSError as e:
        log.warning("Could not remove renamed ZIM %s: %s", old_path, e)
        return None
    return old_short


def _carry_zim_state(old, new):
    """What is kept per ZIM, keyed by its short name, follows a rename:
    favorites, collections, the category override and who may read it."""
    if old == new:
        return

    def swap(names):
        out = [new if n == old else n for n in names]
        return [n for i, n in enumerate(out) if n not in out[:i]]

    try:
        with _srv._collections_lock:
            data = _srv._load_collections()
            data["favorites"] = swap(data.get("favorites", []))
            for col in data.get("collections", {}).values():
                col["zims"] = swap(col.get("zims", []))
            _srv._save_collections(data)
        with _srv._library_layout_lock:
            layout = _srv._load_library_layout()
            if old in layout["overrides"]:
                layout["overrides"].setdefault(new, layout["overrides"].pop(old))
                _srv._save_library_layout(layout)
        if old in _srv._auto_update_skips:
            set_auto_update_skip(old, False)
            set_auto_update_skip(new, True)
        from zimi import users

        users.rename_zim(old, new)
    except Exception as e:
        log.warning("Could not carry %s's settings to %s: %s", old, new, e)


def _post_download_finalize(dl):
    """Bookkeeping shared by both the HTTP-mirror and BT success paths.

    Removes older versions of the same ZIM, refreshes server caches,
    appends to history. Idempotent — safe if dl['dest'] already exists.
    """
    # Remove older versions of the same ZIM
    removed_versions = []
    prefix, new_date = _srv._extract_zim_date(dl["filename"])
    old_short = _remove_renamed_predecessor(dl, removed_versions)
    if new_date:
        try:
            for f in os.listdir(_srv.ZIM_DIR):
                if (
                    _srv._extract_zim_date(f)[1] is not None
                    and _srv._extract_zim_date(f)[0] == prefix
                    and f.endswith(".zim")
                    and f != dl["filename"]
                ):
                    try:
                        # Release the superseded edition's pooled handles
                        # first. Windows will not unlink a file anyone still
                        # has open, and the reader who triggered this update
                        # has almost certainly had it open — so this remove
                        # failed there, into an `except OSError: pass`, and
                        # every update silently left its predecessor on disk.
                        # A no-op on POSIX.
                        try:
                            _srv.release_zim_handles([_srv._zim_short_name(f)])
                        except Exception as e:
                            log.debug("Handle release before removing %s: %s", f, e)
                        os.remove(os.path.join(_srv.ZIM_DIR, f))
                        removed_versions.append(f)
                        log.info("Removed old version: %s", f)
                    except OSError as e:
                        log.warning("Could not remove old version %s: %s", f, e)
        except OSError:
            pass
    # Register ONLY the new file. The old shape here — load_cache(force=True)
    # under _zim_lock — re-scanned every archive in the library while holding
    # the lock every libzim request needs; on a Pi serving a big library off a
    # NAS mount that starved all requests for minutes and read as a crash
    # (#51). register_zim_file extracts the new ZIM's metadata OFF the lock
    # and only splices under it; the full rescan survives as the fallback.
    registered = False
    try:
        registered = _srv.register_zim_file(dl["dest"], removed_files=removed_versions)
    except Exception as e:
        log.warning(
            "Incremental registration of %s failed (%s) — falling back to a "
            "full library rescan",
            dl["filename"],
            e,
        )
    if not registered:
        with _srv._zim_lock:
            _srv.load_cache(force=True)
    if old_short:
        _carry_zim_state(old_short, _srv._zim_short_name(dl["filename"]))
    _srv._search_cache_clear()
    _srv._suggest_cache_clear()
    _srv._clean_stale_title_indexes()
    threading.Thread(target=_srv._build_all_qid_indexes, daemon=True).start()
    zim_info = {}
    try:
        for z in _srv._zim_list_cache or []:
            if z.get("file") == dl["filename"]:
                zim_info = {
                    "title": z.get("title", ""),
                    "name": z.get("name", ""),
                    "has_icon": z.get("has_icon", False),
                }
                break
    except Exception as e:
        log.debug("Failed to cache ZIM metadata for download history: %s", e)
    _record_download_activity(dl, "ok")
    event_type = "updated" if dl.get("is_update") else "download"
    _srv._append_history(
        {
            "event": event_type,
            "ts": time.time(),
            "filename": dl["filename"],
            "size_bytes": dl.get("total_bytes", 0),
            **zim_info,
        }
    )


def _end_cancelled(dl):
    """A cancelled download's thread is ending: its row says so."""
    dl["done"] = True
    dl["error"] = "Cancelled"


def _download_thread(dl):
    """Background thread that downloads a file with mirror rotation.

    Tries the .meta4's download mirrors fastest first, by the mirror probe
    (Kiwix's order when nothing was probed), then the direct URL; mirrors
    that failed get one more try after that. On failure, rotates to the next. Downloads to a .zim.tmp file first, then atomically
    renames on completion. The .tmp file is preserved across mirror attempts
    so resume works even when switching mirrors.

    On any exit path the queue drains so a waiting download can take this slot.
    """
    tmp_dest = dl["dest"] + ".tmp"
    mirrors = list(dl.get("mirrors", [dl["url"]]))
    try:
        if dl.pop("_paused_at_start", False):
            # Paused before a restart: nothing is asked of anyone, not even
            # its .meta4, until it is resumed.
            _wait_while_paused(dl)
            if dl.get("cancelled"):
                _end_cancelled(dl)
                return
        # Resolve the metalink mirror list here, off the request thread (a slow
        # or unreachable meta4 fetch must never stall the /manage/download POST).
        meta4 = dl.get("_meta4")
        if meta4:
            try:
                fetched = _fetch_mirrors(meta4)
                if fetched and fetched.mirrors:
                    # Kept whole: each mirror's country and priority, and the
                    # piece checksums later checks read.
                    dl["_metalink"] = fetched
                    dl["mirrors"] = [m.url for m in fetched.mirrors]
                    # Here, off the request path, so the status and the Change
                    # mirror menu can show them from now on, before any probe.
                    from zimi import mirrorrank

                    mirrorrank.load_estimates()
            except Exception as e:
                log.debug("meta4 mirror fetch failed (%s) — using direct URL", e)
        # BT-first attempt when a backend is configured AND we can find a
        # plausible torrent companion. Falls through to the HTTP mirror loop
        # on any non-success outcome — never strands the user's download.
        from zimi import p2p as _p2p

        _bt_outcome = None
        _torrent_url = None
        # An engine switch mid-download carries on with the new engine; a
        # second switch inside the same download is a person trying engines,
        # and the third gets HTTP.
        for _attempt in range(ENGINE_RESTARTS):
            try:
                _backend = _p2p.get_backend(data_dir=_srv.ZIMI_DATA_DIR)
            except Exception:
                _backend = None
            if _backend and _torrent_url is None:
                _torrent_url = _resolve_torrent_url(dl["url"]) or ""
            if not (_backend and _torrent_url):
                _bt_outcome = None if _bt_outcome is None else "fallback"
                break
            try:
                _bt_outcome = _try_bt_download(
                    _backend,
                    dl,
                    torrent_url=_torrent_url,
                    staging_dir=_p2p.get_staging_dir(_srv.ZIMI_DATA_DIR),
                )
            except Exception as e:
                log.warning("BT path raised: %s — falling back to HTTP", e)
                _bt_outcome = "fallback"
            if _bt_outcome != "restart":
                break
        if _bt_outcome == "restart":
            # Out of restarts: HTTP brings the file, so the torrent the last
            # engine may still hold goes (remove never touches the library).
            _bt_outcome = "fallback"
            if dl.get("bt_info_hash"):
                # The retired engine, and the live one when it is the same
                # client restarted, may each still hold it.
                for engine in {
                    id(e): e for e in (_backend, _p2p.peek_backend()) if e is not None
                }.values():
                    try:
                        engine.remove(dl["bt_info_hash"], delete_files=True)
                    except Exception as e:
                        log.debug(
                            "BT: could not drop %s after restarts: %s",
                            dl["filename"],
                            e,
                        )
        if _bt_outcome is not None:
            if _bt_outcome == "success":
                dl["done"] = True
                log.info("BT download complete: %s", dl["filename"])
                _post_download_finalize(dl)
                return
            if _bt_outcome == "cancelled":
                _end_cancelled(dl)
                return
            if _bt_outcome == "stopped":
                return  # still pending; the next start picks it up
            # Otherwise fall through to HTTP — nothing else to do here.
            # A BT attempt left _source="bt" and stale peer counts on the dl;
            # reset them so the UI reflects the HTTP transport it's now on
            # (matters most for a user-triggered switch-to-direct).
            dl["_source"] = "http"
            dl["bt_peers"] = 0
            dl["switch_direct"] = False
            dl["checking"] = (
                False  # HTTP verifies nothing; the row must not say it does
            )

        # A partial file already here is checked against the piece checksums
        # (past what was verified before a restart) before anything more is
        # fetched, so the probe sees what is really left.
        metalink = _piece_checksums(dl)
        if metalink:
            _check_partial(dl, None, tmp_dest, metalink)

        # The download mirrors, fastest first by the mirror probe (Kiwix's
        # order when there is nothing to probe); the direct URL (a redirector
        # to one of them) comes after every one of them, as the last resort.
        if dl.get("_metalink"):
            # A fresh download keeps what its probe brought of piece 0, when
            # its .meta4 has the checksum to check it by and the piece is
            # small enough to hold in memory.
            probe_piece = None
            if metalink and metalink.piece_length <= PROBE_PIECE_MAX_BYTES and not os.path.exists(tmp_dest):
                probe_piece = _ProbePiece(dl, metalink)
            try:
                dl["mirrors"] = _rank_download_mirrors(dl, probe_piece=probe_piece)
            except Exception as e:
                # The probe only picks where to start. Whatever goes wrong in
                # it, the download goes ahead in Kiwix's order: it must never
                # fail the download or cost a resumed one its bytes.
                log.debug("mirror probe failed for %s: %r", dl["filename"], e)
            mirrors = dl["mirrors"] + [u for u in mirrors if u not in dl["mirrors"]]
            hand_picked = dl.get("_hand_picked")
            if hand_picked in dl["mirrors"]:
                # Picked by hand before a restart: tried first, the ranking after.
                mirrors = _to_front(hand_picked, mirrors)
            elif hand_picked:
                # No longer one of its download mirrors: nothing to keep or
                # lock, and a restart must not bring it back.
                _clear_hand_pick(dl)
                _save_pending_downloads()
            if probe_piece is not None and not dl.get("cancelled"):
                _start_with_probe_piece(dl, tmp_dest, probe_piece)
            probe_piece = None  # not held for the rest of the download
        success = False
        last_error = None
        # One dropped for a bad piece (before a restart too) is never asked
        # again this download, in any round; the direct URL still is.
        queue = [u for u in mirrors if u not in dl.get("_mirror_dropped", ())]
        tried_again = False
        tries = 0
        leaving = None  # the download mirror the download is leaving
        why = None  # why, when Zimi chose to leave it
        while queue:
            move_to, reason = _next_move(dl)
            if move_to:
                # The chosen download mirror goes next; the rest keep their order.
                queue = _to_front(move_to, queue)
                why = reason  # (None: a move the person asked for)
            mirror_url = queue.pop(0)
            if dl.get("cancelled"):
                _end_cancelled(dl)
                return
            if why and leaving != mirror_url:
                if why == "slow":
                    _left_as_slow(dl, leaving)
                _note_move(dl, leaving, mirror_url, why)
            leaving = mirror_url
            tries += 1
            # The retry round below comes only after a first round of a .meta4 download.
            others_left = bool(queue) or (not tried_again and bool(dl.get("_metalink")))
            ok, err = _download_from_url(dl, mirror_url, tmp_dest, others_left=others_left)
            if err == MIRROR_MOVE:
                # Not its fault, and not a try: it is not marked failed, and
                # comes straight after the one the download moves to.
                tries -= 1
                queue.insert(0, mirror_url)
                continue
            if ok:
                if err == "Cancelled":
                    _end_cancelled(dl)
                    return
                success = True
                break
            last_error = err
            log.warning("Mirror failed for %s: %s", dl["filename"], err)
            why = "bad_piece" if mirror_url in dl.get("_mirror_dropped", ()) else "error"
            if mirror_url == dl.get("_hand_picked"):
                # Even a locked download mirror is left on an error or a bad
                # piece; the hand pick, and its lock, end there, and a
                # restart must not bring them back.
                _clear_hand_pick(dl)
                _save_pending_downloads()
            # Still a download mirror (a later move may try it again), but
            # at the back of the list and marked as having failed.
            dl.setdefault("_mirror_failed", set()).add(mirror_url)
            if mirror_url in dl.get("mirrors", []):
                dl["mirrors"] = [u for u in dl["mirrors"] if u != mirror_url] + [mirror_url]
            if not queue and not tried_again and dl.get("_metalink"):
                # Everything has been tried once, the direct URL included:
                # the download mirrors that failed get one more go, in turn,
                # since a mirror's error is often a passing one. One that
                # sent a bad piece is never asked again this download.
                tried_again = True
                # By now every download mirror has been tried, and failed.
                dropped = dl.get("_mirror_dropped", ())
                queue = [u for u in dl["mirrors"] if u not in dropped]
                _wait_unless_cancelled(dl, MIRROR_RETRY_WAIT_SECONDS)
                _wait_while_paused(dl)
        if not success:
            if dl.get("cancelled"):
                _end_cancelled(dl)
                return
            dl["done"] = True
            if dl.get("_meta4"):
                # A .meta4 download tries again; the count says so. What the
                # last source said goes only to the log, even when its .meta4
                # could not be read and only the direct URL was left.
                log.warning("Every download source failed for %s. Last: %s", dl["filename"], last_error)
                dl["error"] = f"All {len(mirrors)} download sources failed or were dropped after {tries} tries"
                detail = dl["error"]
            else:
                # Others (a peer pull, a checksum-named release file) keep their error.
                dl["error"] = f"All {len(mirrors)} mirror(s) failed. Last: {last_error}"
                detail = str(last_error or "")
            _record_download_activity(dl, "failed", detail)
            _srv._append_history(
                {
                    "event": "download_failed",
                    "ts": time.time(),
                    "filename": dl["filename"],
                    "error": dl["error"],
                    **_title_from_filename(dl["filename"]),
                }
            )
            return
        # The whole file against the sha-256 its .meta4 publishes, before
        # anything else reads it as a ZIM.
        matched = _whole_file_matches(dl, tmp_dest)
        if dl.get("cancelled"):
            _end_cancelled(dl)
            return
        if not matched:
            log.error("Downloaded file does not match its .meta4 sha-256: %s", loggable(dl["filename"]))
            raise RuntimeError("downloaded file does not match its .meta4 checksum")
        # Same libzim gate as the BT path: a complete-but-corrupt file must
        # never be installed, whatever transport delivered it. Raising here
        # lands in the non-transient handler below (tmp removed, error set).
        try:
            _srv.open_archive(tmp_dest)
        except Exception as e:
            log.error(
                "Downloaded file failed libzim validation (%s): %s",
                dl["filename"],
                e,
            )
            raise RuntimeError("downloaded file failed validation") from e
        # A download that names its checksum (Almanac HD's release file) installs only that file.
        if not _checksum_ok(dl, tmp_dest):
            log.error("Downloaded file does not match its checksum: %s", loggable(dl["filename"]))
            raise RuntimeError("downloaded file does not match its checksum")
        # Atomic rename: tmp → final
        os.replace(tmp_dest, dl["dest"])
        dl["done"] = True  # Mark done immediately so UI shows completion
        log.info(
            "Download complete: %s via %s, refreshing library",
            dl["filename"],
            urlparse(dl.get("_mirror_url", dl["url"])).hostname,
        )
        _post_download_finalize(dl)
        # The BT toggle promises seeding; an HTTP completion (fresh download
        # or BT fallback) must seed too, or niche/updated ZIMs never share.
        _seed_after_http_download(dl)
    except Exception as e:
        is_transient = isinstance(
            e, (urllib.error.URLError, TimeoutError, ConnectionError, OSError)
        )
        if not is_transient:
            try:
                os.remove(tmp_dest)
            except OSError:
                pass
        dl["done"] = True
        if isinstance(e, _MendingOutage):
            log.warning("Download failed for now: %s (%s); its partial is kept for Retry", loggable(dl["filename"]), e)
        else:
            log.error("Download thread exception for %s: %s", dl["filename"], e, exc_info=True)
        dl["error"] = "Download failed"
        if not dl.get("cancelled"):
            # dl["error"], not str(e): the exception can name a local path and
            # the journal is a display surface (and travels in backups). The
            # traceback is already in the log above.
            _record_download_activity(dl, "failed", dl["error"])
            _srv._append_history(
                {
                    "event": "download_failed",
                    "ts": time.time(),
                    "filename": dl["filename"],
                    "error": "Download failed",
                    **_title_from_filename(dl["filename"]),
                }
            )
    finally:
        # Always promote the next queued download into this freed slot.
        with _download_lock:
            if dl.get("cancelled"):
                _remove_cancelled_partial(dl)
            _drain_queue()
            _persist_pending_downloads()
        # An installed update leaves the old version's seed pointing at a
        # deleted file — retire it (cheap no-op otherwise).
        if dl.get("is_update") and dl.get("done") and not dl.get("error"):
            try:
                retire_stale_seeds()
            except Exception:
                pass


def _rank_download_mirrors(dl, asked=False, probe_piece=None):
    """The download's mirrors in the order to try them, by speed estimate and
    the probe.
    `asked`: a person chose "Fastest (test again)", which probes however
    little is left to fetch. `probe_piece` (a _ProbePiece): keeps a piece 0
    the probe brought whole.

    A paused download is probed once it is resumed; a probe that Pause cut
    short measured too little to go on, so Resume probes again.
    """
    from zimi import mirrorrank

    metalink = dl["_metalink"]
    # The catalog's Download button and updates send no size; the .meta4
    # knows it. A download resuming from a partial has only the rest to fetch.
    size = dl.get("size_bytes") or metalink.size
    probed = dl.setdefault("_probed", {})  # its own probe results: they rank first
    while True:
        _wait_while_paused(dl)
        if dl.get("cancelled"):
            return dl["mirrors"]
        stopped = False  # Cancel or Pause ended this probe

        def stop():
            nonlocal stopped
            stopped = stopped or bool(dl.get("cancelled") or dl.get("paused"))
            return stopped

        # One that sent a bad piece is never asked again this download, not
        # even for a probe: it stays at the back.
        dropped = dl.get("_mirror_dropped", ())
        usable = [u for u in dl["mirrors"] if u not in dropped]
        dl["probing"] = True
        before = dict(probed)
        try:
            ranked = mirrorrank.rank(
                usable,
                metalink.piece_length or mirrorrank.DEFAULT_PROBE_BYTES,
                bytes_left=None if size is None else _bytes_left(dl["dest"], size),
                stop=stop,
                asked=asked,
                probed=probed,
                keep_piece=None if probe_piece is None else probe_piece.offer,
                wants_piece=None if probe_piece is None else probe_piece.wants,
            )
        finally:
            dl["probing"] = False
        if probed != before:
            _save_pending_downloads()  # a restart goes by them too
        if dl.get("cancelled") or not stopped:
            return ranked + [u for u in dl["mirrors"] if u in dropped]


# The largest piece a download's starting probe keeps (see _ProbePiece): a
# .meta4 may name any piece size, and each probe holds its piece in memory
# until it is checked. Above it, the probe keeps no bytes.
PROBE_PIECE_MAX_BYTES = 16 * 1024 * 1024


class _ProbePiece:
    """The piece 0 a fresh download's starting probe brought whole and that
    passed its checksum. At most one is held, however many download mirrors
    the probe asks and however long a pause holds the download: each body is
    checked as it arrives, and kept or dropped at once."""

    def __init__(self, dl, metalink):
        self._dl = dl
        self._metalink = metalink
        self._lock = threading.Lock()
        self._url = None
        self._body = None
        self._taken = False  # the download has started: nothing is held from then on

    def _wanted(self, url):
        """Whether a piece from `url` would be kept: the first that passes,
        or one from the download mirror the download will read from (picked
        by hand) in place of another's; none once the download has taken
        its start (a probe that ends late)."""
        if self._taken:
            return False
        prefer = self._dl.get("_hand_picked")
        return self._body is None or (url == prefer and self._url != prefer)

    def wants(self, url):
        """Whether a piece from `url` would still be kept; a probe
        it says no to stops collecting its bytes (mirrorrank.rank's wants_piece)."""
        with self._lock:
            return self._wanted(url)

    def offer(self, url, body):
        """A probe brought `body` whole from `url` (mirrorrank.rank's
        keep_piece)."""
        with self._lock:
            if not self._wanted(url):
                return
        if not _passes_piece_0(self._dl, self._metalink, body):
            return
        with self._lock:
            if self._wanted(url):
                self._url, self._body = url, body

    def take(self):
        """The piece held (None: none), which it then holds no longer, and
        never holds another."""
        with self._lock:
            self._taken = True
            body, self._url, self._body = self._body, None, None
        return body


def _start_with_probe_piece(dl, tmp_dest, probe_piece):
    """A fresh download starts its file with the piece 0 its probe brought
    whole and that passed its checksum (`probe_piece`, which holds it no
    longer), if there is one; the first request then asks for the rest."""
    piece = probe_piece.take()
    if piece is None:
        return
    with open(tmp_dest, "wb") as f:
        f.write(piece)
    dl["_verified_bytes"] = dl["downloaded_bytes"] = len(piece)


def _passes_piece_0(dl, metalink, body):
    """Whether `body` is the file's whole piece 0, by its piece checksum."""
    check = _PieceCheck(metalink, 0, metalink.size or dl.get("size_bytes") or 0)
    return check.feed(body) is None and check.verified == len(body) > 0


def _fetch_mirrors(meta4_url):
    """Fetch a .meta4 and read it: the download mirrors in Kiwix's order and
    the piece checksums (a metalink.Download). None when the fetch or the
    read fails; the download then uses its direct URL."""
    from zimi import metalink

    try:
        req = urllib.request.Request(meta4_url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=15, context=_srv.SSL_CTX) as resp:
            xml = resp.read().decode("utf-8", "replace")
    except Exception as e:
        log.warning("Failed to fetch mirrors from %s: %s", meta4_url, e)
        return None
    return metalink.read_download(xml)


def _validate_zim_filename(filename):
    """Validate a .zim filename for safe use as a download destination.

    Returns (clean_basename, None) or (None, error). Strips any directory
    component so a crafted name can never escape ZIM_DIR.
    """
    filename = os.path.basename(filename or "")
    if not filename or ".." in filename:
        return None, "Invalid filename in URL"
    if not filename.endswith(".zim"):
        return None, "Only .zim files can be downloaded"
    if not re.match(r"^[\w.\-]+$", filename):
        return None, "Invalid characters in filename"
    return filename, None


def _live_download_id(filename):
    """Id of an active or queued download of `filename`, else None.

    One download per filename: a second request while the first is still
    running (a double click, an Update click from two tabs, a client retry)
    used to start a second worker for the same file. Both raced for the same
    staging file and destination; the loser found its staged file already
    moved and fell back to a full HTTP download of the same ZIM. Callers hand
    back the existing id instead. Takes _download_lock itself; code already
    holding it calls _live_download_id_locked.
    """
    with _download_lock:
        return _live_download_id_locked(filename)


def _live_download_id_locked(filename):
    for existing in list(_active_downloads.values()) + list(_download_queue):
        if (
            existing.get("filename") == filename
            and not existing.get("done")
            and not existing.get("cancelled")
        ):
            log.info(
                "Download already in progress, not starting another: %s",
                loggable(filename),
            )
            return existing["id"]
    return None


def _enqueue_zim_download(url, mirrors, filename, size_bytes=None, extra=None):
    """Build the download record and enqueue it.

    Shared by the Kiwix-catalog and LAN-peer paths — each validates its own
    source and filename before calling this. `extra` merges extra fields into
    the download record (e.g. _source/peer_name for peer pulls).
    """
    global _download_counter
    from zimi import nomadapi

    # A size that is not a whole number of bytes counts as unknown.
    size_bytes = _size_or_unknown(size_bytes)

    # Before the NOMAD hand-off and the disk-space gate, so a repeat request
    # gets the running download's id whichever route it took, and a nearly
    # full disk can't turn a harmless repeat into an error.
    existing_id = _live_download_id(filename)
    if existing_id:
        return existing_id, None

    # The catalog's downloads go to NOMAD's library through NOMAD, when asked to.
    if nomadapi.managed() and not (extra or {}).get("_source"):
        return _hand_to_nomad(url, filename, size_bytes, extra)
    dest = join_inside(_srv.ZIM_DIR, filename)
    if dest is None:
        return None, "Invalid filename in URL"

    space_err = _refuse_for_disk_space(size_bytes, dest=dest)
    if space_err:
        log.info("download rejected: %s (%s)", loggable(space_err), loggable(filename))
        return None, space_err

    # Detect if this replaces an existing ZIM (update vs fresh download)
    # Same base (name without its date), either date shape: Kiwix's _YYYY-MM
    # and StreetZim's -YYYY-MM-DD. _extract_zim_date knows both.
    name_prefix, _date = _srv._extract_zim_date(filename)
    is_update = (
        any(
            f != filename
            and f.endswith(".zim")
            and _srv._extract_zim_date(f)[1] is not None
            and _srv._extract_zim_date(f)[0] == name_prefix
            for f in os.listdir(_srv.ZIM_DIR)
            if os.path.isfile(os.path.join(_srv.ZIM_DIR, f))
        )
        if os.path.isdir(_srv.ZIM_DIR)
        else False
    )

    with _download_lock:
        # Re-check under the lock: another request may have registered the
        # same file since the early check above.
        existing_id = _live_download_id_locked(filename)
        if existing_id:
            return existing_id, None
        _download_counter += 1
        dl_id = str(_download_counter)
        dl = {
            "id": dl_id,
            "url": url,
            "mirrors": mirrors,
            "filename": filename,
            "dest": dest,
            "started": time.time(),
            "done": False,
            "error": None,
            "is_update": is_update,
            "size_bytes": size_bytes,
        }
        if extra:
            dl.update(extra)
        queued = _enqueue_or_start(dl)
    log.info(
        "Download %s: %s (%d mirror%s available)",
        loggable("queued" if queued else "started"),
        loggable(filename),
        len(mirrors),
        loggable("s" if len(mirrors) != 1 else ""),
    )
    return dl_id, None


def _hand_to_nomad(url, filename, size_bytes, extra):
    """Ask Project NOMAD to download into its own library and show its progress
    as an ordinary download here. NOMAD stages, renames, records, rebuilds its
    Kiwix library and indexes the ZIM; Zimi only follows."""
    global _download_counter
    from zimi import libfolders, nomadapi

    folder = libfolders.nomad_folder()
    prefix, _date = _srv._extract_zim_date(filename)
    is_update = any(
        f != filename
        and _srv._extract_zim_date(f)[1] is not None
        and _srv._extract_zim_date(f)[0] == prefix
        for f in nomadapi.nomad_files()
    )
    with _download_lock:
        _download_counter += 1
        dl_id = str(_download_counter)
    dl = {
        "id": dl_id,
        "url": url,
        "filename": filename,
        "dest": os.path.join(folder, filename),
        "started": time.time(),
        "done": False,
        "error": None,
        "is_update": is_update,
        "size_bytes": size_bytes,
        "_source": "nomad",
        **(extra or {}),
    }
    named = _title_from_filename(filename)
    try:
        job_id = nomadapi.hand_off(dl, named.get("title") or named.get("name"))
    except nomadapi.NomadError as e:
        log.info("Project NOMAD refused %s: %s", loggable(filename), loggable(e))
        return None, str(e)
    with _download_lock:
        _active_downloads[dl_id] = dl
    log.info(
        "Download handed to Project NOMAD: %s (job %s)",
        loggable(filename),
        loggable(job_id),
    )

    def landed(base):
        gone = [p for p in nomadapi.nomad_files().values() if not os.path.exists(p)]
        libfolders.settle(added=[dl["dest"]], gone=gone)
        # NOMAD replaces an edition by its own name only; a ZIM renamed
        # upstream leaves its old name behind, so Zimi asks NOMAD to delete
        # it and carries its settings, as _post_download_finalize does.
        old = dl.get("replaces")
        if old and nomadapi.is_nomad_path(old) and os.path.isfile(old):
            try:
                nomadapi.delete(os.path.basename(old))
                _carry_zim_state(
                    _srv._zim_short_name(old), _srv._zim_short_name(filename)
                )
            except nomadapi.NomadError as e:
                log.warning(
                    "Project NOMAD kept renamed ZIM %s: %s", loggable(old), loggable(e)
                )
        _record_download_activity(dl, "ok")
        _srv._append_history(
            {
                "event": "updated" if is_update else "download",
                "ts": time.time(),
                "filename": filename,
                "size_bytes": dl.get("total_bytes", 0),
                **named,
            }
        )
        log.info("Project NOMAD finished %s", filename)

    def failed(reason):
        log.warning("Project NOMAD download failed: %s: %s", filename, reason)
        _record_download_activity(dl, "failed", "Download failed")
        _srv._append_history(
            {
                "event": "download_failed",
                "ts": time.time(),
                "filename": filename,
                "error": "Download failed",
                **named,
            }
        )

    nomadapi.follow(dl, job_id, landed, failed)
    return dl_id, None


# ZIMI_OFFLINE refuses a download from the internet: the switch promises
# nothing leaves for the internet, and Auto-update would otherwise start one
# from the cached catalog on its own. A LAN peer (_start_peer_download) is
# not the internet and stays allowed.
OFFLINE_DOWNLOAD_ERROR = "Zimi is offline (ZIMI_OFFLINE)"


def _offline_refusal():
    from zimi import p2p as _p2p

    return OFFLINE_DOWNLOAD_ERROR if _p2p.is_offline() else None


def _start_download(
    url,
    size_bytes=None,
    actor=None,
    verified_bytes=None,
    mirror=None,
    mirror_locked=None,
    probed=None,
    dropped=None,
):
    """Start a background download via urllib. Returns (download_id, error).

    If the concurrent-download cap is reached, the download is queued.
    `size_bytes` is used to order the queue smallest-first; pass it from the
    catalog when available. Unknown sizes are dispatched after known ones.
    `actor` is whoever asked for it (None = the server did), carried on the
    record so the activity journal can say who when the transfer lands — an
    hour later, on a thread that never saw the request.
    `verified_bytes`: how much of its partial file a download resumed after a
    restart had already checked against its piece checksums.
    `mirror`, `mirror_locked`: the download mirror picked by hand before a
    restart, tried first if its .meta4 still lists it, and whether it is
    locked.
    `probed`: what its own mirror probes measured before a restart, as
    saved (mirrorrank.probe_results_to_save).
    `dropped`: the download sources it dropped for a bad piece before a
    restart; they stay dropped.
    """
    refused = _offline_refusal()
    if refused:
        return None, refused
    # Validate URL — only allow Kiwix-controlled hosts (download.kiwix.org,
    # lbo.download.kiwix.org load-balanced origin, dumps.wikimedia.org/kiwix
    # mirror, any other *.kiwix.org). Prevents attacker-controlled metadata.
    # Stale clients and old catalog caches sometimes carry http:// URLs;
    # upgrading the scheme for otherwise-trusted hosts beats rejecting.
    if url and url.startswith("http://"):
        candidate = "https://" + url[len("http://") :]
        if _is_trusted_kiwix_url(candidate):
            url = candidate
    if not _is_trusted_kiwix_url(url):
        # The 400 alone is undebuggable from a syslog (issue #26) — say why.
        log.info("download rejected: untrusted URL %.120s", loggable(repr(url)))
        return None, "URL not from a trusted Kiwix host"

    # OPDS catalog provides .meta4 metalink URLs. Resolving the mirror list
    # requires a network fetch, which used to run right here in the request
    # thread — five parallel update clicks meant five 15-second stalls
    # (issue #26's "Request timed out" spam). The download thread resolves
    # it instead; the direct URL is always a valid fallback.
    meta4_url = None
    if url.endswith(".meta4"):
        meta4_url = url
        url = url[: -len(".meta4")]

    # A rejected name always comes back as (None, error) — testing the name
    # rather than the message is the same check, and leaves no None to carry
    # into the download record.
    filename, err = _validate_zim_filename(url.split("/")[-1])
    if filename is None:
        log.info(
            "download rejected: %s (url=%.120s)", loggable(err), loggable(repr(url))
        )
        return None, err
    extra = {"_activity": {"actor": actor}}
    if meta4_url:
        extra["_meta4"] = meta4_url
    if isinstance(verified_bytes, int) and verified_bytes > 0:
        extra["_verified_bytes"] = verified_bytes
    if isinstance(mirror, str) and mirror:
        extra["_hand_picked"] = mirror
        extra["mirror_locked"] = mirror_locked is True
    from zimi import mirrorrank

    if dropped:
        extra["_mirror_dropped"] = set(dropped)
    probe_results = mirrorrank.probe_results_from_saved(probed)
    if probe_results:
        extra["_probed"] = probe_results
    # A download that is a renamed ZIM's successor replaces the old file.
    old_path = _renames.replaced_by(_srv._extract_zim_date(filename)[0])
    if old_path and os.path.isfile(old_path):
        extra["replaces"] = old_path
        extra["is_update"] = True
    return _enqueue_zim_download(
        url,
        [url],
        filename,
        size_bytes=size_bytes,
        extra=extra,
    )


def _start_peer_download(peer_name, filename, size_bytes=None, actor=None):
    """Download a ZIM directly from a discovered LAN peer over HTTP.

    Gated on the share toggle in BOTH directions — with sharing off the
    user has said "internet sources only", so we don't pull from peers
    either. (The /dl serving side checks the same flag.)

    The target URL is built server-side from the *discovered* peer's
    host/port — never from a client-supplied URL — so this can't be coerced
    into fetching an arbitrary host (the peer equivalent of the Kiwix trust
    check). The pull is plain HTTP from the peer's /dl/ endpoint and works
    fully offline; the existing mirror loop handles range/resume and verifies
    the transfer against the peer's Content-Length.
    """
    from zimi import p2p_discovery as _disc

    filename, err = _validate_zim_filename(filename)
    if filename is None:
        return None, err

    if not _disc.is_share_enabled():
        return None, "LAN sharing is turned off"

    peer = next((p for p in _disc.get_peers() if p.get("name") == peer_name), None)
    if peer is None:
        return None, "Peer not found"
    host, port = peer.get("host"), peer.get("port")
    if not host or not port:
        return None, "Peer address unavailable"
    # mDNS is unauthenticated — a hostile responder could advertise a peer at
    # 169.254.169.254 (cloud metadata), a public host, or a localhost-only
    # service. Only pull from LAN/loopback IP literals (see _is_lan_host).
    if not _is_lan_host(host):
        return None, "Peer host not on LAN"

    # Prefer the size the peer advertises (queue ordering + truncation check).
    # The peer's list is not Zimi's to vouch for: a size that is not a size
    # in bytes counts as unknown. A download a restart resumes paused asks
    # the peer nothing: its size comes with the file, once it is resumed.
    with _download_lock:
        paused = filename in _resuming_paused
    if size_bytes is None and not paused:
        for z in _disc.fetch_peer_list(peer_name) or []:
            if z.get("file") == filename:
                size_bytes = _size_or_unknown(z.get("size_bytes"))
                break

    url = f"http://{host}:{int(port)}/dl/{quote(filename)}"
    return _enqueue_zim_download(
        url,
        [url],
        filename,
        size_bytes=size_bytes,
        extra={
            "_source": "peer",
            "peer_name": peer_name,
            "_activity": {"actor": actor},
        },
    )


def _start_import(url, size_bytes=None, actor=None):
    """Start a background download from any HTTPS URL. Returns download ID."""
    global _download_counter
    refused = _offline_refusal()
    if refused:
        return None, refused
    if not url.startswith("https://"):
        return None, "URL must use HTTPS"

    # Strip query string and fragment before extracting filename
    clean_url = url.split("?")[0].split("#")[0]
    filename = clean_url.split("/")[-1]
    filename = os.path.basename(filename)
    if not filename or ".." in filename:
        return None, "Invalid filename in URL"
    if not filename.endswith(".zim"):
        return None, "Only .zim files can be imported"
    if not re.match(r"^[\w.\-]+$", filename):
        return None, "Invalid characters in filename"
    public_only = _imports_public_only()
    if public_only:
        from zimi import netguard as _ng

        if _ng.PrivateGuard().refuses(urlparse(url).hostname or ""):
            return None, "That address is on a private network"
    dest = join_inside(_srv.ZIM_DIR, filename)
    if dest is None:
        return None, "Invalid filename in URL"

    space_err = _refuse_for_disk_space(size_bytes, dest=dest)
    if space_err:
        log.info("import rejected: %s (%s)", loggable(space_err), loggable(filename))
        return None, space_err

    with _download_lock:
        _download_counter += 1
        dl_id = str(_download_counter)
        dl = {
            "id": dl_id,
            "url": url,
            "filename": filename,
            "dest": dest,
            "started": time.time(),
            "done": False,
            "error": None,
            "is_update": False,
            "size_bytes": size_bytes,
            # An import is its own kind of event in the activity journal: the
            # admin pointed at a URL nobody's catalog knows about.
            "_activity": {"actor": actor, "type": "import"},
            "_public_only": public_only,
        }
        _enqueue_or_start(dl)
    return dl_id, None


def _shown_mirror(dl):
    """The download mirror the status shows in use, or None. Before the first
    connection after a restart, that is the hand pick it will start on, while
    its .meta4 still lists it. The chip and the rows both read this, so they
    name the same one."""
    shown = dl.get("_mirror_url")
    if shown:
        return shown
    picked = dl.get("_hand_picked")
    return picked if picked in dl.get("mirrors", ()) else None


def _mirror_rows(dl):
    """The download's mirrors as the downloads status reports them: each
    download mirror, its country, whether it is the one in use
    (`_shown_mirror`), and its speed: what this download's own probe
    measured, while fresh, else its fresh speed estimate, if it has one."""
    current = _shown_mirror(dl)
    failed = dl.get("_mirror_failed", ())
    dropped = dl.get("_mirror_dropped", ())
    metalink = dl.get("_metalink")
    country = {m.url: m.country for m in metalink.mirrors} if metalink else {}
    from zimi import mirrorrank

    measured = mirrorrank.fresh_estimates(dl.get("mirrors", ()), dl.get("_probed"))
    return [
        {
            "url": url,
            "host": urlparse(url).netloc,
            "country": country.get(url, ""),
            "state": "dropped"
            if url in dropped
            else "active"
            if url == current
            else "failed" if url in failed else "ready",
            "speed_bps": round(measured[url].bps) if url in measured else None,
            "measured_at": measured[url].measured_at if url in measured else None,
            "reason": "bad_piece" if url in dropped else None,
        }
        for url in dl.get("mirrors", [])
    ]


def _percent(downloaded, total):
    """How much of a download's `total` bytes are here, in percent (to one
    decimal place, at most 100); 0 when its size is not known."""
    return min(100.0, round(downloaded / total * 100, 1)) if total > 0 else 0


def _get_downloads():
    """Get status of all active/queued/completed downloads.

    Queued items get `queued: True` and zero-progress fields so the UI can
    render them as pending (one a restart resumed paused shows the partial
    it goes on from). They keep their position in the list (active
    first, queued after — both sorted by id ascending).
    """
    results = []
    with _download_lock:
        to_remove = []
        for dl_id, dl in _active_downloads.items():
            done = dl.get("done", False)
            error = dl.get("error")
            size = 0
            try:
                if os.path.exists(dl["dest"]):
                    size = os.path.getsize(dl["dest"])
            except OSError:
                pass
            # The file's size: as the source said it once connected, else
            # the size it was asked for with (a peer's advertised size).
            total = dl.get("total_bytes") or dl.get("size_bytes") or 0
            downloaded = dl.get("downloaded_bytes", 0)
            # The download mirror in use, as the rows say; else the direct URL.
            shown = _shown_mirror(dl) or dl["url"]
            mirror_host = urlparse(shown).hostname or ""
            mirror_count = len(dl.get("mirrors", []))
            results.append(
                {
                    "id": dl_id,
                    "filename": dl["filename"],
                    "url": dl["url"],
                    "mirror_host": mirror_host,
                    "mirror_count": mirror_count,
                    "mirrors": _mirror_rows(dl),
                    "mirror_locked": bool(dl.get("mirror_locked")),
                    "probing": bool(dl.get("probing")),
                    # The last move Zimi made on its own, while the download runs.
                    "last_move": None if done else dl.get("last_move"),
                    "size_bytes": size,
                    "total_bytes": total,
                    "downloaded_bytes": downloaded,
                    "percent": _percent(downloaded, total),
                    "done": done,
                    "error": error,
                    "elapsed": round(time.time() - dl["started"], 1),
                    "is_update": dl.get("is_update", False),
                    "queued": False,
                    "paused": bool(dl.get("paused", False)),
                    "source": dl.get("_source", "http"),
                    "bt_peers": dl.get("bt_peers", 0),
                    "checking": bool(dl.get("checking")),
                    "switching_direct": bool(dl.get("switch_direct", False)),
                    "reused_bytes": dl.get("reused_bytes", 0),
                }
            )
            # Clean up completed downloads older than 1 hour
            if done and (time.time() - dl["started"]) > 3600:
                to_remove.append(dl_id)
        for dl in _download_queue:
            # A download a restart resumed paused shows the partial it goes on from.
            total = dl.get("size_bytes") or 0
            downloaded = dl.get("downloaded_bytes", 0)
            results.append(
                {
                    "id": dl["id"],
                    "filename": dl["filename"],
                    "url": dl["url"],
                    "mirror_host": "",
                    "mirror_count": len(dl.get("mirrors", [])),
                    "mirrors": [],
                    "mirror_locked": False,
                    "probing": False,
                    "last_move": None,
                    "size_bytes": 0,
                    "total_bytes": total,
                    "downloaded_bytes": downloaded,
                    "percent": _percent(downloaded, total),
                    "done": False,
                    "error": None,
                    "elapsed": round(time.time() - dl["started"], 1),
                    "is_update": dl.get("is_update", False),
                    "queued": True,
                    "scheduled": bool(dl.get("scheduled", False)),
                }
            )
        for dl_id in to_remove:
            del _active_downloads[dl_id]
    return results
