"""Ranking a download's download mirrors by how fast they serve this machine.

Zimi keeps a speed estimate per download mirror host, from mirror probes and
from running downloads. Before an HTTP download starts, a mirror probe times
one piece-sized Range fetch, at once and under a hard cap, from every
download mirror with no fresh estimate, and the download starts on the
fastest. Kiwix's own order (by country) is the fallback.
"""

import json
import logging
import math
import os
import threading
import time
import urllib.request
from typing import NamedTuple
from urllib.parse import urlparse

log = logging.getLogger("zimi")

# Downloads with less than this left to fetch start at once in Kiwix's order:
# probing them would cost more than it saves.
PROBE_MIN_BYTES_LEFT = 300 * 1024 * 1024
# The whole probe, every mirror at once, never holds a start longer than this.
PROBE_CAP_SECONDS = 10.0
# A new measurement moves a speed estimate this far toward itself.
BLEND_WEIGHT = 0.5
# An estimate older than this counts as unknown: its mirror is measured again.
ESTIMATE_FRESH_SECONDS = 24 * 3600
# An estimate dated further ahead of the clock than this (the clock was set
# back, or the file edited) has no telling age: it counts as unknown too.
ESTIMATE_AHEAD_SECONDS = 5 * 60
# What a probe fetches when the .meta4 names no piece size (Kiwix's is 4 MiB).
DEFAULT_PROBE_BYTES = 4 * 1024 * 1024


# ── speed estimates ──


class Estimate(NamedTuple):
    """A download mirror's speed estimate."""

    bps: float  # bytes per second
    measured_at: float  # when, in seconds since the epoch

_estimates_lock = threading.Lock()  # writers only; readers take the dict as it is
_estimates = {}  # host (with port) -> Estimate
_estimates_path = None  # the file _estimates was read from


def _now():
    """The clock speed estimates are dated by (seconds since the epoch)."""
    return time.time()


def _key(url):
    """What a speed estimate is kept under: the URL's host with its port."""
    return urlparse(url).netloc


def _speed_estimates_path():
    from zimi import server as srv

    return os.path.join(srv.ZIMI_DATA_DIR, "mirror_speeds.json")


def load_estimates():
    """Read the speed estimates for this data directory, once. Called from a
    download's own thread, never from a request."""
    global _estimates, _estimates_path, _unsaved
    path = _speed_estimates_path()
    with _estimates_lock:
        if _estimates_path == path:
            return
        # What was measured for the last data directory is saved there, never here.
        left = _copy() if _unsaved else None
        _estimates, _estimates_path, _unsaved = _read_estimates(path), path, False
    if left:
        _write(*left)


def _read_estimates(path):
    """The estimates saved at `path`; a file that is missing or can't be
    read, and any entry in it that makes no sense, count as no estimate."""
    try:
        with open(path, encoding="utf-8") as f:
            saved = json.load(f).get("estimates")
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, AttributeError, RecursionError) as e:
        # RecursionError: nested too deep for json (a hostile file)
        log.debug("speed estimates in %s unreadable: %s", path, e)
        return {}
    return _estimates_from(saved)


def _estimate(entry):
    """A saved {"bps": ..., "measured_at": ...} as an Estimate, or None when
    it makes no sense (not a mapping, a speed that is not a positive finite
    number, a date that is not a finite one). Only real numbers count: not
    true or false, not a number written as text."""
    try:
        bps, measured_at = _number(entry["bps"]), _number(entry["measured_at"])
    except (TypeError, KeyError):
        return None
    if bps is not None and measured_at is not None and bps > 0:
        return Estimate(bps, measured_at)
    return None


def _number(value):
    """`value` as a finite float when it is a real number (an int or a
    float, not a bool), else None."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        value = float(value)
    except OverflowError:  # an int past what a float holds
        return None
    return value if math.isfinite(value) else None


def probe_results_to_save(probed, mirrors=None):
    """What a pending download saves of its own probe results ({url:
    Estimate}), for probe_results_from_saved to read back after a restart: the fresh
    ones, of its download mirrors `mirrors` (None: not known yet, so any)."""
    # A copy: a probe changes `probed` without the downloads lock the save holds.
    saved, now = {}, _now()
    for url, (bps, measured_at) in dict(probed or {}).items():
        # Only what reads back: finite floats (a number past what a float
        # holds would make the whole file unreadable).
        bps, measured_at = _number(bps), _number(measured_at)
        if bps is None or measured_at is None:
            continue
        if (mirrors is None or url in mirrors) and _fresh(Estimate(bps, measured_at), now):
            saved[url] = Estimate(bps, measured_at)._asdict()
    return saved


def probe_results_from_saved(saved):
    """{url: Estimate} from what a pending download saved of its own probe
    results; anything in it that makes no sense counts as none."""
    return _estimates_from(saved)


def _estimates_from(saved):
    """{key: Estimate} from saved {key: {"bps": ..., "measured_at": ...}};
    an entry that makes no sense is left out, and anything but a mapping
    counts as none."""
    if not isinstance(saved, dict):
        return {}
    found = {}
    for key, entry in saved.items():
        estimate = _estimate(entry)
        if estimate:
            found[key] = estimate
    return found


_unsaved = False  # estimates changed since the file was last written
_saver = None  # the thread writing them, while one runs
_write_lock = threading.Lock()  # held while the file is written
_copies = 0  # copies of the estimates taken to write, numbered in order
_written = {}  # path -> the number of the copy last written there
# At Quit, a write already under way gets this long to finish first.
WRITE_WAIT_SECONDS = 2.0
# A burst of measurements (a probe's) is written once, this long after the first.
SAVE_DELAY_SECONDS = 1.0


def _save_soon():
    """Write the estimates in the background, shortly. Called holding
    _estimates_lock."""
    global _unsaved, _saver
    _unsaved = True
    if _saver is None:
        _saver = threading.Thread(target=_save_while_unsaved, name="mirror-speeds-save", daemon=True)
        _saver.start()


def _save_while_unsaved():
    global _saver
    while True:
        time.sleep(SAVE_DELAY_SECONDS)
        if not save_now():
            with _estimates_lock:
                if not _unsaved:
                    _saver = None
                    return


def save_now():
    """Write the estimates if they changed, after a write already under way
    (briefly); whether anything was written. Quit calls it once the open
    stints have ended (library.save_measurements_now)."""
    global _unsaved
    with _estimates_lock:
        if not _unsaved:
            return False
        _unsaved = False
        copy = _copy()
    _write(*copy)
    return True


def _copy():
    """The estimates and their path, numbered, to write. Called holding
    _estimates_lock, so a later number is a newer copy."""
    global _copies
    _copies += 1
    return _estimates, _estimates_path, _copies


def _write(estimates, path, number):
    """Write copy `number` of the estimates to `path`, after a write already
    under way (briefly); never over a newer copy written there."""
    from zimi import server as srv

    if not _write_lock.acquire(timeout=WRITE_WAIT_SECONDS):
        log.debug("speed estimates not saved: a write took too long")
        return
    try:
        if _written.get(path, 0) > number:
            return  # a newer copy got there first
        _written[path] = number
        # Logs, rather than raises, when it cannot write (the data directory gone).
        srv._atomic_write_json(
            path,
            {"estimates": {host: e._asdict() for host, e in estimates.items()}},
        )
    finally:
        _write_lock.release()


def fresh_estimates(urls, probed=None):
    """{url: Estimate} for each of `urls` with a fresh speed estimate, from
    memory only (no disk read: the downloads status calls this).
    `probed`: {url: Estimate} a download's own probes measured; while fresh,
    each is shown in place of the saved estimate it only partly moved."""
    estimates, now, probed = _estimates, _now(), probed or {}
    found = {}
    for url in urls:
        estimate = _fresh(probed.get(url), now) or _fresh(estimates.get(_key(url)), now)
        if estimate:
            found[url] = estimate
    return found


def known_speed(url, probed=None):
    """What `url`'s download mirror was last measured at, in bytes per
    second, fresh or not: this download's own probe result while fresh
    (`probed`, as in fresh_estimates), else its speed estimate however old;
    None when it was never measured. From memory only."""
    estimate = fresh_estimates([url], probed).get(url) or _estimates.get(_key(url))
    return estimate.bps if estimate else None


def _fresh(estimate, now):
    """`estimate`, or None when there is none, it is too old to go by, or
    it is dated too far ahead of the clock."""
    if estimate and -ESTIMATE_AHEAD_SECONDS <= now - estimate.measured_at <= ESTIMATE_FRESH_SECONDS:
        return estimate
    return None


def record(url, bps, weight=BLEND_WEIGHT):
    """A measurement of `url`'s download mirror, `bps` bytes per second,
    blended into its speed estimate at `weight`; with no estimate, it is the
    estimate. It never raises: a measurement that cannot be kept never
    fails the download or the probe that took it."""
    global _estimates
    try:
        load_estimates()
        with _estimates_lock:
            estimates = dict(_estimates)  # readers keep the dict they took
            old = _fresh(estimates.get(_key(url)), _now())
            if old:
                bps = old.bps + weight * (bps - old.bps)
            estimates[_key(url)] = Estimate(float(bps), _now())
            _estimates = estimates
            _save_soon()
    except Exception as e:
        log.debug("speed estimate for %s not kept: %r", _key(url), e)


# ── ranking ──


def rank(urls, probe_bytes, bytes_left=None, stop=None, asked=False, probed=None, keep_piece=None, wants_piece=None):
    """`urls` (download mirrors in Kiwix's order), fastest first.

    The ranking is by speed estimate. Only the download mirrors with no
    fresh estimate are probed, and the probe's results blend into the
    estimates first (at BLEND_WEIGHT shared among the mirrors probed at
    once). Mirrors with no estimate follow, in Kiwix's order. `asked`: a
    person asked for the fastest, so every one is probed, however little is
    left to fetch, and the ones this probe timed come first, by its results.
    Nothing is probed for a single download mirror, too little (or an
    unknown amount) left to fetch, or with ZIMI_OFFLINE set.
    `bytes_left` is what the download still has to fetch (None: unknown).
    `stop()` turning true (the download was cancelled or paused) ends the
    wait at once; already true, nothing is probed. `probed` (a dict): this
    download's own probe results; while fresh, each counts in place of its
    download mirror's saved estimate (it is known: not probed again unless
    asked). It gets an Estimate for each download mirror this probe timed,
    and loses the one of each it probed but could not time.
    `keep_piece(url, body)`: offered the bytes of each probe that brought
    the whole `probe_bytes` while the probe ran, as it arrives (for the
    download to check, and keep or drop at once). `wants_piece(url)`:
    whether a piece from `url` would still be kept; once it says no, that
    probe stops collecting its bytes (it still counts them, to time it).
    """
    from zimi import p2p

    urls = list(urls)
    stop = stop or (lambda: False)
    if len(urls) < 2 or stop():  # nothing to choose between, or no one waiting
        return urls
    load_estimates()
    known = fresh_estimates(urls, probed)  # this download's own probe first
    unknown = urls if asked else [u for u in urls if u not in known]
    probe = (
        unknown
        and (asked or (bytes_left is not None and bytes_left >= PROBE_MIN_BYTES_LEFT))
        and not p2p.is_offline()  # ZIMI_OFFLINE: no request leaves for a probe
    )
    first = []  # what a person asked to test goes by this probe, not older ones
    if probe:
        found = _probe_all(unknown, probe_bytes, stop, keep_piece, wants_piece)
        if not stop():  # a probe Pause cut short measured too little to keep
            for url, bps in found.items():
                # Probed at once, they shared the line: each counts for less.
                record(url, bps, BLEND_WEIGHT / len(unknown))
                if probed is not None:
                    probed[url] = Estimate(bps, _now())
            for url in unknown:
                if url not in found and probed is not None:
                    # Not timed this time: what an earlier probe measured
                    # gives way to the saved estimate it is now ordered by.
                    probed.pop(url, None)
            if asked:
                first = sorted(found, key=lambda u: -found[u])
        known = fresh_estimates(urls, probed)
    rest = [u for u in urls if u not in first]
    timed = sorted((u for u in rest if u in known), key=lambda u: -known[u].bps)
    return first + timed + [u for u in rest if u not in known]


class _ProbeRun:
    """What every probe of one run shares: when it ends, and what it found."""

    def __init__(self, urls, stop, keep=None, wants=None):
        self.deadline = time.monotonic() + PROBE_CAP_SECONDS
        self.stop = stop
        self.received = {url: 0 for url in urls}  # bytes so far, per mirror
        self.finished = {}  # url -> bytes per second, for whole pieces
        self.failed = set()
        self.over = False  # the run has ended: its probes stop reading
        self.keep = keep  # offered each whole piece: keep_piece(url, body)
        self.wants = wants  # whether a piece from a url would still be kept


def _probe_all(urls, probe_bytes, stop, keep_piece=None, wants_piece=None):
    """{url: bytes per second} for each mirror the probe could time, by the
    cap or by `stop()`, whichever comes first. `keep_piece(url, body)`, when
    given, is offered each whole piece as it arrives, until then, by the
    probes `wants_piece(url)` (when given) has not turned down.

    A probe still receiving when the time is up is timed by what it received
    so far: on a link too slow for every mirror to send a whole piece within
    the cap, the rates so far still tell the mirrors apart. A probe that
    failed, or whose mirror ended the reply early, is not timed.
    """
    started = time.monotonic()
    run = _ProbeRun(urls, stop, keep=keep_piece, wants=wants_piece)
    threads = [
        threading.Thread(target=_probe, args=(u, probe_bytes, run), daemon=True)
        for u in urls
    ]
    for t in threads:
        t.start()
    while not stop():
        alive = [t for t in threads if t.is_alive()]
        left = run.deadline - time.monotonic()
        if not alive or left <= 0:
            break
        alive[0].join(min(0.1, left))
    run.over = True  # whatever stop() says later (Resume), this run is done
    elapsed = max(time.monotonic() - started, 1e-6)
    speeds = dict(run.finished)
    for url in urls:
        if url not in speeds and url not in run.failed and run.received[url] > 0:
            speeds[url] = run.received[url] / elapsed
    return speeds


def _probe(url, nbytes, run):
    """Fetch the first `nbytes` of `url`, counting into `run.received[url]`.

    Records the rate in `run.finished` once the whole piece arrived, or the
    url in `run.failed` when the request failed or the mirror ended the reply
    early. Stops reading at the deadline or when `run.stop()` turns true.
    With `run.keep`, a whole piece's bytes are offered to it, before the
    run ends; the probe holds them no longer. Once `run.wants(url)` says no
    (a piece is already kept), it stops collecting them.
    """
    from zimi import library
    from zimi import server as srv

    start = time.monotonic()
    req = urllib.request.Request(
        url,
        headers={"User-Agent": library.USER_AGENT, "Range": f"bytes=0-{nbytes - 1}"},
    )
    try:
        with urllib.request.urlopen(
            req, timeout=max(0.1, run.deadline - start), context=srv.SSL_CTX
        ) as resp:
            body = bytearray() if run.keep is not None else None
            while run.received[url] < nbytes:
                if run.over or time.monotonic() >= run.deadline or run.stop():
                    return  # still receiving: timed by what arrived
                # read1: whatever has arrived, so a slow reply still counts.
                chunk = resp.read1(min(65536, nbytes - run.received[url]))
                if not chunk:
                    run.failed.add(url)  # the reply ended short of the piece
                    return
                run.received[url] += len(chunk)
                if body is not None and run.wants is not None and not run.wants(url):
                    body = None  # a piece is kept already: only counted from here
                if body is not None:
                    body += chunk
    except TimeoutError:
        return  # silent until the cap: timed by what arrived, if anything
    except Exception:
        run.failed.add(url)
        return
    run.finished[url] = nbytes / max(time.monotonic() - start, 1e-6)
    if body is not None and not run.over:
        run.keep(url, body)
