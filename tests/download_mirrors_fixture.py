"""Fake Kiwix download mirrors for the download-engine tests.

Each fake download mirror is a real HTTPS server on loopback serving one fake
ZIM with Range support, so the engine's real network path runs: the https-only
rule, Range resumes, timeouts. A generated `.meta4` lists the mirrors with real
per-piece SHA-1s, the shape Kiwix serves.

Per mirror, a test can set:
  - `chunk_delay`: seconds slept between 16 KiB writes (a slow mirror),
  - `fail_status`: answer every request with this HTTP status,
  - `corrupt_piece`: index of one piece served with flipped bytes,
  - `corrupt_at`: a byte offset served with flipped bytes (16 of them),
  - `fail_first`: answer this many requests with 503 first (a probe that
    fails on a mirror that then serves),
  - `drop_after`: cut each transfer off after this many bytes (a mirror that
    errors part-way),
  - `stall_after`: after this many bytes, go silent for a minute (a mirror
    still connected but no longer sending),
  - `hang_up`: drop the connection before the next write, once; with
    `hang_up_abruptly`, as a reset rather than a clean close,
  - `no_range`: ignore Range and always send the whole file as a 200,
  - `no_length`: send no Content-Length (the reply ends when the
    connection closes),
  - `advertise_ranges` (on by default): send `Accept-Ranges: bytes`,
    whether or not the mirror honours Range,
  - `fail_delay`: seconds to wait before a `fail_status` answer,
  - `redirect_to`: answer with a redirect to this URL (Kiwix's redirector
    sending the download on to one of its download mirrors),
  - `meta4_gate`: a threading.Event the `.meta4` answer waits for (a test
    acts on a download before it has read its .meta4),
and read `requests` (the Range header of every request it received for the
file), `meta4_requests` (how many times its `.meta4` was asked for),
`abandoned` (how many replies the reader hung up on before their end) and
`sent` (bytes written on the latest reply).

The certificate is self-signed and made with the `openssl` command, so the
engine's real TLS path is used; a machine without `openssl` skips.
"""

import hashlib
import os
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

PIECE = 64 * 1024  # small pieces keep a many-piece file small
CHUNK = 16 * 1024


def fake_zim(n_pieces=8, last=PIECE // 2):
    """Deterministic bytes: n_pieces - 1 full pieces and a short last one."""
    size = (n_pieces - 1) * PIECE + last
    return bytes((i * 7 + i // 251) % 256 for i in range(size))


def make_cert(directory):
    """A self-signed cert for 127.0.0.1; returns (certfile, keyfile)."""
    if not shutil.which("openssl"):
        pytest.skip("openssl not available to make a test certificate")
    cert = os.path.join(directory, "cert.pem")
    key = os.path.join(directory, "key.pem")
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", key, "-out", cert, "-days", "2",
            "-subj", "/CN=127.0.0.1",
            "-addext", "subjectAltName=IP:127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


class FakeMirror:
    """One download mirror serving `body` at `/zim/<filename>`."""

    def __init__(self, cert, key, filename, body, country):
        self.filename = filename
        self.body = body
        self.country = country
        self.chunk_delay = 0.0
        self.fail_status = None
        self.corrupt_piece = None
        self.corrupt_at = None  # a byte offset served with 16 flipped bytes from there
        self.fail_first = 0
        self.drop_after = None
        self.stall_after = None
        self.hang_up = False  # drop the connection before the next write (once)
        self.hang_up_abruptly = False  # with hang_up: a reset, not a clean close
        self.no_range = False  # ignore Range: always the whole file, as a 200
        self.no_length = False  # no Content-Length: the reply ends at the close
        self.advertise_ranges = True  # send Accept-Ranges: bytes, true or not
        self.fail_delay = 0.0  # seconds to wait before a fail_status answer
        self.redirect_to = None  # answer with a 302 to this URL
        self.meta4 = None  # bytes served at <file>.meta4, set by the fixture
        self.meta4_gate = None  # an Event the .meta4 answer waits for
        self.requests = []
        self.meta4_requests = 0  # how many times its .meta4 was asked for
        self.abandoned = 0  # replies the reader hung up on before their end
        self.sent = 0  # bytes written on the latest reply
        mirror = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if mirror.meta4 is not None and self.path.endswith(".meta4"):
                    mirror.meta4_requests += 1
                    if mirror.meta4_gate is not None:
                        mirror.meta4_gate.wait(30)
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(mirror.meta4)))
                    self.end_headers()
                    self.wfile.write(mirror.meta4)
                    return
                mirror.requests.append(self.headers.get("Range"))
                if mirror.redirect_to:
                    self.send_response(302)
                    self.send_header("Location", mirror.redirect_to)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if mirror.fail_status:
                    time.sleep(mirror.fail_delay)
                    self.send_error(mirror.fail_status)
                    return
                if mirror.fail_first > 0:
                    mirror.fail_first -= 1
                    self.send_error(503)
                    return
                data = mirror.served_bytes()
                start, end = 0, len(data) - 1
                rng = None if mirror.no_range else self.headers.get("Range")
                if rng:
                    a, _, b = rng.split("=", 1)[1].partition("-")
                    start = int(a)
                    end = int(b) if b else end
                    if start >= len(data):
                        self.send_response(416)
                        self.send_header("Content-Range", f"bytes */{len(data)}")
                        self.end_headers()
                        return
                    self.send_response(206)
                    self.send_header(
                        "Content-Range", f"bytes {start}-{end}/{len(data)}"
                    )
                else:
                    self.send_response(200)
                if not mirror.no_length:
                    self.send_header("Content-Length", str(end - start + 1))
                if mirror.advertise_ranges:
                    self.send_header("Accept-Ranges", "bytes")
                self.end_headers()
                try:
                    pos = start
                    stop = end
                    mirror.sent = 0
                    if mirror.drop_after is not None:
                        stop = min(end, start + mirror.drop_after - 1)
                    while pos <= stop:
                        silent_until = time.monotonic() + 60
                        while (
                            mirror.stall_after is not None
                            and pos - start >= mirror.stall_after
                            and time.monotonic() < silent_until
                            and not mirror.hang_up
                        ):
                            time.sleep(0.05)  # until the test lifts the stall
                        if mirror.hang_up:
                            mirror.hang_up = False  # once: a later request is served
                            if mirror.hang_up_abruptly:
                                # An abrupt drop: the reader sees a reset, not an end.
                                self.connection.setsockopt(
                                    socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
                                )
                                self.connection.close()
                            return  # the mirror drops the connection mid-file
                        chunk = data[pos : min(pos + CHUNK, stop + 1)]
                        self.wfile.write(chunk)
                        self.wfile.flush()
                        pos += len(chunk)
                        mirror.sent = pos - start
                        if mirror.chunk_delay:
                            time.sleep(mirror.chunk_delay)
                except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
                    mirror.abandoned += 1

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def host(self):
        return f"127.0.0.1:{self.port}"

    @property
    def url(self):
        return f"https://{self.host}/zim/{self.filename}"

    def served_bytes(self):
        data = bytearray(self.body)
        for i in (self.corrupt_piece * PIECE if self.corrupt_piece is not None else None, self.corrupt_at):
            if i is not None:
                data[i : i + 16] = bytes(b ^ 0xFF for b in data[i : i + 16])
        return bytes(data)

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def make_meta4(filename, body, mirrors, piece=PIECE, with_pieces=True, with_size=True, sha256=None, with_sha256=True):
    """A Kiwix-shaped .meta4 listing `mirrors` in order, priority 1..n, with
    the whole file's sha-256 (`sha256` in its place, none without
    `with_sha256`)."""
    urls = "\n".join(
        f'    <url location="{m.country}" priority="{i}">{m.url}</url>'
        for i, m in enumerate(mirrors, 1)
    )
    pieces = ""
    if with_pieces:
        hashes = "\n".join(
            f"      <hash>{hashlib.sha1(body[i : i + piece]).hexdigest()}</hash>"
            for i in range(0, len(body), piece)
        )
        pieces = f'    <pieces length="{piece}" type="sha-1">\n{hashes}\n    </pieces>\n'
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<metalink xmlns="urn:ietf:params:xml:ns:metalink">\n'
        "  <publisher><name>Kiwix project</name><url>https://kiwix.org</url></publisher>\n"
        f'  <file name="{filename}">\n'
        + (f"    <size>{len(body)}</size>\n" if with_size else "")
        + (f'    <hash type="sha-256">{sha256 or hashlib.sha256(body).hexdigest()}</hash>\n' if with_sha256 else "")
        + f"{pieces}{urls}\n"
        "  </file>\n"
        "</metalink>\n"
    ).encode()


class MirrorSet:
    """Several fake download mirrors for one ZIM, plus the .meta4 naming them.

    Like Kiwix, the .meta4 and the download's direct URL come from an
    `origin` that is not itself one of the listed download mirrors (Kiwix's
    is a redirector); it serves the file too, so it works as the fallback.
    """

    def __init__(self, cert, key, filename, body, countries, mirrors=None):
        self.filename = filename
        self.body = body
        self.origin = FakeMirror(cert, key, filename, body, "")
        self.own = mirrors is None  # its download mirrors are its own to close
        self.mirrors = [FakeMirror(cert, key, filename, body, c) for c in countries] if self.own else mirrors
        self.set_meta4()

    def set_meta4(self, listed=None, **kw):
        """Serve a .meta4 listing `listed` (default: every download mirror)."""
        listed = self.mirrors if listed is None else listed
        self.origin.meta4 = make_meta4(self.filename, self.body, listed, **kw)

    @property
    def meta4_url(self):
        return self.origin.url + ".meta4"

    def close(self):
        for m in [self.origin, *(self.mirrors if self.own else ())]:
            m.close()


def download_threads_end(before):
    """Wait for every download thread started since `before` (a set of
    threads) to end, so none saves anything after the test's directories go."""
    for t in set(threading.enumerate()) - before:
        if "_download_thread" in t.name:
            t.join(30)


@pytest.fixture
def download_mirrors(monkeypatch, tmp_path):
    """Start fake download mirrors and point the download engine at them.

    Returns a factory: `download_mirrors(countries=("us", "nl", "fr"),
    body=fake_zim())` gives a MirrorSet; `same_mirrors_as=<a MirrorSet>,
    filename=...` gives another file, with its own .meta4, on that set's
    download mirrors (they serve the same bytes for it). ZIM_DIR and the data dir are
    per-test; the engine trusts the fixture's certificate; the starting URL
    passes the Kiwix-host check; libzim validation and post-download
    finalising are stubbed because the payload is not a real ZIM.
    """
    import zimi.library as lib
    import zimi.server as srv

    certdir = tempfile.mkdtemp(dir=tmp_path)
    cert, key = make_cert(certdir)
    client = ssl.create_default_context(cafile=cert)
    monkeypatch.setattr(srv, "SSL_CTX", client, raising=False)

    zim_dir = tmp_path / "zims"
    data_dir = tmp_path / "data"
    zim_dir.mkdir()
    data_dir.mkdir()
    monkeypatch.setattr(srv, "ZIM_DIR", str(zim_dir))
    monkeypatch.setattr(srv, "ZIMI_DATA_DIR", str(data_dir))

    real_trusted = lib._is_trusted_kiwix_url
    monkeypatch.setattr(
        lib,
        "_is_trusted_kiwix_url",
        lambda url: real_trusted(url) or (url or "").startswith("https://127.0.0.1:"),
    )
    monkeypatch.setattr(srv, "open_archive", lambda path: object())
    monkeypatch.setattr(lib, "_post_download_finalize", lambda dl: None)
    monkeypatch.setattr(lib, "_seed_after_http_download", lambda dl: None)
    # BitTorrent goes first when an engine is available; these tests are
    # about the HTTP download mirrors, so no engine.
    from zimi import p2p

    monkeypatch.setattr(p2p, "get_backend", lambda *a, **k: None)
    # Pause and Resume go through the real /manage route (manage_post).
    monkeypatch.setattr(srv, "ZIMI_MANAGE", True, raising=False)

    before = set(lib._active_downloads)
    threads_before = set(threading.enumerate())
    sets = []

    def factory(countries=("us", "nl", "fr"), body=None, filename="mirrortest_2026-01.zim", same_mirrors_as=None):
        if same_mirrors_as is not None:
            # Another file on the same download mirrors (they serve its bytes).
            body, countries = same_mirrors_as.body, ()
        ms = MirrorSet(cert, key, filename, body or fake_zim(), countries, same_mirrors_as and same_mirrors_as.mirrors)
        sets.append(ms)
        return ms

    yield factory

    for dl_id in set(lib._active_downloads) - before:
        lib._active_downloads[dl_id]["cancelled"] = True
    deadline = time.time() + 5
    while time.time() < deadline and any(
        not lib._active_downloads[d].get("done")
        for d in set(lib._active_downloads) - before
    ):
        time.sleep(0.05)
    # A download thread still ending (it saves the pending downloads last)
    # ends before ZIM_DIR and the data directory go back to the defaults,
    # so nothing it writes lands outside this test's directories.
    download_threads_end(threads_before)
    for dl_id in set(lib._active_downloads) - before:
        lib._active_downloads.pop(dl_id, None)
    for ms in sets:
        ms.close()


def speed_estimates_file(estimates):
    """The bytes of a speed estimates file (mirror_speeds.json) giving each
    host in `estimates` its (bytes per second, measured_at); any other value
    is written as the host's entry as it is (a broken one)."""
    import json

    return json.dumps(
        {
            "estimates": {
                host: {"bps": e[0], "measured_at": e[1]} if isinstance(e, tuple) else e
                for host, e in estimates.items()
            }
        }
    ).encode()


def wait_for(predicate, timeout=15.0, interval=0.05):
    """Poll until predicate() is truthy; returns its last value."""
    deadline = time.time() + timeout
    value = predicate()
    while not value and time.time() < deadline:
        time.sleep(interval)
        value = predicate()
    return value


def download_status(dl_id):
    """The /manage/downloads row for one download, as the API reports it."""
    import zimi.library as lib

    return next((r for r in lib._get_downloads() if r["id"] == dl_id), None)


def manage_post(path, **data):
    """POST `data` to a /manage route through the real handler, as the UI
    does; its JSON answer (an error answer raises HTTPError)."""
    import json

    return manage_post_body(path, json.dumps(data).encode(), errors_raise=True)[1]


def manage_post_body(path, body, errors_raise=False):
    """POST `body` (bytes) to a /manage route through the real handler;
    (status, JSON answer). With `errors_raise`, an error answer raises
    HTTPError instead."""
    import json
    import threading
    import urllib.error
    import urllib.request
    from http.server import ThreadingHTTPServer

    from zimi.http import ZimHandler
    from zimi.manage import _generate_api_token

    server = ThreadingHTTPServer(("127.0.0.1", 0), ZimHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{server.server_address[1]}{path}",
            data=body,
            headers={
                "Authorization": f"Bearer {_generate_api_token()}",
                "Content-Type": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as e:
            if errors_raise:
                raise
            return e.code, json.loads(e.read())
    finally:
        server.shutdown()
        server.server_close()


def active_hosts(row):
    """The hosts a downloads status row shows as the download mirror in use."""
    return [r["host"] for r in row["mirrors"] if r["state"] == "active"]


def restart_held_at_its_meta4(mirrors, partial, **saved):
    """restart_with_partial, with the download held before it has read its
    .meta4 (so before its check of the partial, and after the restart has
    saved the pending downloads). Returns the download's id and the Event
    whose set() lets it go on."""
    import threading

    gate = mirrors.origin.meta4_gate = threading.Event()
    return restart_with_partial(mirrors, partial, **saved), gate


def restart_paused_in_its_check(mirrors, partial, **saved):
    """restart_with_partial, paused before the download has read its .meta4:
    it holds in its check of the partial. Returns the download's id once its
    row says it is checking."""
    dl_id, gate = restart_held_at_its_meta4(mirrors, partial, **saved)
    manage_post("/manage/pause", id=dl_id)
    gate.set()
    assert wait_for(lambda: download_status(dl_id)["checking"]), "the row never said checking"
    return dl_id


def restart_with_partial(mirrors, partial, **saved):
    """A partial file on disk and a pending-download record, as a stopped Zimi
    leaves them (`saved` adds to the record), then the restart's resume.
    Returns the resumed download's id."""
    import json

    import zimi.library as lib
    import zimi.server as srv

    with open(os.path.join(srv.ZIM_DIR, mirrors.filename + ".tmp"), "wb") as f:
        f.write(partial)
    record = {
        "url": mirrors.meta4_url,
        "filename": mirrors.filename,
        "size_bytes": len(mirrors.body),
        "source": "",
        "peer_name": "",
        "sha256": None,
        **saved,
    }
    with open(lib._pending_downloads_path(), "w") as f:
        json.dump({"pending": [record]}, f)
    assert lib.resume_pending_downloads() == 1
    return next(
        i for i, d in lib._active_downloads.items() if d["filename"] == mirrors.filename
    )
