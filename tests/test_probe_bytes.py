"""Probe bytes start the file: on a fresh download, the piece 0 a mirror
probe brought whole, once it passes piece 0's checksum, is the start of the
partial file, and the first real request asks for the rest from piece 1.

Driven end to end against fake download mirrors
(tests/download_mirrors_fixture.py): a download is started the way the catalog
starts one, and the tests read what each mirror was asked for, the downloads
status, and the finished file. A probe is one piece-sized Range request from
byte 0.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import zimi.library as lib  # noqa: E402
import zimi.mirrorrank as mirrorrank  # noqa: E402
from download_mirrors_fixture import (  # noqa: E402,F401
    PIECE,
    active_hosts,
    download_mirrors,
    download_status,
    wait_for,
)

SLOW = 0.05  # seconds between 16 KiB writes: a piece takes ~0.2 s
_PROBE = f"bytes=0-{PIECE - 1}"
_FROM_PIECE_1 = f"bytes={PIECE}-"


@pytest.fixture(autouse=True)
def _probe_every_file(monkeypatch):
    """The fake ZIMs are tiny; probe them as if they were large."""
    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 0)
    monkeypatch.setattr(lib, "MIRROR_RETRY_WAIT_SECONDS", 0.0)


def _start(mirrors):
    dl_id, err = lib._start_download(mirrors.meta4_url, size_bytes=len(mirrors.body))
    assert err is None, err
    return dl_id


def _finish(dl_id, timeout=30):
    assert wait_for(lambda: download_status(dl_id)["done"], timeout=timeout), "never finished"
    row = download_status(dl_id)
    assert row["error"] is None, row["error"]
    return row


def _finished_bytes(mirrors):
    import zimi.server as srv

    with open(os.path.join(srv.ZIM_DIR, mirrors.filename), "rb") as f:
        return f.read()


def _real_requests(mirror):
    """What `mirror` was asked for after its probe (None: from byte 0)."""
    return [r for r in mirror.requests if r != _PROBE]


def test_a_fresh_download_starts_from_piece_1_with_the_probes_piece_0(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    us.chunk_delay = nl.chunk_delay = SLOW  # fr is the fastest
    row = _finish(_start(mirrors))
    assert active_hosts(row) == [fr.host]
    assert fr.requests == [_PROBE, _FROM_PIECE_1], fr.requests
    assert _real_requests(us) == [] and _real_requests(nl) == []
    assert _finished_bytes(mirrors) == mirrors.body


def _when_the_probe_ends(monkeypatch, then):
    """Call `then()` as each mirror probe returns its ranking (before the
    download reads anything)."""
    real = mirrorrank.rank

    def rank(*a, **k):
        ranked = real(*a, **k)
        then()
        return ranked

    monkeypatch.setattr(mirrorrank, "rank", rank)


def _at_the_first_request(monkeypatch):
    """What the download shows as its first real request goes out: its row's
    downloaded_bytes and the verified_bytes a restart would read, were Zimi
    to leave then (what the exit hook saves)."""
    import json

    monkeypatch.setattr(lib, "_exiting", False)  # restored after the test
    seen = []
    real = lib._download_from_url

    def first(dl, url, tmp_dest, *a, **k):
        if not seen:
            lib.note_exiting()
            with open(lib._pending_downloads_path()) as f:
                saved = json.load(f)["pending"][0]
            seen.append((download_status(dl["id"])["downloaded_bytes"], saved["verified_bytes"]))
        return real(dl, url, tmp_dest, *a, **k)

    monkeypatch.setattr(lib, "_download_from_url", first)
    return seen


def test_a_piece_of_exactly_the_size_kept_is_reused(download_mirrors, monkeypatch):
    monkeypatch.setattr(lib, "PROBE_PIECE_MAX_BYTES", PIECE)
    mirrors = download_mirrors(countries=("us", "nl"))
    row = _finish(_start(mirrors))
    (chosen,) = [m for m in mirrors.mirrors if m.host in active_hosts(row)]
    assert _real_requests(chosen) == [_FROM_PIECE_1], chosen.requests
    assert _finished_bytes(mirrors) == mirrors.body


def test_after_reuse_progress_and_verified_bytes_start_at_piece_0s_size(download_mirrors, monkeypatch):
    seen = _at_the_first_request(monkeypatch)
    mirrors = download_mirrors(countries=("us", "nl"))
    _finish(_start(mirrors))
    assert seen == [(PIECE, PIECE)], seen
    assert _finished_bytes(mirrors) == mirrors.body


def test_probe_bytes_that_fail_piece_0s_checksum_are_discarded_and_piece_0_fetched_again(
    download_mirrors, monkeypatch
):
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    us.chunk_delay = nl.chunk_delay = SLOW  # fr is the fastest
    for m in mirrors.mirrors:
        m.corrupt_piece = 0  # every probe brings a bad piece 0

    def serve_good_bytes():
        for m in mirrors.mirrors:
            m.corrupt_piece = None

    _when_the_probe_ends(monkeypatch, serve_good_bytes)
    row = _finish(_start(mirrors))
    assert active_hosts(row) == [fr.host]
    assert fr.requests == [_PROBE, None], fr.requests  # piece 0 fetched again, from byte 0
    assert {r["state"] for r in row["mirrors"]} == {"active", "ready"}, row["mirrors"]  # none dropped
    assert _finished_bytes(mirrors) == mirrors.body


def test_a_download_resuming_from_a_partial_ignores_probe_bytes(download_mirrors):
    from download_mirrors_fixture import restart_with_partial

    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    us.chunk_delay = nl.chunk_delay = SLOW
    have = PIECE // 2  # half of piece 0, from before the restart
    dl_id = restart_with_partial(mirrors, mirrors.body[:have])
    _finish(dl_id)
    assert fr.requests == [_PROBE, f"bytes={have}-"], fr.requests
    assert _finished_bytes(mirrors) == mirrors.body


def test_a_meta4_with_no_pieces_does_not_reuse_probe_bytes(download_mirrors):
    from download_mirrors_fixture import fake_zim

    # Past the 4 MiB a probe asks for when the .meta4 names no piece size,
    # so each probe brings a whole 4 MiB with nothing to check it against.
    body = fake_zim(n_pieces=4 * 1024 * 1024 // PIECE + 2)
    mirrors = download_mirrors(countries=("us", "nl"), body=body)
    mirrors.set_meta4(with_pieces=False)
    us, nl = mirrors.mirrors
    us.chunk_delay = SLOW / 10  # nl is the fastest
    row = _finish(_start(mirrors), timeout=60)
    assert active_hosts(row) == [nl.host]
    whole_probe = f"bytes=0-{mirrorrank.DEFAULT_PROBE_BYTES - 1}"
    assert nl.requests == [whole_probe, None], nl.requests
    assert _finished_bytes(mirrors) == mirrors.body


def test_a_piece_0_the_cap_cut_short_is_not_reused(download_mirrors, monkeypatch):
    monkeypatch.setattr(mirrorrank, "PROBE_CAP_SECONDS", 0.5)
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.chunk_delay = 0.3  # 16 KiB at a time: piece 0 needs over 0.9 s
    nl.chunk_delay = 0.6

    def full_speed():
        us.chunk_delay = nl.chunk_delay = 0

    _when_the_probe_ends(monkeypatch, full_speed)
    row = _finish(_start(mirrors))
    assert active_hosts(row) == [us.host]
    assert us.requests == [_PROBE, None], us.requests
    assert _finished_bytes(mirrors) == mirrors.body


def test_the_chosen_mirror_not_probed_starts_from_another_mirrors_whole_piece_0(download_mirrors):
    import time

    import zimi.server as srv
    from download_mirrors_fixture import speed_estimates_file

    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    # fr has a fresh, high speed estimate: it goes first and is not probed.
    with open(os.path.join(srv.ZIMI_DATA_DIR, "mirror_speeds.json"), "wb") as f:
        f.write(speed_estimates_file({fr.host: (100 * 1024 * 1024, time.time())}))
    row = _finish(_start(mirrors))
    assert active_hosts(row) == [fr.host]
    assert fr.requests == [_FROM_PIECE_1], fr.requests
    assert us.requests == [_PROBE] and nl.requests == [_PROBE]
    assert _finished_bytes(mirrors) == mirrors.body


def test_the_chosen_mirrors_bad_probe_piece_gives_way_to_another_mirrors_good_one(
    download_mirrors, monkeypatch
):
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    us.chunk_delay = nl.chunk_delay = SLOW  # fr is the fastest
    fr.corrupt_piece = 0  # ...and its probe brings a bad piece 0

    def serve_good_bytes():
        fr.corrupt_piece = None

    _when_the_probe_ends(monkeypatch, serve_good_bytes)
    row = _finish(_start(mirrors))
    assert active_hosts(row) == [fr.host]
    assert fr.requests == [_PROBE, _FROM_PIECE_1], fr.requests
    assert _finished_bytes(mirrors) == mirrors.body


# ── probes that never write ──


def _range_start(request):
    assert request and request.startswith("bytes="), request
    return int(request[len("bytes=") :].split("-")[0])


def test_fastest_during_a_download_writes_no_probe_bytes(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    nl.fail_first = fr.fail_first = 1  # the starting probe times only us
    us.chunk_delay = nl.chunk_delay = SLOW
    dl_id = _start(mirrors)
    assert wait_for(lambda: download_status(dl_id)["downloaded_bytes"] > 3 * PIECE), "never ran on us"
    assert lib._change_mirror(dl_id, "fastest") == ("moving", 200)
    row = _finish(dl_id)
    assert active_hosts(row) == [fr.host]
    # Probed again, then asked for the rest from where the download had got to.
    assert fr.requests[:2] == [_PROBE, _PROBE] and len(fr.requests) == 3, fr.requests
    assert _range_start(fr.requests[2]) >= 3 * PIECE, fr.requests
    assert _finished_bytes(mirrors) == mirrors.body


def test_the_slow_rules_probe_writes_no_probe_bytes(download_mirrors, monkeypatch, tmp_path):
    import time

    import zimi.server as srv
    from download_mirrors_fixture import fake_zim, speed_estimates_file
    from zimi import p2p

    monkeypatch.setattr(lib, "SLOW_WINDOW_SECONDS", 1.0, raising=False)
    monkeypatch.setattr(lib, "DOWNLOAD_READ_BYTES", 16 * 1024)
    monkeypatch.setattr(p2p, "_prefs_path", str(tmp_path / "bt_prefs.json"))
    mirrors = download_mirrors(countries=("us", "nl"), body=fake_zim(16))
    us, nl = mirrors.mirrors
    # us is expected at 10 MB/s and serves 320 KB/s; nl is not measured,
    # and refuses the starting probe: the slow rule probes it.
    with open(os.path.join(srv.ZIMI_DATA_DIR, "mirror_speeds.json"), "wb") as f:
        f.write(speed_estimates_file({us.host: (10 * 1024 * 1024, time.time())}))
    nl.fail_first = 1
    us.chunk_delay = SLOW
    row = _finish(_start(mirrors), timeout=60)
    assert active_hosts(row) == [nl.host]
    # Probed again, then asked for the rest from where the download had got to.
    assert nl.requests[:2] == [_PROBE, _PROBE] and len(nl.requests) == 3, nl.requests
    assert _range_start(nl.requests[2]) >= 2 * PIECE, nl.requests
    assert _finished_bytes(mirrors) == mirrors.body


# ── cancel and pause during the probe ──


def _held_in_its_probe(mirrors):
    for m in mirrors.mirrors:
        m.stall_after = 0  # each probe waits on a silent mirror
    dl_id = _start(mirrors)
    assert wait_for(lambda: download_status(dl_id)["probing"]), "never probed"
    assert wait_for(lambda: all(m.requests for m in mirrors.mirrors)), "not every mirror was probed"
    return dl_id


def test_cancel_during_the_probe_leaves_no_partial(download_mirrors):
    import zimi.server as srv
    from download_mirrors_fixture import manage_post

    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    dl_id = _held_in_its_probe(mirrors)
    nl.stall_after = None  # nl's piece 0 comes whole
    assert wait_for(lambda: nl.sent == PIECE), "nl never sent piece 0"
    manage_post("/manage/cancel", id=dl_id)
    assert wait_for(lambda: download_status(dl_id)["done"]), "never ended"
    for m in mirrors.mirrors:
        m.stall_after = None
    assert not os.path.exists(os.path.join(srv.ZIM_DIR, mirrors.filename + ".tmp"))
    assert [r for m in mirrors.mirrors for r in m.requests if r != _PROBE] == []


def test_a_download_paused_and_resumed_in_its_probe_starts_from_piece_1(download_mirrors):
    from download_mirrors_fixture import manage_post

    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    dl_id = _held_in_its_probe(mirrors)
    manage_post("/manage/pause", id=dl_id)
    assert wait_for(lambda: not download_status(dl_id)["probing"]), "the probe went on"
    for m in mirrors.mirrors:
        m.stall_after = None
    us.chunk_delay = SLOW  # nl is the fastest
    manage_post("/manage/resume", id=dl_id)
    row = _finish(dl_id)
    assert active_hosts(row) == [nl.host]
    assert nl.requests[-1] == _FROM_PIECE_1, nl.requests
    assert [r for r in nl.requests if r != _PROBE] == [_FROM_PIECE_1], nl.requests
    assert _finished_bytes(mirrors) == mirrors.body


def test_a_probe_piece_of_a_cancelled_download_never_overwrites_the_partial_of_its_download_again(
    download_mirrors, monkeypatch
):
    import threading

    import zimi.server as srv
    from download_mirrors_fixture import manage_post

    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    # The cancelled download's probe returns only once the download asked
    # for again has bytes of its own on disk, and is paused.
    real = mirrorrank.rank
    first_probe_back = threading.Event()
    go_on = threading.Event()

    def rank(*a, **k):
        ranked = real(*a, **k)
        if not first_probe_back.is_set():
            first_probe_back.set()
            go_on.wait(30)
        return ranked

    monkeypatch.setattr(mirrorrank, "rank", rank)
    first = _held_in_its_probe(mirrors)
    nl.stall_after = None  # nl's piece 0 comes whole
    assert wait_for(lambda: nl.sent == PIECE), "nl never sent piece 0"
    manage_post("/manage/cancel", id=first)
    assert wait_for(first_probe_back.is_set), "the cancelled probe never ended"
    us.stall_after = None
    us.chunk_delay = nl.chunk_delay = SLOW
    again = _start(mirrors)
    assert again != first
    assert wait_for(lambda: download_status(again)["downloaded_bytes"] >= 3 * PIECE), "never ran"
    manage_post("/manage/pause", id=again)
    tmp = os.path.join(srv.ZIM_DIR, mirrors.filename + ".tmp")
    assert wait_for(lambda: download_status(again)["downloaded_bytes"] == os.path.getsize(tmp)), "never paused"
    with open(tmp, "rb") as f:
        before = f.read()
    go_on.set()
    assert wait_for(lambda: download_status(first)["done"]), "the cancelled download never ended"
    with open(tmp, "rb") as f:
        assert f.read() == before, "the cancelled download wrote over the partial"
    us.chunk_delay = nl.chunk_delay = 0
    manage_post("/manage/resume", id=again)
    _finish(again)
    assert _finished_bytes(mirrors) == mirrors.body


# ── memory ──


def _held_by_downloads(snapshot):
    """Bytes allocated in the download engine and its mirror probe that are
    still alive at `snapshot` (a tracemalloc snapshot)."""
    import tracemalloc

    files = [tracemalloc.Filter(True, lib.__file__), tracemalloc.Filter(True, mirrorrank.__file__)]
    return sum(s.size for s in snapshot.filter_traces(files).statistics("filename"))


def test_a_download_paused_in_its_probe_holds_at_most_one_piece(download_mirrors):
    import tracemalloc

    from download_mirrors_fixture import manage_post

    mirrors = download_mirrors(countries=("us", "nl", "fr", "de"))
    tracemalloc.start()
    try:
        dl_id = _held_in_its_probe(mirrors)
        brought = mirrors.mirrors[:3]  # each brings piece 0 whole; the last stays silent
        for m in brought:
            m.stall_after = None
        assert wait_for(lambda: all(m.sent == PIECE for m in brought)), "piece 0 never came"
        manage_post("/manage/pause", id=dl_id)
        assert wait_for(lambda: not download_status(dl_id)["probing"]), "the probe went on"
        held = _held_by_downloads(tracemalloc.take_snapshot())
    finally:
        tracemalloc.stop()
    assert held < 2 * PIECE, f"{held} bytes held while paused: more than one piece"
    for m in mirrors.mirrors:
        m.stall_after = None
    manage_post("/manage/resume", id=dl_id)
    _finish(dl_id)
    assert _finished_bytes(mirrors) == mirrors.body


def test_once_a_download_has_started_its_file_it_holds_no_probe_piece(download_mirrors):
    import tracemalloc

    from download_mirrors_fixture import manage_post

    mirrors = download_mirrors(countries=("us", "nl"))
    for m in mirrors.mirrors:
        m.chunk_delay = SLOW
    tracemalloc.start()
    try:
        dl_id = _start(mirrors)
        assert wait_for(lambda: download_status(dl_id)["downloaded_bytes"] >= 3 * PIECE), "never ran"
        manage_post("/manage/pause", id=dl_id)
        held = _held_by_downloads(tracemalloc.take_snapshot())
    finally:
        tracemalloc.stop()
    assert held < PIECE, f"{held} bytes held while it reads: the probe's piece is still held"
    assert [r for m in mirrors.mirrors for r in m.requests if r != _PROBE] == [_FROM_PIECE_1]
    for m in mirrors.mirrors:
        m.chunk_delay = 0
    manage_post("/manage/resume", id=dl_id)
    _finish(dl_id)
    assert _finished_bytes(mirrors) == mirrors.body


def test_a_piece_over_the_size_kept_is_neither_held_nor_reused(download_mirrors, monkeypatch):
    import tracemalloc

    monkeypatch.setattr(lib, "PROBE_PIECE_MAX_BYTES", PIECE - 1, raising=False)
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    tracemalloc.start()
    try:
        dl_id = _held_in_its_probe(mirrors)
        brought = mirrors.mirrors[:2]  # each brings piece 0 whole; the last stays silent
        for m in brought:
            m.stall_after = None
        assert wait_for(lambda: all(m.sent == PIECE for m in brought)), "piece 0 never came"
        assert download_status(dl_id)["probing"], "the probe ended"
        held = _held_by_downloads(tracemalloc.take_snapshot())
    finally:
        tracemalloc.stop()
    assert held < PIECE, f"{held} bytes held during the probe: a piece over the size kept"
    for m in mirrors.mirrors:
        m.stall_after = None
    row = _finish(dl_id)
    (chosen,) = [m for m in mirrors.mirrors if m.host in active_hosts(row)]
    assert _real_requests(chosen) == [None], chosen.requests  # piece 0 fetched again, from byte 0
    assert _finished_bytes(mirrors) == mirrors.body


def test_a_piece_offered_after_the_download_took_its_start_is_not_held():
    # A probe that ends late (after the download has started its file) can
    # still offer its piece: it is not held for the rest of the download.
    from types import SimpleNamespace

    from download_mirrors_fixture import fake_zim, make_meta4
    from zimi import metalink

    body = fake_zim()
    mirror = SimpleNamespace(country="us", url="https://127.0.0.1:1/zim/late_2026-01.zim")
    piece_0 = body[:PIECE]
    probe_piece = lib._ProbePiece({}, metalink.read_download(make_meta4("late_2026-01.zim", body, [mirror]).decode()))
    probe_piece.offer(mirror.url, bytearray(piece_0))
    assert probe_piece.take() == piece_0  # what the download starts its file with
    probe_piece.offer(mirror.url, bytearray(piece_0))  # the late one
    assert probe_piece.take() is None, "a piece offered after the start is held"


def test_once_a_probe_piece_is_kept_the_other_probes_stop_collecting_theirs(download_mirrors):
    # Six download mirrors are probed at once; one sends piece 0 whole first
    # and it is kept. The other five then send most of their piece 0 (and are
    # still timed by it), but none of it is collected. Held: the kept piece,
    # so under 2 pieces; collecting would hold about 1 + 5 x 3/4 = 4.75.
    import tracemalloc

    mirrors = download_mirrors(countries=("us", "nl", "fr", "de", "it", "es"))
    first, *rest = mirrors.mirrors
    peak = 0
    tracemalloc.start()
    try:
        dl_id = _held_in_its_probe(mirrors)
        first.stall_after = None
        assert wait_for(lambda: _held_by_downloads(tracemalloc.take_snapshot()) >= PIECE), "no piece kept"
        for m in rest:
            m.stall_after = 3 * PIECE // 4
        assert wait_for(lambda: all(m.sent == 3 * PIECE // 4 for m in rest)), "the others never sent"
        for _ in range(10):  # what they sent is read meanwhile
            peak = max(peak, _held_by_downloads(tracemalloc.take_snapshot()))
            wait_for(lambda: False, timeout=0.05)
        assert download_status(dl_id)["probing"], "the probe ended"
    finally:
        tracemalloc.stop()
    assert peak < 2 * PIECE, f"{peak} bytes held during the probe: the other probes collected theirs"
    for m in mirrors.mirrors:
        m.stall_after = None
    row = _finish(dl_id)
    assert active_hosts(row) == [first.host], "the speed estimates changed"
    assert _finished_bytes(mirrors) == mirrors.body
