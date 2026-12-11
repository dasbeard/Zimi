"""Change mirror: a running download moves to another download mirror (a
mirror move) and carries on from its verified bytes; Lock keeps a hand-picked
download mirror.

Driven end to end against fake download mirrors
(tests/download_mirrors_fixture.py): a download is started the way the catalog
starts one, moved through the library's change-mirror call, and the tests read
the downloads status, which bytes land, and what each mirror was asked for.
The fake ZIMs are far under the probe's size threshold, so download mirrors
are tried in Kiwix's order unless a test probes them.
"""

import json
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
    manage_post,
    restart_held_at_its_meta4,
    restart_paused_in_its_check,
    restart_with_partial,
    wait_for,
)

SLOW = 0.05  # seconds between 16 KiB writes: a piece takes ~0.2 s


@pytest.fixture(autouse=True)
def _no_wait_before_the_retry_round(monkeypatch):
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


def _running_on(dl_id, mirror, past=2 * PIECE):
    """Wait until `mirror` has sent the download more than `past` bytes."""
    assert wait_for(
        lambda: active_hosts(download_status(dl_id)) == [mirror.host]
        and download_status(dl_id)["downloaded_bytes"] > past
    ), f"never ran on {mirror.host}"


def _range_start(request):
    assert request and request.startswith("bytes="), request
    return int(request[len("bytes=") :].split("-")[0])


def test_choosing_another_mirror_moves_the_download_on_from_its_verified_bytes(
    download_mirrors, monkeypatch
):
    # Reads smaller than a piece: the move lands part-way through one.
    monkeypatch.setattr(lib, "DOWNLOAD_READ_BYTES", PIECE // 4)
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    us.chunk_delay = SLOW
    dl_id = _start(mirrors)
    _running_on(dl_id, us)
    assert lib._change_mirror(dl_id, nl.url) == ("moving", 200)
    row = _finish(dl_id)
    assert _finished_bytes(mirrors) == mirrors.body
    assert active_hosts(row) == [nl.host]
    # One request to nl, carrying on from a whole piece already checked.
    assert len(nl.requests) == 1, nl.requests
    start = _range_start(nl.requests[0])
    assert 2 * PIECE <= start < len(mirrors.body) and start % PIECE == 0, start
    assert us.requests == [None] and fr.requests == []


_PROBE = f"bytes=0-{PIECE - 1}"


def test_fastest_tests_the_mirrors_again_and_moves_to_the_fastest(download_mirrors, monkeypatch):
    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 0)  # probe the tiny fake ZIM
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    nl.fail_first = fr.fail_first = 1  # the first probe times only us
    us.chunk_delay = nl.chunk_delay = SLOW
    dl_id = _start(mirrors)
    _running_on(dl_id, us)
    assert lib._change_mirror(dl_id, "fastest") == ("moving", 200)
    row = _finish(dl_id)
    assert _finished_bytes(mirrors) == mirrors.body
    assert active_hosts(row) == [fr.host]
    # Probed again, then asked for the rest from a whole piece already checked.
    assert fr.requests[:2] == [_PROBE, _PROBE], fr.requests
    assert len(fr.requests) == 3, fr.requests
    start = _range_start(fr.requests[2])
    assert 2 * PIECE <= start < len(mirrors.body) and start % PIECE == 0, start


def test_fastest_tests_the_mirrors_again_however_little_is_left_to_fetch(download_mirrors):
    # Far less than 300 MB to fetch: a download starts in Kiwix's order with
    # no probe, but a person asking for the fastest gets one.
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    us.chunk_delay = nl.chunk_delay = SLOW
    dl_id = _start(mirrors)
    _running_on(dl_id, us)
    assert fr.requests == [], "a probe at the start"
    assert lib._change_mirror(dl_id, "fastest") == ("moving", 200)
    row = _finish(dl_id)
    assert _finished_bytes(mirrors) == mirrors.body
    assert active_hosts(row) == [fr.host]
    assert fr.requests[0] == _PROBE, fr.requests


def test_fastest_never_goes_back_to_a_dropped_mirror(download_mirrors, monkeypatch):
    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 0)
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    us.corrupt_piece = 1  # the fastest, until it sends a bad piece
    nl.chunk_delay = fr.chunk_delay = SLOW
    dl_id = _start(mirrors)
    assert wait_for(
        lambda: [r["state"] for r in download_status(dl_id)["mirrors"] if r["host"] == us.host]
        == ["dropped"]
    )
    assert wait_for(lambda: download_status(dl_id)["downloaded_bytes"] > 2 * PIECE)
    assert lib._change_mirror(dl_id, "fastest") == ("moving", 200)
    row = _finish(dl_id)
    assert _finished_bytes(mirrors) == mirrors.body
    assert [r["state"] for r in row["mirrors"] if r["host"] == us.host] == ["dropped"]
    # Probed once, asked once (from piece 1: the probe's piece 0 starts the
    # file), and never again.
    assert us.requests == [_PROBE, f"bytes={PIECE}-"], us.requests


def test_a_change_while_paused_is_shown_at_once_and_moves_on_resume(download_mirrors):
    import time

    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.chunk_delay = SLOW
    dl_id = _start(mirrors)
    _running_on(dl_id, us)
    manage_post("/manage/pause", id=dl_id)
    assert lib._change_mirror(dl_id, nl.url) == ("moving", 200)
    assert active_hosts(download_status(dl_id)) == [nl.host]
    assert download_status(dl_id)["mirror_host"] == nl.host.split(":")[0]
    time.sleep(0.5)
    assert nl.requests == [], "fetched while paused"
    manage_post("/manage/resume", id=dl_id)
    row = _finish(dl_id)
    assert _finished_bytes(mirrors) == mirrors.body
    assert len(nl.requests) == 1 and _range_start(nl.requests[0]) >= 2 * PIECE, nl.requests


# ── the /manage/change-mirror route, on a real ZimHandler server ──


def _post_route(data, auth=True):
    """POST `data` to /manage/change-mirror; (status, body)."""
    import threading
    import urllib.error
    import urllib.request
    from http.server import ThreadingHTTPServer

    from zimi.http import ZimHandler
    from zimi.manage import _generate_api_token

    server = ThreadingHTTPServer(("127.0.0.1", 0), ZimHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    headers = {"Content-Type": "application/json"}
    if auth:
        headers["Authorization"] = f"Bearer {_generate_api_token()}"
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{server.server_address[1]}/manage/change-mirror",
            data=json.dumps(data).encode(),
            headers=headers,
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())
    finally:
        server.shutdown()
        server.server_close()


def _assert_generic(body, mirrors):
    assert set(body) == {"error"}, body
    for detail in ("127.0.0.1", "http", "Traceback", mirrors.filename):
        assert detail not in body["error"], body


def test_the_route_moves_a_running_download(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.chunk_delay = SLOW
    dl_id = _start(mirrors)
    _running_on(dl_id, us)
    assert _post_route({"id": dl_id, "mirror": nl.url}) == (200, {"status": "moving", "id": dl_id})
    assert active_hosts(_finish(dl_id)) == [nl.host]
    assert _finished_bytes(mirrors) == mirrors.body


def test_the_route_is_refused_without_manage_access(download_mirrors, monkeypatch):
    from zimi import manage

    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.chunk_delay = SLOW
    dl_id = _start(mirrors)
    _running_on(dl_id, us)
    monkeypatch.setattr(manage, "_get_manage_password_hash", lambda: "salt$deadbeef")
    status, body = _post_route({"id": dl_id, "mirror": nl.url}, auth=False)
    assert (status, body["error"]) == (401, "unauthorized"), body
    _finish(dl_id)
    assert nl.requests == [], "moved without manage access"


def test_the_route_refuses_an_unknown_download(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl"))
    status, body = _post_route({"id": "no-such-download", "mirror": mirrors.mirrors[1].url})
    assert status == 404
    _assert_generic(body, mirrors)


@pytest.mark.parametrize("source", ["bt", "peer", "almanac_hd"])
def test_the_route_refuses_a_download_that_is_not_over_http(download_mirrors, monkeypatch, source):
    import zimi.server as srv
    from zimi import metalink

    mirrors = download_mirrors(countries=("us", "nl"))
    # A download fetching its file another way, though its .meta4 lists
    # download mirrors (a BitTorrent attempt reads it first).
    monkeypatch.setitem(
        lib._active_downloads,
        "other-way",
        {
            "id": "other-way",
            "url": mirrors.origin.url,
            "filename": mirrors.filename,
            "dest": os.path.join(srv.ZIM_DIR, mirrors.filename),
            "started": 0,
            "done": False,
            "error": None,
            "_source": source,
            "_metalink": metalink.read_download(mirrors.origin.meta4.decode()),
            "mirrors": [m.url for m in mirrors.mirrors],
        },
    )
    status, body = _post_route({"id": "other-way", "mirror": mirrors.mirrors[1].url})
    lib._active_downloads["other-way"]["done"] = True  # nothing runs it
    assert status == 400
    _assert_generic(body, mirrors)


def test_the_route_refuses_a_download_with_no_meta4_to_list_mirrors(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl"))
    mirrors.origin.chunk_delay = SLOW
    dl_id, err = lib._start_download(mirrors.origin.url)  # the direct URL alone
    assert err is None, err
    _running_on(dl_id, mirrors.origin)
    status, body = _post_route({"id": dl_id, "mirror": "fastest"})
    assert status == 400
    _assert_generic(body, mirrors)
    _finish(dl_id)


def test_the_route_refuses_a_url_not_in_the_downloads_list(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    mirrors.set_meta4(listed=[us])  # nl serves the file but is not listed
    us.chunk_delay = SLOW
    dl_id = _start(mirrors)
    _running_on(dl_id, us)
    for wrong in (nl.url, "https://elsewhere.example/zim/" + mirrors.filename, "", None, 7):
        status, body = _post_route({"id": dl_id, "mirror": wrong})
        assert status == 400, wrong
        _assert_generic(body, mirrors)
    _finish(dl_id)
    assert nl.requests == []


def test_the_route_refuses_a_mirror_dropped_for_a_bad_piece(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.corrupt_piece = 1
    nl.chunk_delay = SLOW
    dl_id = _start(mirrors)
    _running_on(dl_id, nl)
    status, body = _post_route({"id": dl_id, "mirror": us.url})
    assert status == 400
    _assert_generic(body, mirrors)
    _finish(dl_id)
    assert us.requests == [None], "a dropped mirror was asked again"


def test_the_route_refuses_a_finished_download(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl"))
    dl_id = _start(mirrors)
    _finish(dl_id)
    status, body = _post_route({"id": dl_id, "mirror": mirrors.mirrors[1].url})
    assert status == 400
    _assert_generic(body, mirrors)


# ── Lock ──


def _saved_pick(mirrors):
    """(mirror, mirror_locked) as saved for a restart, or None with no record."""
    with open(lib._pending_downloads_path()) as f:
        for p in json.load(f)["pending"]:
            if p["filename"] == mirrors.filename:
                return p.get("mirror"), p.get("mirror_locked")
    return None


def _paused_on(dl_id, mirror, past=2 * PIECE):
    _running_on(dl_id, mirror, past)
    manage_post("/manage/pause", id=dl_id)


def test_a_hand_pick_with_lock_is_locked_and_saved_for_a_restart(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.chunk_delay = SLOW
    dl_id = _start(mirrors)
    assert download_status(dl_id)["mirror_locked"] is False
    _paused_on(dl_id, us)
    assert _post_route({"id": dl_id, "mirror": nl.url, "locked": True})[0] == 200
    assert download_status(dl_id)["mirror_locked"] is True
    assert _saved_pick(mirrors) == (nl.url, True)
    manage_post("/manage/resume", id=dl_id)
    row = _finish(dl_id)
    assert active_hosts(row) == [nl.host] and row["mirror_locked"] is True


def test_locking_the_mirror_in_use_keeps_it_without_a_move(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.chunk_delay = SLOW
    dl_id = _start(mirrors)
    _paused_on(dl_id, us)
    assert _post_route({"id": dl_id, "mirror": us.url, "locked": True})[0] == 200
    assert _saved_pick(mirrors)[0] == us.url  # hand-picked from now on
    manage_post("/manage/resume", id=dl_id)
    row = _finish(dl_id)
    assert row["mirror_locked"] is True
    assert us.requests == [None], "the connection in use was dropped and asked again"
    assert _finished_bytes(mirrors) == mirrors.body


def test_fastest_turns_lock_off_and_another_pick_keeps_it(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    us.chunk_delay = nl.chunk_delay = SLOW
    dl_id = _start(mirrors)
    _paused_on(dl_id, us)
    assert _post_route({"id": dl_id, "mirror": us.url, "locked": True})[0] == 200
    # Another pick without saying: still locked, on the new hand pick.
    assert _post_route({"id": dl_id, "mirror": nl.url})[0] == 200
    assert download_status(dl_id)["mirror_locked"] is True
    assert _saved_pick(mirrors) == (nl.url, True)
    # Unticked: the hand pick stays, unlocked.
    assert _post_route({"id": dl_id, "mirror": nl.url, "locked": False})[0] == 200
    assert download_status(dl_id)["mirror_locked"] is False
    assert _saved_pick(mirrors) == (nl.url, False)
    assert _post_route({"id": dl_id, "mirror": nl.url, "locked": True})[0] == 200
    assert _post_route({"id": dl_id, "mirror": "fastest", "locked": True})[0] == 200
    assert download_status(dl_id)["mirror_locked"] is False
    assert _saved_pick(mirrors) == (None, False)
    manage_post("/manage/resume", id=dl_id)
    _finish(dl_id)
    assert _finished_bytes(mirrors) == mirrors.body


@pytest.mark.parametrize("fault", ["error", "bad_piece"])
def test_a_locked_mirror_that_errors_or_sends_a_bad_piece_is_still_left(download_mirrors, fault):
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    us.chunk_delay = SLOW
    if fault == "error":
        nl.drop_after = PIECE // 2  # every reply cut off part-way
    else:
        nl.corrupt_piece = 5
    dl_id = _start(mirrors)
    _paused_on(dl_id, us)
    assert _post_route({"id": dl_id, "mirror": nl.url, "locked": True})[0] == 200
    us.chunk_delay = 4 * SLOW  # still running when the test pauses it
    manage_post("/manage/resume", id=dl_id)
    # Left for the download mirror it moved from, which was doing fine.
    assert wait_for(lambda: nl.requests)
    _paused_on(dl_id, us, past=0)
    # Left, the hand pick and its lock are over: a restart need not go back.
    assert download_status(dl_id)["mirror_locked"] is False
    # (saved by the pause, once the read loop has come to it)
    assert wait_for(
        lambda: _saved_pick(mirrors) == (None, False),
        timeout=5,
    ), _saved_pick(mirrors)
    manage_post("/manage/resume", id=dl_id)
    row = _finish(dl_id)
    assert _finished_bytes(mirrors) == mirrors.body
    assert active_hosts(row) == [us.host]
    assert nl.requests and len(us.requests) >= 2 and fr.requests == [], (us.requests, nl.requests, fr.requests)


# ── across a restart ──


def test_after_a_restart_the_hand_picked_mirror_and_its_lock_are_kept(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    dl_id = restart_with_partial(
        mirrors, mirrors.body[: 3 * PIECE], verified_bytes=3 * PIECE, mirror=nl.url, mirror_locked=True
    )
    row = _finish(dl_id)
    assert _finished_bytes(mirrors) == mirrors.body
    assert nl.requests == [f"bytes={3 * PIECE}-"], nl.requests
    assert us.requests == [] and fr.requests == []
    assert active_hosts(row) == [nl.host] and row["mirror_locked"] is True


def test_after_a_restart_an_unreachable_hand_picked_mirror_falls_back_to_the_ranking(
    download_mirrors,
):
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    nl.fail_status = 503
    dl_id = restart_with_partial(
        mirrors, mirrors.body[: 3 * PIECE], verified_bytes=3 * PIECE, mirror=nl.url, mirror_locked=True
    )
    row = _finish(dl_id)
    assert _finished_bytes(mirrors) == mirrors.body
    assert nl.requests == [f"bytes={3 * PIECE}-"], nl.requests
    assert us.requests == [f"bytes={3 * PIECE}-"], us.requests  # first in Kiwix's order
    assert active_hosts(row) == [us.host] and row["mirror_locked"] is False


# ── what the menu shows ──


def test_each_mirror_row_carries_this_downloads_probe_speed(download_mirrors, monkeypatch):
    import time

    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 0)
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    fr.fail_first = 1  # refuses its probe: not measured
    nl.chunk_delay = 4 * SLOW  # a piece takes nl about 0.8 s: slower than us under any load
    before = time.time()
    row = _finish(_start(mirrors))
    speeds = {r["host"]: (r["speed_bps"], r["measured_at"]) for r in row["mirrors"]}
    assert speeds[fr.host] == (None, None)
    assert speeds[us.host][0] and speeds[nl.host][0], speeds
    assert speeds[us.host][0] > speeds[nl.host][0] > 0, speeds
    assert speeds[nl.host][0] < PIECE / 0.6, speeds  # nl's piece took it 0.8 s
    for host in (us.host, nl.host):
        assert isinstance(speeds[host][1], float), speeds
        assert before <= speeds[host][1] <= time.time(), speeds


def test_a_queued_download_says_it_is_not_locked(download_mirrors, monkeypatch):
    monkeypatch.setenv("ZIMI_MAX_CONCURRENT_DOWNLOADS", "1")
    slow = download_mirrors(countries=("us",), filename="slowone_2026-01.zim")
    slow.mirrors[0].chunk_delay = SLOW
    waiting = download_mirrors(countries=("nl", "fr"), filename="waiting_2026-01.zim")
    _start(slow)
    row = download_status(_start(waiting))
    assert row["queued"] is True
    assert row.get("mirror_locked", "missing") is False


def test_a_move_in_the_last_round_that_fails_goes_back_to_the_mirror_it_left(download_mirrors):
    # Every source refused once, so the download runs in its last round, on
    # us. A move to nl, which then fails, must not fail the download: us,
    # which was doing nothing wrong, carries on.
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.fail_first = nl.fail_first = mirrors.origin.fail_first = 1
    us.chunk_delay = SLOW
    dl_id = _start(mirrors)
    _running_on(dl_id, us)
    nl.fail_status = 503
    assert lib._change_mirror(dl_id, nl.url) == ("moving", 200)
    row = _finish(dl_id)
    assert _finished_bytes(mirrors) == mirrors.body
    assert active_hosts(row) == [us.host]


def test_fastest_with_every_listed_mirror_dropped_stays_where_it_is(download_mirrors, monkeypatch):
    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 0)
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.corrupt_piece = nl.corrupt_piece = 3  # whichever goes first, both drop
    mirrors.origin.chunk_delay = SLOW  # the direct URL is all that is left
    dl_id = _start(mirrors)
    assert wait_for(
        lambda: sorted(r["state"] for r in download_status(dl_id)["mirrors"]) == ["dropped", "dropped"]
        and download_status(dl_id)["mirror_host"] == "127.0.0.1"
        and mirrors.origin.requests
    ), (download_status(dl_id), us.requests, nl.requests, mirrors.origin.requests)
    assert lib._change_mirror(dl_id, "fastest") == ("moving", 200)
    _finish(dl_id)
    assert _finished_bytes(mirrors) == mirrors.body
    # Neither is asked again, not even for a probe: one probe, one try each.
    for m in (us, nl):
        assert len(m.requests) == 2 and m.requests[0] == _PROBE, m.requests


# ── review fixes: Lock, the queue after a move, a stalled download mirror ──


def test_lock_after_fastest_locks_the_fastest_and_moves_nothing_back(download_mirrors):
    # The menu was opened on us; Fastest, then Lock from the same menu: the
    # download goes to the fastest and is locked there, not dragged back.
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    us.chunk_delay = nl.chunk_delay = 4 * SLOW
    fr.chunk_delay = SLOW  # the fastest, and slow enough to pause on
    dl_id = _start(mirrors)
    _paused_on(dl_id, us)
    assert lib._change_mirror(dl_id, "fastest") == ("moving", 200)
    assert _post_route({"id": dl_id, "locked": True}) == (200, {"status": "moving", "id": dl_id})
    manage_post("/manage/resume", id=dl_id)
    _paused_on(dl_id, fr, past=0)
    # Saved as the hand pick it moved to, so a restart goes back to fr.
    assert _saved_pick(mirrors) == (fr.url, True)
    fr.chunk_delay = 0
    manage_post("/manage/resume", id=dl_id)
    row = _finish(dl_id)
    assert active_hosts(row) == [fr.host] and row["mirror_locked"] is True
    assert [r for r in us.requests if r != _PROBE] == [None], us.requests
    assert _finished_bytes(mirrors) == mirrors.body


def test_lock_locks_the_download_mirror_a_move_is_going_to(download_mirrors):
    # Moved to nl while the menu showed us: Lock locks nl and moves nothing.
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.chunk_delay = SLOW
    dl_id = _start(mirrors)
    _paused_on(dl_id, us)
    assert lib._change_mirror(dl_id, nl.url) == ("moving", 200)
    assert _post_route({"id": dl_id, "locked": True})[0] == 200
    assert _saved_pick(mirrors) == (nl.url, True)
    manage_post("/manage/resume", id=dl_id)
    row = _finish(dl_id)
    assert active_hosts(row) == [nl.host] and row["mirror_locked"] is True
    assert us.requests == [None] and len(nl.requests) == 1, (us.requests, nl.requests)


def test_picking_the_download_mirror_in_use_again_calls_off_a_move(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.chunk_delay = SLOW
    dl_id = _start(mirrors)
    _paused_on(dl_id, us)
    assert lib._change_mirror(dl_id, nl.url) == ("moving", 200)
    assert lib._change_mirror(dl_id, us.url) == ("moving", 200)
    manage_post("/manage/resume", id=dl_id)
    row = _finish(dl_id)
    assert active_hosts(row) == [us.host]
    assert us.requests == [None] and nl.requests == [], (us.requests, nl.requests)


def test_the_route_refuses_a_lock_that_is_not_true_or_false(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.chunk_delay = SLOW
    dl_id = _start(mirrors)
    _paused_on(dl_id, us)
    for locked in ("false", "yes", 1, 0, [], {}):
        status, body = _post_route({"id": dl_id, "mirror": nl.url, "locked": locked})
        assert status == 400, (locked, status, body)
        _assert_generic(body, mirrors)
    assert download_status(dl_id)["mirror_locked"] is False
    manage_post("/manage/resume", id=dl_id)
    _finish(dl_id)


def test_a_failed_move_goes_on_with_the_download_mirror_it_left_not_the_direct_url(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    us.chunk_delay = nl.chunk_delay = SLOW
    fr.fail_status = 503
    dl_id = _start(mirrors)
    _running_on(dl_id, us)
    assert lib._change_mirror(dl_id, nl.url) == ("moving", 200)
    _running_on(dl_id, nl, past=0)
    assert wait_for(lambda: nl.requests and nl.sent > 0)
    assert lib._change_mirror(dl_id, fr.url) == ("moving", 200)
    row = _finish(dl_id)
    assert _finished_bytes(mirrors) == mirrors.body
    assert mirrors.origin.requests == [], "went to the direct URL"
    assert active_hosts(row) == [nl.host], row["mirrors"]


@pytest.mark.parametrize("no_length", [False, True])
def test_a_move_off_a_stalled_download_mirror_happens_at_once(download_mirrors, no_length):
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.stall_after = 2 * PIECE  # then silent for a minute, still connected
    us.no_length = no_length  # a reply that ends only when the connection does
    dl_id = _start(mirrors)
    assert wait_for(lambda: download_status(dl_id)["downloaded_bytes"] >= 2 * PIECE)
    assert lib._change_mirror(dl_id, nl.url) == ("moving", 200)
    row = _finish(dl_id, timeout=15)
    assert _finished_bytes(mirrors) == mirrors.body
    states = {r["host"]: r["state"] for r in row["mirrors"]}
    assert states[us.host] != "failed", states
    assert _range_start(nl.requests[0]) == 2 * PIECE, nl.requests


def test_fastest_whose_probe_breaks_keeps_the_partial_and_carries_on(download_mirrors, monkeypatch):
    real = mirrorrank.rank

    def rank(*a, asked=False, **k):
        if asked:
            raise RuntimeError("can't start new thread")
        return real(*a, asked=asked, **k)

    monkeypatch.setattr(mirrorrank, "rank", rank)
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.chunk_delay = SLOW
    dl_id = _start(mirrors)
    _running_on(dl_id, us)
    assert lib._change_mirror(dl_id, "fastest") == ("moving", 200)
    _finish(dl_id)
    assert _finished_bytes(mirrors) == mirrors.body
    assert len(us.requests) == 2 and _range_start(us.requests[1]) >= 2 * PIECE, us.requests


def test_fastest_while_a_probe_runs_starts_no_second_probe(download_mirrors, monkeypatch):
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    us.chunk_delay = SLOW
    fr.chunk_delay = 4 * SLOW  # its probe takes a while
    dl_id = _start(mirrors)
    _running_on(dl_id, us)
    assert lib._change_mirror(dl_id, "fastest") == ("moving", 200)
    assert wait_for(lambda: download_status(dl_id)["probing"]), "never probed"
    assert lib._change_mirror(dl_id, "fastest") == ("moving", 200)
    _finish(dl_id)
    assert fr.requests.count(_PROBE) == 1, fr.requests
    assert us.requests.count(_PROBE) == 1, us.requests


def _saved_hand_picks(monkeypatch, mirrors):
    """Every (mirror, mirror_locked) written for this download, in order."""
    import zimi.server as srv

    saved = []
    real = srv._atomic_write_json

    def write(path, data, *a, **k):
        if path == lib._pending_downloads_path():
            saved.extend(
                (p.get("mirror"), p.get("mirror_locked"))
                for p in data.get("pending", [])
                if p.get("filename") == mirrors.filename
            )
        return real(path, data, *a, **k)

    monkeypatch.setattr(srv, "_atomic_write_json", write)
    return saved


def test_a_hand_pick_left_on_an_error_is_saved_as_over_at_once(download_mirrors, monkeypatch):
    monkeypatch.setattr(lib, "VERIFIED_SAVE_SECONDS", 3600.0)  # never by the timer
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    us.chunk_delay = fr.chunk_delay = SLOW
    nl.fail_status = 503
    dl_id = _start(mirrors)
    _paused_on(dl_id, us)
    assert _post_route({"id": dl_id, "mirror": nl.url, "locked": True})[0] == 200
    saved = _saved_hand_picks(monkeypatch, mirrors)
    manage_post("/manage/resume", id=dl_id)
    assert wait_for(lambda: nl.requests, timeout=5)
    assert wait_for(lambda: (None, False) in saved, timeout=5), saved
    _finish(dl_id)


def test_after_a_restart_a_hand_pick_no_longer_listed_is_not_locked(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl"))
    gone = "https://gone.example.org/zim/" + mirrors.filename
    dl_id = restart_with_partial(
        mirrors, mirrors.body[: 3 * PIECE], verified_bytes=3 * PIECE, mirror=gone, mirror_locked=True
    )
    row = _finish(dl_id)
    assert row["mirror_locked"] is False
    assert _finished_bytes(mirrors) == mirrors.body


def test_a_mirror_move_is_not_counted_as_a_try(download_mirrors):
    # us runs, a move to nl fails, then everything fails: the generic error
    # counts the tries the download made, not the move.
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.chunk_delay = SLOW
    nl.fail_status = mirrors.origin.fail_status = 503
    dl_id = _start(mirrors)
    _running_on(dl_id, us)
    us.fail_status = 503  # from its next request on
    assert lib._change_mirror(dl_id, nl.url) == ("moving", 200)
    assert wait_for(lambda: download_status(dl_id)["done"], timeout=30)
    error = download_status(dl_id)["error"]
    # nl, us, the direct URL; then us and nl again in the retry round.
    assert error and error.endswith("after 5 tries"), error


def test_fastest_off_a_stalled_download_mirror_moves_at_once(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    us.stall_after = 2 * PIECE  # then silent for a minute, still connected
    us.chunk_delay = SLOW  # and slowest in the probe
    dl_id = _start(mirrors)
    assert wait_for(lambda: download_status(dl_id)["downloaded_bytes"] >= 2 * PIECE)
    assert lib._change_mirror(dl_id, "fastest") == ("moving", 200)
    row = _finish(dl_id, timeout=15)
    assert _finished_bytes(mirrors) == mirrors.body
    states = {r["host"]: r["state"] for r in row["mirrors"]}
    assert states[us.host] != "failed", states


# ── second review round: Lock or a pick while Fastest's probe runs ──


def _probing(dl_id):
    assert wait_for(lambda: download_status(dl_id)["probing"]), "never probed"


def test_lock_while_fastest_probes_locks_where_the_download_goes(download_mirrors, monkeypatch):
    monkeypatch.setattr(lib, "VERIFIED_SAVE_SECONDS", 3600.0)  # saved by the move, not the timer
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    us.chunk_delay = nl.chunk_delay = 4 * SLOW  # their probes hold the probe open
    fr.chunk_delay = SLOW  # the fastest, and slow enough to pause on
    dl_id = _start(mirrors)
    _running_on(dl_id, us)
    assert lib._change_mirror(dl_id, "fastest") == ("moving", 200)
    _probing(dl_id)
    assert _post_route({"id": dl_id, "locked": True})[0] == 200
    # Saved as soon as the probe picks fr, so a crash then still goes back to fr.
    assert wait_for(
        lambda: _saved_pick(mirrors) == (fr.url, True),
        timeout=10,
    ), _saved_pick(mirrors)
    _paused_on(dl_id, fr, past=0)
    fr.chunk_delay = 0
    manage_post("/manage/resume", id=dl_id)
    row = _finish(dl_id)
    assert active_hosts(row) == [fr.host] and row["mirror_locked"] is True


def test_picking_the_download_mirror_in_use_while_fastest_probes_keeps_it(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    us.chunk_delay = nl.chunk_delay = 4 * SLOW
    dl_id = _start(mirrors)
    _running_on(dl_id, us)
    assert lib._change_mirror(dl_id, "fastest") == ("moving", 200)
    _probing(dl_id)
    assert lib._change_mirror(dl_id, us.url) == ("moving", 200)
    us.chunk_delay = 0
    row = _finish(dl_id)
    assert active_hosts(row) == [us.host], row["mirrors"]
    assert [r for r in fr.requests if r != _PROBE] == [], fr.requests


def test_unlocking_before_fastest_moves_leaves_it_unlocked(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    us.chunk_delay = nl.chunk_delay = 4 * SLOW
    fr.chunk_delay = SLOW
    dl_id = _start(mirrors)
    _paused_on(dl_id, us)
    assert lib._change_mirror(dl_id, "fastest") == ("moving", 200)
    assert _post_route({"id": dl_id, "locked": True})[0] == 200
    assert _post_route({"id": dl_id, "locked": False})[0] == 200
    manage_post("/manage/resume", id=dl_id)
    _paused_on(dl_id, fr, past=0)
    assert _saved_pick(mirrors) == (None, False)
    fr.chunk_delay = 0
    manage_post("/manage/resume", id=dl_id)
    assert _finish(dl_id)["mirror_locked"] is False


def _breaking_probe(monkeypatch):
    real = mirrorrank.rank

    def rank(*a, asked=False, **k):
        if asked:
            raise RuntimeError("can't start new thread")
        return real(*a, asked=asked, **k)

    monkeypatch.setattr(mirrorrank, "rank", rank)


def test_fastest_whose_probe_breaks_stays_on_the_hand_pick(download_mirrors, monkeypatch):
    _breaking_probe(monkeypatch)
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.chunk_delay = nl.chunk_delay = SLOW
    dl_id = _start(mirrors)
    _running_on(dl_id, us)
    assert lib._change_mirror(dl_id, nl.url) == ("moving", 200)
    assert wait_for(lambda: nl.requests and nl.sent > 0), "never moved to nl"
    assert lib._change_mirror(dl_id, "fastest") == ("moving", 200)
    nl.chunk_delay = 0
    row = _finish(dl_id)
    assert active_hosts(row) == [nl.host], row["mirrors"]
    assert len(us.requests) == 1, us.requests


def test_lock_with_fastest_whose_probe_breaks_locks_where_it_stays(download_mirrors, monkeypatch):
    _breaking_probe(monkeypatch)
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.chunk_delay = SLOW
    dl_id = _start(mirrors)
    _paused_on(dl_id, us)
    assert lib._change_mirror(dl_id, "fastest") == ("moving", 200)
    assert _post_route({"id": dl_id, "locked": True})[0] == 200
    manage_post("/manage/resume", id=dl_id)
    assert wait_for(lambda: len(us.requests) == 2)
    _paused_on(dl_id, us, past=0)
    assert _saved_pick(mirrors) == (us.url, True)
    us.chunk_delay = 0
    manage_post("/manage/resume", id=dl_id)
    assert _finish(dl_id)["mirror_locked"] is True


def test_the_route_asked_for_nothing_says_so(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.chunk_delay = SLOW
    dl_id = _start(mirrors)
    _paused_on(dl_id, us)
    for data in ({"id": dl_id}, {"id": dl_id, "locked": None}):
        status, body = _post_route(data)
        assert status == 400, (data, status, body)
        _assert_generic(body, mirrors)
        assert body == {"error": "Nothing to change"}, body
    manage_post("/manage/resume", id=dl_id)
    _finish(dl_id)


# ── third review round ──


def test_picking_another_download_mirror_while_fastest_probes_goes_there(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    us.chunk_delay = nl.chunk_delay = 4 * SLOW
    dl_id = _start(mirrors)
    _running_on(dl_id, us)
    assert lib._change_mirror(dl_id, "fastest") == ("moving", 200)
    _probing(dl_id)
    assert lib._change_mirror(dl_id, nl.url) == ("moving", 200)
    nl.chunk_delay = 0
    row = _finish(dl_id)
    assert active_hosts(row) == [nl.host], row["mirrors"]
    assert [r for r in fr.requests if r != _PROBE] == [], fr.requests


def test_fastest_again_after_a_pick_while_its_probe_runs_goes_to_the_fastest(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    us.chunk_delay = nl.chunk_delay = 4 * SLOW
    dl_id = _start(mirrors)
    _running_on(dl_id, us)
    assert lib._change_mirror(dl_id, "fastest") == ("moving", 200)
    _probing(dl_id)
    assert lib._change_mirror(dl_id, nl.url) == ("moving", 200)
    assert lib._change_mirror(dl_id, "fastest") == ("moving", 200)
    row = _finish(dl_id)
    assert active_hosts(row) == [fr.host], row["mirrors"]
    assert [r for r in nl.requests if r != _PROBE] == [], nl.requests
    assert fr.requests.count(_PROBE) == 1, fr.requests  # the probe already running


def test_picking_the_download_mirror_in_use_back_while_a_move_is_under_way_keeps_it(
    download_mirrors, monkeypatch
):
    # A speed cap holds the read loop asleep between reads: the move to nl
    # wakes (cuts) its connection, and the pick of us back lands before the
    # loop sees either. us must reconnect, not be counted as failed.
    from download_mirrors_fixture import fake_zim

    # Larger than the socket buffers: the cut shows once they run dry.
    mirrors = download_mirrors(countries=("us", "nl"), body=fake_zim(n_pieces=64))
    us, nl = mirrors.mirrors
    monkeypatch.setattr(lib, "_download_rate_bps", lambda: 32 * 1024)  # 2 s per read
    dl_id = _start(mirrors)
    assert wait_for(lambda: download_status(dl_id)["downloaded_bytes"] >= PIECE, timeout=10)
    assert lib._change_mirror(dl_id, nl.url) == ("moving", 200)
    assert lib._change_mirror(dl_id, us.url) == ("moving", 200)
    monkeypatch.setattr(lib, "_download_rate_bps", lambda: 0)
    row = _finish(dl_id, timeout=20)
    assert _finished_bytes(mirrors) == mirrors.body
    states = {r["host"]: r["state"] for r in row["mirrors"]}
    assert states[us.host] == "active", states
    assert nl.requests == [], nl.requests


def test_lock_while_fastest_probes_is_kept_by_a_restart_before_the_probe_ends(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    us.chunk_delay = nl.chunk_delay = 10 * SLOW  # the probe outlasts the checks below
    dl_id = _start(mirrors)
    _running_on(dl_id, us)
    assert lib._change_mirror(dl_id, "fastest") == ("moving", 200)
    _probing(dl_id)
    assert _post_route({"id": dl_id, "locked": True})[0] == 200
    # Until the probe picks, the lock is on where the download is: a restart
    # now would go back there, locked, not lose the lock.
    assert _saved_pick(mirrors) == (us.url, True)
    us.chunk_delay = nl.chunk_delay = 0
    _finish(dl_id)


def test_after_a_restart_a_hand_pick_no_longer_listed_is_saved_as_over_at_once(
    download_mirrors, monkeypatch
):
    monkeypatch.setattr(lib, "VERIFIED_SAVE_SECONDS", 3600.0)  # never by the timer
    mirrors = download_mirrors(countries=("us", "nl"))
    mirrors.mirrors[0].chunk_delay = 10 * SLOW  # still running while the test looks
    gone = "https://gone.example.org/zim/" + mirrors.filename
    dl_id, gate = restart_held_at_its_meta4(
        mirrors, mirrors.body[: 3 * PIECE], verified_bytes=3 * PIECE, mirror=gone, mirror_locked=True
    )
    assert _saved_pick(mirrors) == (gone, True)
    gate.set()
    assert wait_for(lambda: _saved_pick(mirrors) == (None, False), timeout=5), _saved_pick(mirrors)
    mirrors.mirrors[0].chunk_delay = 0
    _finish(dl_id)


def test_a_fastest_click_racing_the_next_move_is_never_taken_for_a_url(download_mirrors, monkeypatch):
    # The download thread takes its next move as Fastest is clicked: the move
    # it gets is a download mirror, or Fastest's winner, never the word.
    import threading

    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.chunk_delay = SLOW
    dl_id = _start(mirrors)
    _paused_on(dl_id, us)
    dl = lib._active_downloads[dl_id]
    clicks = []

    def click():
        """The click, landing as the move is read: it waits for the lock if
        the move is read under it, and gets in between if not."""
        if not clicks:
            t = threading.Thread(target=lib._change_mirror, args=(dl_id, "fastest"))
            clicks.append(t)
            t.start()
            t.join(0.5)

    class Racing(dict):
        def get(self, key, *a):
            value = dict.get(self, key, *a)
            if key == "_move_to":
                click()  # after the read: a check, then a take, is what races
            return value

        def pop(self, key, *a):
            if key == "_move_to":
                click()
            return dict.pop(self, key, *a)

    # A Fastest that gets in is taken to its winner at once (no real probe of a
    # paused download).
    monkeypatch.setattr(lib, "_rank_download_mirrors", lambda d, asked=False: d["mirrors"])
    racing = Racing(dl)
    racing["_move_to"] = nl.url
    racing["probing"] = False
    lib._active_downloads[dl_id] = racing
    try:
        moved_to, _ = lib._next_move(racing)
    finally:
        if clicks:
            clicks[0].join(5)
        lib._active_downloads[dl_id] = dl
    assert clicks, "the click never raced the move"
    assert moved_to != "fastest", moved_to
    manage_post("/manage/resume", id=dl_id)
    _finish(dl_id)


def test_picking_the_download_mirror_in_use_after_a_finished_move_moves_nothing(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.chunk_delay = nl.chunk_delay = SLOW
    dl_id = _start(mirrors)
    _running_on(dl_id, us)
    assert lib._change_mirror(dl_id, nl.url) == ("moving", 200)  # wakes us's read
    assert wait_for(lambda: nl.requests and nl.sent > 0), "never moved to nl"
    assert lib._change_mirror(dl_id, nl.url) == ("moving", 200)
    nl.chunk_delay = 0
    _finish(dl_id)
    assert len(nl.requests) == 1, nl.requests


def test_lock_and_a_broken_fastest_before_any_connection_lock_nothing(download_mirrors, monkeypatch):
    _breaking_probe(monkeypatch)
    mirrors = download_mirrors(countries=("us", "nl"))
    dl_id = restart_paused_in_its_check(mirrors, mirrors.body[: 4 * PIECE])
    assert lib._change_mirror(dl_id, "fastest") == ("moving", 200)
    assert _post_route({"id": dl_id, "locked": True})[0] == 200
    manage_post("/manage/resume", id=dl_id)
    row = _finish(dl_id)
    assert _finished_bytes(mirrors) == mirrors.body
    assert row["mirror_locked"] is False, "locked on no download mirror"


def test_unlocking_a_restored_hand_pick_before_it_connects_keeps_the_pick(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    dl_id = restart_paused_in_its_check(
        mirrors, mirrors.body[: 4 * PIECE], mirror=nl.url, mirror_locked=True
    )
    assert _post_route({"id": dl_id, "locked": False})[0] == 200
    assert _saved_pick(mirrors) == (nl.url, False)
    manage_post("/manage/resume", id=dl_id)
    row = _finish(dl_id)
    assert active_hosts(row) == [nl.host] and row["mirror_locked"] is False
    assert us.requests == [], us.requests


def test_fastest_after_a_pick_during_the_start_probe_goes_to_the_fastest(download_mirrors, monkeypatch):
    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 0)  # the start probes
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    us.chunk_delay = nl.chunk_delay = 4 * SLOW
    dl_id = _start(mirrors)
    _probing(dl_id)
    assert lib._change_mirror(dl_id, nl.url) == ("moving", 200)
    assert lib._change_mirror(dl_id, "fastest") == ("moving", 200)
    row = _finish(dl_id)
    assert active_hosts(row) == [fr.host], row["mirrors"]
    assert [r for r in nl.requests if r != _PROBE] == [], nl.requests


def test_locking_a_restored_unlocked_hand_pick_before_it_connects_locks_it(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    dl_id = restart_paused_in_its_check(
        mirrors, mirrors.body[: 4 * PIECE], mirror=nl.url, mirror_locked=False
    )
    assert _post_route({"id": dl_id, "locked": True})[0] == 200
    assert _saved_pick(mirrors) == (nl.url, True)
    manage_post("/manage/resume", id=dl_id)
    row = _finish(dl_id)
    assert active_hosts(row) == [nl.host] and row["mirror_locked"] is True


def test_a_restored_hand_pick_is_shown_in_use_before_the_download_connects(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    dl_id = restart_paused_in_its_check(mirrors, mirrors.body[: 4 * PIECE], mirror=nl.url, mirror_locked=True)
    assert active_hosts(download_status(dl_id)) == [nl.host]
    manage_post("/manage/resume", id=dl_id)
    _finish(dl_id)


def test_lock_after_a_pick_then_fastest_in_the_start_probe_locks_nothing(download_mirrors, monkeypatch):
    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 0)  # the start probes
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    us.chunk_delay = nl.chunk_delay = 10 * SLOW
    dl_id = _start(mirrors)
    _probing(dl_id)
    assert lib._change_mirror(dl_id, nl.url) == ("moving", 200)
    assert lib._change_mirror(dl_id, "fastest") == ("moving", 200)
    assert active_hosts(download_status(dl_id)) == [], "the called-off pick is still shown"
    assert _post_route({"id": dl_id, "locked": True})[0] == 200
    us.chunk_delay = nl.chunk_delay = 0
    row = _finish(dl_id)
    assert active_hosts(row) == [fr.host] and row["mirror_locked"] is False, row["mirrors"]
    assert [r for r in nl.requests if r != _PROBE] == [], nl.requests


def test_the_chip_names_a_restored_hand_pick_before_the_download_connects(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    dl_id = restart_paused_in_its_check(mirrors, mirrors.body[: 4 * PIECE], mirror=nl.url, mirror_locked=True)
    dl = lib._active_downloads[dl_id]
    # Every fake download mirror is on 127.0.0.1: name the hand pick apart, so
    # the chip's host says which one it read. (Nothing is fetched while it is
    # paused here, and the names are put back before it resumes.)
    named = nl.url.replace("127.0.0.1", "nl.example.org")
    saved = list(dl["mirrors"]), dl["_hand_picked"]
    dl["mirrors"] = [named if u == nl.url else u for u in dl["mirrors"]]
    dl["_hand_picked"] = named
    try:
        row = download_status(dl_id)
        assert row["mirror_host"] == "nl.example.org", row["mirror_host"]
        assert active_hosts(row) == [nl.host.replace("127.0.0.1", "nl.example.org")], row["mirrors"]
    finally:
        dl["mirrors"], dl["_hand_picked"] = saved
    manage_post("/manage/resume", id=dl_id)
    _finish(dl_id)


def test_the_chip_does_not_name_a_restored_hand_pick_its_meta4_no_longer_lists(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl"))
    gone = f"https://gone.example.org/zim/{mirrors.filename}"
    dl_id = restart_paused_in_its_check(mirrors, mirrors.body[: 4 * PIECE], mirror=gone, mirror_locked=True)
    row = download_status(dl_id)
    assert active_hosts(row) == [], row["mirrors"]
    assert row["mirror_host"] != "gone.example.org", "the chip names a download mirror no row lists"
    manage_post("/manage/resume", id=dl_id)
    row = _finish(dl_id)
    assert row["mirror_host"] != "gone.example.org"


def test_fastest_shows_the_download_mirror_in_use_until_it_moves(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    us.chunk_delay = SLOW
    dl_id = _start(mirrors)
    _paused_on(dl_id, us)
    assert lib._change_mirror(dl_id, nl.url) == ("moving", 200)
    assert active_hosts(download_status(dl_id)) == [nl.host]  # a pick is shown at once
    assert lib._change_mirror(dl_id, "fastest") == ("moving", 200)
    # Fastest has called the pick off: the one bytes come from is shown.
    assert active_hosts(download_status(dl_id)) == [us.host], download_status(dl_id)["mirrors"]
    manage_post("/manage/resume", id=dl_id)
    _finish(dl_id)
