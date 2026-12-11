"""Slow-mirror moves: a running download leaves a download mirror that has
fallen well below its expected speed for a faster one, and every move Zimi
makes on its own (slow, error, bad piece) is shown on the row and written to
the download activity log.

Driven end to end against fake download mirrors
(tests/download_mirrors_fixture.py), with the rule's 2-minute window and
10-minute re-probe wait shortened. Every fake download mirror is on
127.0.0.1, so hosts are told apart by their port. Speed estimates are given
as a mirror_speeds.json in the data directory, as a restart would find it.
"""

import json
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import zimi.library as lib  # noqa: E402
import zimi.mirrorrank as mirrorrank  # noqa: E402
from download_mirrors_fixture import (  # noqa: E402,F401
    PIECE,
    active_hosts,
    download_mirrors,
    download_status,
    fake_zim,
    manage_post,
    restart_with_partial,
    speed_estimates_file,
    wait_for,
)

MB = 1024 * 1024
CRAWL = 0.2  # seconds between 16 KiB writes: about 80 KB/s
SLOW = 0.05  # about 320 KB/s
_PROBE = f"bytes=0-{PIECE - 1}"


@pytest.fixture(autouse=True)
def _short_rule(monkeypatch, tmp_path):
    """The rule's 2 minutes made 1 s; the activity journal read afresh from
    this test's data directory; the p2p preferences in a file of its own."""
    from zimi import manage, p2p

    monkeypatch.setattr(lib, "SLOW_WINDOW_SECONDS", 1.0, raising=False)
    monkeypatch.setattr(lib, "MIRROR_RETRY_WAIT_SECONDS", 0.0)
    monkeypatch.setattr(lib, "DOWNLOAD_READ_BYTES", 16 * 1024)  # reads as the mirrors write
    monkeypatch.setattr(manage, "_activity", None)
    monkeypatch.setattr(p2p, "_prefs_path", str(tmp_path / "bt_prefs.json"))


def _estimates(**by_host):
    """Speed estimates as a restart finds them: {host: (bps, measured_at)}."""
    import zimi.server as srv

    with open(os.path.join(srv.ZIMI_DATA_DIR, "mirror_speeds.json"), "wb") as f:
        f.write(speed_estimates_file(by_host))


def _start(mirrors, actor=None):
    dl_id, err = lib._start_download(mirrors.meta4_url, size_bytes=len(mirrors.body), actor=actor)
    assert err is None, err
    return dl_id


def _finish(dl_id, timeout=60):
    assert wait_for(lambda: download_status(dl_id)["done"], timeout=timeout), "never finished"
    row = download_status(dl_id)
    assert row["error"] is None, row["error"]
    return row


def _finished_bytes(mirrors):
    import zimi.server as srv

    with open(os.path.join(srv.ZIM_DIR, mirrors.filename), "rb") as f:
        return f.read()


def _moved(dl_id, timeout=30):
    """The row's last_move, once there is one (None if the download ends first)."""

    def seen():
        row = download_status(dl_id) or {}
        return row.get("last_move") or row.get("done")

    wait_for(seen, timeout=timeout)
    found = (download_status(dl_id) or {}).get("last_move")
    assert found, "the row never said it moved"
    return found


def _activity():
    """The activity log as /manage/activity-log gives it, oldest first."""
    import threading
    import urllib.request
    from http.server import ThreadingHTTPServer

    from zimi.http import ZimHandler
    from zimi.manage import _generate_api_token

    server = ThreadingHTTPServer(("127.0.0.1", 0), ZimHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{server.server_address[1]}/manage/activity-log",
            headers={"Authorization": f"Bearer {_generate_api_token()}"},
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            records = json.loads(resp.read())["records"]
    finally:
        server.shutdown()
        server.server_close()
    return sorted(records, key=lambda r: r.get("ts", 0))


def _moves():
    return [r for r in _activity() if r["outcome"] == "mirror_moved"]


# ── the slow-mirror rule ──


def test_a_download_mirror_that_turns_slow_is_left_for_a_faster_one(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl"), body=fake_zim(16))
    us, nl = mirrors.mirrors
    now = time.time()
    # us is expected at 10 MB/s and starts first; it serves 80 KB/s.
    _estimates(**{us.host: (10 * MB, now), nl.host: (600 * 1024, now)})
    us.chunk_delay = CRAWL
    nl.chunk_delay = SLOW  # 320 KB/s: well within what nl is expected to do
    dl_id = _start(mirrors)
    move = _moved(dl_id)
    assert (move["from_host"], move["to_host"], move["reason"]) == (us.host, nl.host, "slow"), move
    assert abs(move["at"] - time.time()) < 30, move
    _finish(dl_id)
    assert _finished_bytes(mirrors) == mirrors.body
    assert len(us.requests) == 1 and nl.requests and nl.requests[0], (us.requests, nl.requests)


# ── the notice and the activity log ──


def _break(mirror, reason):
    """Make `mirror` give the download a reason to leave it."""
    if reason == "slow":
        mirror.chunk_delay = CRAWL
    elif reason == "error":
        mirror.drop_after = 3 * PIECE  # each reply ends part-way
    else:
        mirror.corrupt_piece = 2


_PERSON = {"kind": "user", "name": "admin"}  # whoever started the download


@pytest.mark.parametrize("reason", ["slow", "error", "bad_piece"])
def test_each_move_zimi_makes_on_its_own_is_shown_on_the_row_and_logged_once(download_mirrors, reason):
    mirrors = download_mirrors(countries=("us", "nl"), body=fake_zim(16))
    us, nl = mirrors.mirrors
    now = time.time()
    _estimates(**{us.host: (10 * MB, now), nl.host: (600 * 1024, now)})
    nl.chunk_delay = SLOW
    _break(us, reason)
    dl_id = _start(mirrors, actor=_PERSON)
    move = _moved(dl_id)
    assert (move["from_host"], move["to_host"], move["reason"]) == (us.host, nl.host, reason), move
    row = _finish(dl_id)
    assert row["last_move"] is None, "the notice outlived the download"
    assert _finished_bytes(mirrors) == mirrors.body
    moves = _moves()
    assert len(moves) == 1, moves
    assert moves[0]["type"] == "download"
    # The reason and the hosts as data, for the page to put in words of the
    # reader's language; and no size: a move transfers no file.
    assert moves[0].get("move") == {"reason": reason, "from_host": us.host, "to_host": nl.host}, moves[0]
    assert "bytes" not in moves[0], moves[0]
    assert moves[0]["detail"] == f"{reason}: {us.host} -> {nl.host}", moves[0]
    # Zimi made the move, not the person who started the download.
    assert moves[0]["actor"] == {"kind": "server", "name": None}, moves[0]


@pytest.mark.parametrize("asked", ["manual", "fastest"])
def test_a_move_the_person_asks_for_clears_the_notice_and_logs_nothing(download_mirrors, monkeypatch, asked):
    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 0)  # Fastest times the tiny file
    mirrors = download_mirrors(countries=("us", "nl", "fr"), body=fake_zim(24))
    us, nl, fr = mirrors.mirrors
    now = time.time()
    _estimates(**{us.host: (10 * MB, now), nl.host: (600 * 1024, now), fr.host: (500 * 1024, now)})
    us.chunk_delay = CRAWL
    nl.chunk_delay = fr.chunk_delay = SLOW
    dl_id = _start(mirrors)
    assert _moved(dl_id)["to_host"] == nl.host
    assert lib._change_mirror(dl_id, fr.url if asked == "manual" else "fastest") == ("moving", 200)
    assert download_status(dl_id)["last_move"] is None, "the notice stayed after a move the person asked for"
    if asked == "manual":
        assert wait_for(lambda: active_hosts(download_status(dl_id)) == [fr.host]), "never moved to fr"
    else:
        assert wait_for(lambda: [r for r in fr.requests + nl.requests if r == _PROBE]), "Fastest never probed"
    _finish(dl_id)
    assert len(_moves()) == 1, _moves()


def test_a_pick_before_a_slow_move_is_made_calls_the_slow_move_off(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl", "fr"), body=fake_zim(24))
    us, nl, fr = mirrors.mirrors
    us.chunk_delay = nl.chunk_delay = fr.chunk_delay = SLOW
    dl_id = _start(mirrors)
    assert wait_for(lambda: active_hosts(download_status(dl_id)) == [us.host])
    manage_post("/manage/pause", id=dl_id)
    dl = lib._active_downloads[dl_id]
    with lib._download_lock:  # the slow rule has asked for nl, as it does
        dl["_move_to"], dl["_move_reason"] = nl.url, "slow"
    # The person picks fr before the download makes that move.
    assert lib._change_mirror(dl_id, fr.url) == ("moving", 200)
    manage_post("/manage/resume", id=dl_id)
    assert wait_for(lambda: fr.requests and fr.sent > 0), "never moved to fr"
    assert download_status(dl_id)["last_move"] is None, "the person's pick was shown as a slow move"
    fr.chunk_delay = 0
    _finish(dl_id)
    assert _finished_bytes(mirrors) == mirrors.body
    assert _moves() == []


def _stays_unmoved(seconds, *dl_ids):
    """For `seconds`, no row of `dl_ids` says it moved."""
    deadline = time.time() + seconds
    while time.time() < deadline:
        for dl_id in dl_ids:
            row = download_status(dl_id)
            assert row.get("last_move") is None, row.get("last_move")
            assert not row["done"], "the download ended too soon to tell"
        time.sleep(0.05)


def test_paused_time_does_not_count_toward_the_window(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl"), body=fake_zim(48))
    us, nl = mirrors.mirrors
    now = time.time()
    # us serves about 320 KB/s, more than the 200 KB/s it is expected to
    # (so a busy machine slowing the reads down is not taken for a slump).
    _estimates(**{us.host: (200 * 1024, now), nl.host: (150 * 1024, now)})
    us.chunk_delay = nl.chunk_delay = SLOW
    dl_id = _start(mirrors)
    assert wait_for(lambda: download_status(dl_id)["downloaded_bytes"] > PIECE)
    manage_post("/manage/pause", id=dl_id)
    time.sleep(2.5)  # two and a half windows paused
    manage_post("/manage/resume", id=dl_id)
    _stays_unmoved(2.5, dl_id)
    # The rule is still watching: a real slump after the pause is left.
    us.chunk_delay = 1.0  # 16 KB/s
    # Within a window or so: it goes by the last window, not the whole connection.
    move = _moved(dl_id, timeout=8)
    assert (move["from_host"], move["reason"]) == (us.host, "slow"), move
    _finish(dl_id)
    assert _finished_bytes(mirrors) == mirrors.body


@pytest.fixture
def speed_cap(monkeypatch):
    """Set the download speed cap (KB/s) the way Manage does, and take it off after."""
    from zimi import p2p

    uncapped = p2p.get_download_limit_kb

    def cap(kb):
        monkeypatch.setattr(p2p, "get_download_limit_kb", lambda: kb)
        lib._rate_cache["ts"] = 0.0  # read the cap again now
        lib._download_throttle.reset()

    yield cap
    # (not monkeypatch.undo(): that would point ZIM_DIR back at the default
    # while the downloads still run)
    monkeypatch.setattr(p2p, "get_download_limit_kb", uncapped)
    lib._rate_cache["ts"] = 0.0
    lib._rate_cache["bps"] = 0
    lib._download_throttle.reset()


def test_downloads_sharing_a_speed_cap_are_not_moved_for_getting_their_share(
    download_mirrors, speed_cap, monkeypatch
):
    # A share of the cap is all a download is expected to get: well over
    # half of it (rather than a quarter) is not slow. Half the whole cap
    # would be.
    monkeypatch.setattr(lib, "SLOW_FRACTION", 0.6, raising=False)
    # A 2 s window evens out a busy machine's hiccups.
    monkeypatch.setattr(lib, "SLOW_WINDOW_SECONDS", 2.0, raising=False)
    first = download_mirrors(countries=("us", "nl"), body=fake_zim(24))
    second = download_mirrors(same_mirrors_as=first, filename="secondfile_2026-01.zim")
    us, nl = first.mirrors
    now = time.time()
    _estimates(**{us.host: (10 * MB, now), nl.host: (600 * 1024, now)})
    speed_cap(400)  # each of the two gets about 200 KB/s: a fiftieth of us's 10 MB/s
    # us sends each a little faster than its share (so little waits unread
    # in the connection when it slows down below).
    us.chunk_delay = 0.07
    a, b = _start(first), _start(second)
    assert wait_for(lambda: all(active_hosts(download_status(d)) == [us.host] for d in (a, b)))
    _stays_unmoved(3, a, b)  # more than a whole window
    # Under its share of the cap, a download is still moved.
    us.chunk_delay = 1.0  # 16 KB/s each
    for dl_id in (a, b):
        move = _moved(dl_id)
        assert (move["from_host"], move["to_host"], move["reason"]) == (us.host, nl.host, "slow"), move
    _finish(a)
    _finish(b)


def test_the_one_download_left_reading_when_the_others_pause_together_is_not_moved(
    download_mirrors, speed_cap, monkeypatch
):
    monkeypatch.setenv("ZIMI_MAX_CONCURRENT_DOWNLOADS", "5")
    # Under 60% (rather than a quarter) of what it is expected to do is slow,
    # so a share of the cap is told apart from the whole cap whatever the
    # cap lets through in bursts.
    monkeypatch.setattr(lib, "SLOW_FRACTION", 0.6, raising=False)
    # A 2 s window evens out a busy machine's hiccups.
    monkeypatch.setattr(lib, "SLOW_WINDOW_SECONDS", 2.0, raising=False)
    first = download_mirrors(countries=("us", "nl"), body=fake_zim(24))
    files = [first] + [
        download_mirrors(same_mirrors_as=first, filename=f"file{i}_2026-01.zim") for i in range(2, 6)
    ]
    us, nl = first.mirrors
    now = time.time()
    _estimates(**{us.host: (10 * MB, now), nl.host: (600 * 1024, now)})
    speed_cap(400)  # each of the five gets about 80 KB/s
    us.chunk_delay = 0.03  # about 530 KB/s each: the cap holds them back
    ids = [_start(f) for f in files]
    assert wait_for(lambda: all(active_hosts(download_status(d)) == [us.host] for d in ids))
    time.sleep(2.5)  # a whole window, and more, of five reading
    # The other four paused together, through the route the page uses.
    import threading

    pausing = [threading.Thread(target=manage_post, args=("/manage/pause",), kwargs={"id": d}) for d in ids[1:]]
    for t in pausing:
        t.start()
    for t in pausing:
        t.join(timeout=10)
    assert all(download_status(d)["paused"] for d in ids[1:])
    # The last window had five reading: its average is its share of the cap,
    # not the whole cap it may now have.
    _stays_unmoved(2.5, ids[0])  # more than a whole window
    assert active_hosts(download_status(ids[0])) == [us.host]


def test_once_the_others_stop_reading_a_download_is_expected_to_do_the_whole_cap_again(
    download_mirrors, speed_cap, monkeypatch
):
    monkeypatch.setattr(lib, "SLOW_FRACTION", 0.6, raising=False)
    first = download_mirrors(countries=("us", "nl"), body=fake_zim(48))
    second = download_mirrors(same_mirrors_as=first, filename="secondfile_2026-01.zim")
    us, nl = first.mirrors
    now = time.time()
    _estimates(**{us.host: (10 * MB, now), nl.host: (600 * 1024, now)})
    speed_cap(400)
    us.chunk_delay = 0.03  # about 530 KB/s each: the cap holds them back
    a, b = _start(first), _start(second)
    assert wait_for(lambda: all(active_hosts(download_status(d)) == [us.host] for d in (a, b)))
    time.sleep(1.5)  # a whole window of two reading
    manage_post("/manage/pause", id=b)
    time.sleep(1.5)  # and a whole window of a alone
    # 160 KB/s: well over 60% of half the cap, well under 60% of all of it.
    us.chunk_delay = 0.1
    move = _moved(a, timeout=15)
    assert (move["from_host"], move["to_host"], move["reason"]) == (us.host, nl.host, "slow"), move



def test_a_locked_download_mirror_is_never_left_for_slowness_only_for_an_error(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl"), body=fake_zim(48))
    us, nl = mirrors.mirrors
    now = time.time()
    _estimates(**{us.host: (10 * MB, now), nl.host: (600 * 1024, now)})
    us.chunk_delay = nl.chunk_delay = SLOW
    dl_id = _start(mirrors)
    assert wait_for(lambda: active_hosts(download_status(dl_id)) == [us.host])
    assert lib._change_mirror(dl_id, None, locked=True) == ("moving", 200)  # Lock alone
    us.chunk_delay = CRAWL
    _stays_unmoved(3, dl_id)
    assert active_hosts(download_status(dl_id)) == [us.host]
    us.hang_up = True  # an error still moves it
    move = _moved(dl_id)
    assert (move["from_host"], move["to_host"], move["reason"]) == (us.host, nl.host, "error"), move
    _finish(dl_id)
    assert _finished_bytes(mirrors) == mirrors.body


@pytest.mark.parametrize("reason", ["error", "bad_piece"])
def test_with_the_setting_off_no_slow_move_happens_but_errors_and_bad_pieces_still_move(download_mirrors, reason):
    assert manage_post("/manage/download-schedule", move_off_slow_mirrors=False).get("move_off_slow_mirrors") is False
    mirrors = download_mirrors(countries=("us", "nl"), body=fake_zim(48))
    us, nl = mirrors.mirrors
    now = time.time()
    # us serves 320 KB/s, far under the 10 MB/s it is expected to.
    _estimates(**{us.host: (10 * MB, now), nl.host: (600 * 1024, now)})
    us.chunk_delay = nl.chunk_delay = SLOW
    if reason == "bad_piece":
        us.corrupt_piece = 16  # about 3 s in
    dl_id = _start(mirrors)
    assert wait_for(lambda: active_hosts(download_status(dl_id)) == [us.host])
    _stays_unmoved(2, dl_id)
    if reason == "error":
        us.hang_up = True
    move = _moved(dl_id)
    assert (move["from_host"], move["to_host"], move["reason"]) == (us.host, nl.host, reason), move
    _finish(dl_id)
    assert _finished_bytes(mirrors) == mirrors.body
    assert len(_moves()) == 1, _moves()


def test_a_move_to_the_direct_url_is_not_a_mirror_move(download_mirrors):
    # Kiwix's direct URL, the last resort, is not one of the download mirrors.
    mirrors = download_mirrors(countries=("us",), body=fake_zim(16))
    (us,) = mirrors.mirrors
    us.drop_after = 3 * PIECE
    mirrors.origin.chunk_delay = SLOW
    dl_id = _start(mirrors)
    assert wait_for(lambda: mirrors.origin.requests, timeout=15), "never went on to the direct URL"
    _stays_unmoved(1, dl_id)
    us.drop_after = None
    _finish(dl_id)
    assert _finished_bytes(mirrors) == mirrors.body
    assert _moves() == []


# ── what it moves to ──


def _probes(mirror):
    return mirror.requests.count(_PROBE)


def test_a_slow_download_mirror_is_left_for_the_fastest_after_probing_only_the_unmeasured(
    download_mirrors, monkeypatch
):
    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 0)  # probe the tiny file
    mirrors = download_mirrors(countries=("us", "nl", "fr"), body=fake_zim(16))
    us, nl, fr = mirrors.mirrors
    now = time.time()
    _estimates(**{us.host: (10 * MB, now), nl.host: (200 * 1024, now)})
    fr.fail_first = 1  # refuses the probe at the start: still not measured
    us.chunk_delay = CRAWL
    nl.chunk_delay = fr.chunk_delay = SLOW  # fr's probe: about 320 KB/s
    dl_id = _start(mirrors)
    move = _moved(dl_id)
    assert (move["from_host"], move["to_host"], move["reason"]) == (us.host, fr.host, "slow"), move
    assert (_probes(us), _probes(nl), _probes(fr)) == (0, 0, 2), (us.requests, nl.requests, fr.requests)
    _finish(dl_id)
    assert _finished_bytes(mirrors) == mirrors.body


def test_with_no_download_mirror_meaningfully_faster_it_stays_and_does_not_probe_again_for_a_while(
    download_mirrors, monkeypatch
):
    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 0)
    monkeypatch.setattr(lib, "SLOW_REPROBE_SECONDS", 60.0, raising=False)  # 10 minutes, made 1
    mirrors = download_mirrors(countries=("us", "nl", "fr"), body=fake_zim(16))
    us, nl, fr = mirrors.mirrors
    now = time.time()
    # us serves 80 KB/s; nl is expected at 100 KB/s, under 1.5 times that.
    _estimates(**{us.host: (10 * MB, now), nl.host: (100 * 1024, now)})
    fr.fail_first = 2  # refuses the probe at the start and the slow rule's: never measured
    us.chunk_delay = CRAWL
    dl_id = _start(mirrors)
    assert wait_for(lambda: _probes(fr) == 2, timeout=15), fr.requests  # the slow rule probed it
    _stays_unmoved(4, dl_id)  # windows go by; none probes again
    assert (_probes(us), _probes(nl), _probes(fr)) == (0, 0, 2), (us.requests, nl.requests, fr.requests)
    assert active_hosts(download_status(dl_id)) == [us.host]
    us.chunk_delay = 0
    row = _finish(dl_id)
    assert row["last_move"] is None
    assert _finished_bytes(mirrors) == mirrors.body
    assert _moves() == []



def _held_in_the_rules_probe(download_mirrors, monkeypatch):
    """A download on us (expected at 10 MB/s, serving 80 KB/s) whose slow
    rule is probing fr, the one download mirror not yet measured, and is held
    there until the test lets fr answer. Returns (mirrors, dl_id)."""
    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 0)
    mirrors = download_mirrors(countries=("us", "nl", "fr"), body=fake_zim(48))
    us, nl, fr = mirrors.mirrors
    now = time.time()
    _estimates(**{us.host: (10 * MB, now), nl.host: (600 * 1024, now)})
    fr.fail_first = 1  # refuses the probe at the start: still not measured
    fr.stall_after = 0  # and says nothing to the slow rule's probe
    us.chunk_delay = CRAWL
    nl.chunk_delay = SLOW
    dl_id = _start(mirrors)
    assert wait_for(lambda: len(fr.requests) == 2 and download_status(dl_id)["probing"]), fr.requests
    return mirrors, dl_id


def _let_fr_answer(fr):
    fr.chunk_delay = 0.02  # about 800 KB/s: the fastest
    fr.stall_after = None


def test_fastest_pressed_during_the_slow_rules_probe_is_the_persons_move(download_mirrors, monkeypatch):
    mirrors, dl_id = _held_in_the_rules_probe(download_mirrors, monkeypatch)
    us, nl, fr = mirrors.mirrors
    assert lib._change_mirror(dl_id, "fastest") == ("moving", 200)
    _let_fr_answer(fr)
    # Every download mirror is timed again, as for any Fastest.
    assert wait_for(lambda: (_probes(us), _probes(nl), _probes(fr)) == (1, 1, 3), timeout=20), (
        us.requests,
        nl.requests,
        fr.requests,
    )
    assert wait_for(lambda: active_hosts(download_status(dl_id)) == [fr.host], timeout=20), "never moved to fr"
    assert download_status(dl_id)["last_move"] is None, "a move the person asked for was shown as Zimi's"
    _finish(dl_id)
    assert _finished_bytes(mirrors) == mirrors.body
    assert _moves() == []


def test_lock_ticked_during_the_slow_rules_probe_keeps_the_download_where_it_is(download_mirrors, monkeypatch):
    mirrors, dl_id = _held_in_the_rules_probe(download_mirrors, monkeypatch)
    us, nl, fr = mirrors.mirrors
    assert lib._change_mirror(dl_id, None, locked=True) == ("moving", 200)  # Lock alone
    _let_fr_answer(fr)
    assert wait_for(lambda: not download_status(dl_id)["probing"], timeout=20)
    _stays_unmoved(1.5, dl_id)
    assert active_hosts(download_status(dl_id)) == [us.host]
    us.chunk_delay = 0
    row = _finish(dl_id)
    assert row["last_move"] is None
    assert _finished_bytes(mirrors) == mirrors.body
    assert _moves() == []


@pytest.mark.parametrize("measured", ["over a day ago", "never"])
def test_a_stale_speed_estimate_is_still_the_expected_speed_and_none_means_no_rule(download_mirrors, measured):
    mirrors = download_mirrors(countries=("us", "nl"), body=fake_zim(32))
    us, nl = mirrors.mirrors
    now = time.time()
    known = {nl.host: (600 * 1024, now)}
    if measured == "over a day ago":
        known[us.host] = (10 * MB, now - 25 * 3600)
    _estimates(**known)
    us.chunk_delay = CRAWL
    nl.chunk_delay = SLOW
    # Picked by hand before a restart, so it goes first whatever its estimate.
    dl_id = restart_with_partial(mirrors, mirrors.body[:PIECE], mirror=us.url)
    assert wait_for(lambda: active_hosts(download_status(dl_id)) == [us.host])
    if measured == "never":
        _stays_unmoved(3, dl_id)
        us.chunk_delay = 0
        row = _finish(dl_id)
        assert active_hosts(row) == [us.host] and _moves() == []
        return
    move = _moved(dl_id)
    assert (move["from_host"], move["to_host"], move["reason"]) == (us.host, nl.host, "slow"), move
    _finish(dl_id)
    assert _finished_bytes(mirrors) == mirrors.body



# ── leaving a slow download mirror for good ──


def _probed(**by_url):
    """A download's own probe results as a restart finds them: {url: bps}, just measured."""
    return {url: {"bps": bps, "measured_at": time.time() - 60} for url, bps in by_url.items()}


def test_a_link_slow_on_every_download_mirror_moves_once_then_stays(download_mirrors, monkeypatch):
    monkeypatch.setattr(lib, "SLOW_RETURN_SECONDS", 1.5, raising=False)  # 30 minutes, made 1.5 s
    mirrors = download_mirrors(countries=("us", "nl"), body=fake_zim(48))
    us, nl = mirrors.mirrors
    # Its own probe found both fast; the link is now slow to either of them.
    us.chunk_delay = nl.chunk_delay = CRAWL
    dl_id = restart_with_partial(
        mirrors, mirrors.body[:PIECE], probed=_probed(**{us.url: 10 * MB, nl.url: 9 * MB})
    )
    move = _moved(dl_id)
    assert (move["from_host"], move["to_host"], move["reason"]) == (us.host, nl.host, "slow"), move
    # Windows go by, and the move back would be allowed again: what its probe
    # once said of us no longer counts, so it stays.
    deadline = time.time() + 5
    while time.time() < deadline:
        assert len(_moves()) == 1, _moves()
        assert active_hosts(download_status(dl_id)) == [nl.host]
        time.sleep(0.2)
    us.chunk_delay = nl.chunk_delay = 0
    _finish(dl_id)
    assert _finished_bytes(mirrors) == mirrors.body



def test_a_download_mirror_left_as_slow_is_not_moved_back_to_for_slowness_until_a_while_after(
    download_mirrors, monkeypatch
):
    monkeypatch.setattr(lib, "SLOW_RETURN_SECONDS", 4.0, raising=False)  # 30 minutes, made 4 s
    mirrors = download_mirrors(countries=("us", "nl"), body=fake_zim(64))
    us, nl = mirrors.mirrors
    now = time.time()
    # Both expected to be fast; the link is slow to either.
    _estimates(**{us.host: (10 * MB, now), nl.host: (9 * MB, now)})
    us.chunk_delay = nl.chunk_delay = CRAWL
    dl_id = _start(mirrors)
    move = _moved(dl_id)
    assert (move["from_host"], move["to_host"], move["reason"]) == (us.host, nl.host, "slow"), move
    left_at = time.monotonic()
    # nl is slow too, window after window, and us is still expected at
    # 10 MB/s: no move back while it waits.
    while time.monotonic() < left_at + 2.5:
        assert active_hosts(download_status(dl_id)) == [nl.host], "moved back too soon"
        time.sleep(0.1)
    assert len(_moves()) == 1, _moves()
    # After the wait, us may be moved back to.
    assert wait_for(lambda: len(_moves()) == 2, timeout=20), _moves()
    assert time.monotonic() - left_at >= 4.0
    back = download_status(dl_id)["last_move"]
    assert (back["from_host"], back["to_host"], back["reason"]) == (nl.host, us.host, "slow"), back
    us.chunk_delay = nl.chunk_delay = 0
    _finish(dl_id)
    assert _finished_bytes(mirrors) == mirrors.body


def test_a_download_mirror_left_as_slow_takes_the_slow_window_into_its_speed_estimate(download_mirrors, monkeypatch):
    monkeypatch.setattr(lib, "SLOW_RETURN_SECONDS", 2.0, raising=False)  # 30 minutes, made 2 s
    monkeypatch.setattr(lib, "SLOW_WINDOW_SECONDS", 2.0, raising=False)  # evens out a busy machine
    KB = 1024
    mirrors = download_mirrors(countries=("us", "nl"), body=fake_zim(40))
    us, nl = mirrors.mirrors
    now = time.time()
    # us was measured at 160 KB/s, by its own probe and before; it now serves
    # about 16 KB/s, and the 2-minute window is all there is of that (too
    # short a stretch for a measurement of its own).
    _estimates(**{us.host: (160 * KB, now), nl.host: (10 * MB, now)})
    us.chunk_delay = 1.0
    nl.chunk_delay = CRAWL  # about 80 KB/s, slow too beside its 10 MB/s
    # (picked by hand, not locked: it starts there, ahead of nl's estimate)
    dl_id = restart_with_partial(
        mirrors, mirrors.body[:PIECE], mirror=us.url, probed=_probed(**{us.url: 160 * KB})
    )
    move = _moved(dl_id)
    assert (move["from_host"], move["to_host"], move["reason"]) == (us.host, nl.host, "slow"), move
    # Blended in at half weight (one download reading): about halfway down
    # from 160 KB/s toward the 8 to 24 KB/s the window measured.
    estimate = mirrorrank.known_speed(us.url)
    assert 80 * KB < estimate < 100 * KB, estimate / KB
    left_at = time.monotonic()
    # Once it may be moved back to, us (about 90 KB/s now) is not expected
    # to be 1.5 times the 80 KB/s nl serves: the download stays.
    while time.monotonic() < left_at + 6:
        assert len(_moves()) == 1, _moves()
        assert active_hosts(download_status(dl_id)) == [nl.host]
        time.sleep(0.2)
    us.chunk_delay = nl.chunk_delay = 0
    _finish(dl_id)
    assert _finished_bytes(mirrors) == mirrors.body


def test_a_restart_right_after_a_slow_move_does_not_bring_back_what_its_probe_said_of_the_mirror_left(
    download_mirrors,
):
    mirrors = download_mirrors(countries=("us", "nl"), body=fake_zim(48))
    us, nl = mirrors.mirrors
    us.chunk_delay = CRAWL  # about 80 KB/s, far under what its probe found
    nl.chunk_delay = SLOW
    dl_id = restart_with_partial(
        mirrors, mirrors.body[:PIECE], probed=_probed(**{us.url: 10 * MB, nl.url: 9 * MB})
    )
    move = _moved(dl_id)
    assert (move["from_host"], move["to_host"], move["reason"]) == (us.host, nl.host, "slow"), move
    # What a restart now would go by.
    with open(lib._pending_downloads_path()) as f:
        (saved,) = json.load(f)["pending"]
    assert us.url not in (saved.get("probed") or {}), saved.get("probed")
    assert nl.url in (saved.get("probed") or {}), saved.get("probed")
    nl.chunk_delay = 0
    _finish(dl_id)


def test_a_slow_window_left_counts_once_in_the_speed_estimate_even_when_its_stint_would_count(
    download_mirrors, monkeypatch
):
    monkeypatch.setattr(lib, "SLOW_WINDOW_SECONDS", 2.0, raising=False)
    monkeypatch.setattr(lib, "STINT_MIN_SECONDS", 0.1)  # the stint on us measures too
    KB = 1024
    mirrors = download_mirrors(countries=("us", "nl"), body=fake_zim(48))
    us, nl = mirrors.mirrors
    now = time.time()
    _estimates(**{us.host: (1 * MB, now), nl.host: (600 * KB, now)})
    us.chunk_delay = CRAWL  # about 80 KB/s, under a quarter of its 1 MB/s
    nl.chunk_delay = SLOW  # 320 KB/s: well within what nl is expected to do
    dl_id = _start(mirrors)
    move = _moved(dl_id)
    assert (move["from_host"], move["to_host"], move["reason"]) == (us.host, nl.host, "slow"), move
    # One blend at half weight, about 550 KB/s; two would be about 300 KB/s.
    estimate = mirrorrank.known_speed(us.url)
    assert 480 * KB < estimate < 620 * KB, estimate / KB
    nl.chunk_delay = 0
    _finish(dl_id)


def test_a_slow_window_left_with_no_probe_counts_once_in_the_speed_estimate_even_when_its_stint_would_count(
    download_mirrors, monkeypatch
):
    monkeypatch.setattr(lib, "SLOW_WINDOW_SECONDS", 2.0, raising=False)
    monkeypatch.setattr(lib, "STINT_MIN_SECONDS", 0.1)  # the stints on us measure too
    KB = 1024
    mirrors = download_mirrors(countries=("us", "nl"), body=fake_zim(64))
    us, nl = mirrors.mirrors
    now = time.time()
    # nl is not meaningfully faster at first: the first slow window probes
    # and stays (its stint measures us once), and none probes again for a while.
    _estimates(**{us.host: (1 * MB, now), nl.host: (100 * KB, now)})
    us.chunk_delay = CRAWL  # about 80 KB/s, under a quarter of its 1 MB/s
    nl.chunk_delay = SLOW
    dl_id = _start(mirrors)
    assert wait_for(lambda: (mirrorrank.known_speed(us.url) or MB) < MB, timeout=20), "us was never measured"
    stayed = mirrorrank.known_speed(us.url)
    assert 480 * KB < stayed < 620 * KB, stayed / KB
    # nl turns out fast: the next slow window moves, with no probe.
    mirrorrank.record(nl.url, 10 * MB, weight=1.0)
    move = _moved(dl_id)
    assert (move["from_host"], move["to_host"], move["reason"]) == (us.host, nl.host, "slow"), move
    # The window, once more at half weight: about 320 KB/s; its stint as
    # well would make it about 200 KB/s.
    estimate = mirrorrank.known_speed(us.url)
    assert 260 * KB < estimate < 400 * KB, estimate / KB
    nl.chunk_delay = 0
    _finish(dl_id)


def test_a_slow_window_counts_for_less_in_the_speed_estimate_while_other_downloads_read(
    download_mirrors, monkeypatch
):
    monkeypatch.setattr(lib, "SLOW_WINDOW_SECONDS", 2.0, raising=False)
    KB = 1024
    first = download_mirrors(countries=("us", "nl"), body=fake_zim(32))
    second = download_mirrors(same_mirrors_as=first, filename="secondfile_2026-01.zim")
    us, nl = first.mirrors
    now = time.time()
    _estimates(**{us.host: (1 * MB, now), nl.host: (600 * KB, now)})
    us.chunk_delay = CRAWL  # about 80 KB/s each, under a quarter of 1 MB/s
    nl.chunk_delay = SLOW
    a, b = _start(first), _start(second)
    for dl_id in (a, b):
        move = _moved(dl_id)
        assert (move["from_host"], move["to_host"], move["reason"]) == (us.host, nl.host, "slow"), move
    # Two windows, each read with two downloads reading: a quarter weight
    # each, about 600 KB/s; at half weight it would be about 300 KB/s.
    estimate = mirrorrank.known_speed(us.url)
    assert 500 * KB < estimate < 720 * KB, estimate / KB
    nl.chunk_delay = 0
    _finish(a)
    _finish(b)


# ── the setting, through /manage/download-schedule on a real server ──


@pytest.fixture
def schedule_route(monkeypatch, tmp_path):
    """(method, data=None, auth=True) -> (status, JSON answer) from
    /manage/download-schedule on a real ZimHandler server."""
    import threading
    import urllib.error
    import urllib.request
    from http.server import ThreadingHTTPServer

    import zimi.server as srv
    from zimi.http import ZimHandler
    from zimi.manage import _generate_api_token

    monkeypatch.setattr(srv, "ZIMI_MANAGE", True, raising=False)
    monkeypatch.setattr(srv, "ZIMI_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("ZIMI_DL_WINDOW", raising=False)
    server = ThreadingHTTPServer(("127.0.0.1", 0), ZimHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def call(method, data=None, auth=True):
        headers = {"Content-Type": "application/json"}
        if auth:
            headers["Authorization"] = f"Bearer {_generate_api_token()}"
        req = urllib.request.Request(
            f"http://127.0.0.1:{server.server_address[1]}/manage/download-schedule",
            data=None if data is None else json.dumps(data).encode(),
            headers=headers,
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    yield call
    server.shutdown()
    server.server_close()


def test_the_setting_is_on_by_default_and_reads_and_writes_through_the_download_schedule(schedule_route):
    status, body = schedule_route("GET")
    assert status == 200 and body.get("move_off_slow_mirrors") is True, body
    status, body = schedule_route("POST", {"move_off_slow_mirrors": False})
    assert status == 200 and body.get("move_off_slow_mirrors") is False, body
    assert schedule_route("GET")[1].get("move_off_slow_mirrors") is False
    # Other fields keep what they were, and a save of another field leaves it.
    status, body = schedule_route("POST", {"download_kb": 0})
    assert status == 200 and body.get("move_off_slow_mirrors") is False, body
    status, body = schedule_route("POST", {"move_off_slow_mirrors": True})
    assert status == 200 and body.get("move_off_slow_mirrors") is True, body


@pytest.mark.parametrize("wrong", ["false", 0, None, [False]])
def test_the_setting_takes_only_true_or_false(schedule_route, wrong):
    schedule_route("POST", {"move_off_slow_mirrors": False})
    status, body = schedule_route("POST", {"move_off_slow_mirrors": wrong})
    assert status == 400 and set(body) == {"error"}, body
    assert "Traceback" not in body["error"]
    assert schedule_route("GET")[1].get("move_off_slow_mirrors") is False


def test_the_setting_is_refused_without_manage_access(schedule_route, monkeypatch):
    from zimi import manage

    monkeypatch.setattr(manage, "_get_manage_password_hash", lambda: "salt$deadbeef")
    status, body = schedule_route("POST", {"move_off_slow_mirrors": False}, auth=False)
    assert (status, body["error"]) == (401, "unauthorized"), body
    assert schedule_route("GET")[1].get("move_off_slow_mirrors") is True


def test_a_queued_download_carries_last_move_too(download_mirrors):
    from zimi import p2p

    assert p2p.set_pref("max_active_downloads", 1)
    first = download_mirrors(countries=("us", "nl"), body=fake_zim(16))
    second = download_mirrors(same_mirrors_as=first, filename="secondfile_2026-01.zim")
    first.mirrors[0].chunk_delay = first.mirrors[1].chunk_delay = SLOW
    _start(first)
    queued = _start(second)
    row = download_status(queued)
    assert row["queued"] and "last_move" in row and row["last_move"] is None, row


def test_a_setting_the_config_directory_will_not_take_answers_a_plain_500(schedule_route, monkeypatch):
    from zimi import p2p

    monkeypatch.setattr(p2p, "set_pref", lambda *a, **k: False)
    for field, value in (("move_off_slow_mirrors", False), ("download_kb", 100)):
        status, body = schedule_route("POST", {field: value})
        assert (status, body) == (500, {"error": "could not save setting (config dir not writable)"}), (field, body)
