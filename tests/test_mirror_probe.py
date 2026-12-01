"""The mirror probe: before an HTTP download starts, Zimi times a short fetch
from every download mirror and starts on the fastest.

Driven end to end against fake download mirrors
(tests/download_mirrors_fixture.py): a download is started the way the catalog
starts one, and the tests read the downloads status and what each mirror was
asked for. A probe is one piece-sized Range request from byte 0.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import zimi.library as lib  # noqa: E402
import zimi.mirrorrank as mirrorrank  # noqa: E402
from download_mirrors_fixture import (  # noqa: E402,F401
    CHUNK,
    PIECE,
    download_mirrors,
    download_status,
    manage_post,
    wait_for,
)

SLOW = 0.05  # seconds between 16 KiB writes: a piece takes ~0.2 s


@pytest.fixture(autouse=True)
def _probe_every_file(monkeypatch):
    """The fake ZIMs are tiny; probe them as if they were large."""
    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 0)


_HOLDING = set()  # ids of downloads whose read loop has come to a pause


@pytest.fixture(autouse=True)
def _see_pauses_held(monkeypatch):
    """Note each download whose read loop reaches a pause, so a test waits on
    that rather than a timer. The real wait runs unchanged."""
    real = lib._wait_while_paused

    def wait(dl):
        if dl.get("paused"):
            _HOLDING.add(dl["id"])
        return real(dl)

    _HOLDING.clear()
    monkeypatch.setattr(lib, "_wait_while_paused", wait)


def _start(mirrors):
    dl_id, err = lib._start_download(mirrors.meta4_url, size_bytes=len(mirrors.body))
    assert err is None, err
    return dl_id


def _finish(dl_id):
    assert wait_for(lambda: download_status(dl_id)["done"], timeout=30), "never finished"
    row = download_status(dl_id)
    assert row["error"] is None, row["error"]
    return row


def _assert_file_whole(mirrors):
    """The finished file is the fake ZIM, byte for byte."""
    import zimi.server as srv

    with open(os.path.join(srv.ZIM_DIR, mirrors.filename), "rb") as f:
        assert f.read() == mirrors.body


def _active_host(row):
    return [r["host"] for r in row["mirrors"] if r["state"] == "active"]


def test_the_download_starts_on_the_fastest_download_mirror(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    slow_us, slow_nl, fast_fr = mirrors.mirrors
    slow_us.chunk_delay = slow_nl.chunk_delay = SLOW
    row = _finish(_start(mirrors))
    assert _active_host(row) == [fast_fr.host]


def test_a_mirror_that_hangs_does_not_hold_the_start_and_is_ranked_last(
    download_mirrors, monkeypatch
):
    import time

    monkeypatch.setattr(mirrorrank, "PROBE_CAP_SECONDS", 1.0)
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    hung_us, nl, fr = mirrors.mirrors
    hung_us.chunk_delay = 60  # sends 16 KiB, then nothing for a minute
    started = time.monotonic()
    row = _finish(_start(mirrors))
    assert time.monotonic() - started < 6, "the hung mirror held the start"
    assert row["mirrors"][-1]["host"] == hung_us.host


def test_when_every_probe_fails_the_download_goes_in_kiwix_order(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    for m in mirrors.mirrors:
        m.fail_first = 1  # the probe is refused; the download is served
    nl.chunk_delay = fr.chunk_delay = SLOW
    row = _finish(_start(mirrors))
    assert _active_host(row) == [us.host]
    assert [r["host"] for r in row["mirrors"]] == [us.host, nl.host, fr.host]


_PROBE = f"bytes=0-{PIECE - 1}"


def _probes(mirrors):
    return [r for m in mirrors.mirrors for r in m.requests if r == _PROBE]


def test_a_file_under_the_size_threshold_is_not_probed(download_mirrors, monkeypatch):
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", len(mirrors.body) + 1)
    _finish(_start(mirrors))
    assert _probes(mirrors) == []


def test_a_large_file_started_without_a_size_is_probed_by_its_meta4_size(
    download_mirrors,
):
    # The catalog's Download button and every update send no size; the
    # .meta4 says how big the file is.
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    dl_id, err = lib._start_download(mirrors.meta4_url)
    assert err is None, err
    _finish(dl_id)
    assert all(_PROBE in m.requests for m in mirrors.mirrors)


def test_a_file_of_unknown_size_is_not_probed(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    mirrors.set_meta4(with_size=False)
    dl_id, err = lib._start_download(mirrors.meta4_url)
    assert err is None, err
    _finish(dl_id)
    assert _probes(mirrors) == []


def test_a_large_file_is_probed_on_every_download_mirror(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    _finish(_start(mirrors))
    assert all(_PROBE in m.requests for m in mirrors.mirrors)


def test_a_mirror_that_errors_hands_over_to_the_next_ranked_one_mid_file(
    download_mirrors,
):
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    us.chunk_delay = 10 * SLOW  # ranked last, far behind: no jitter swaps it
    nl.chunk_delay = SLOW  # ranked second
    fr.drop_after = 3 * PIECE  # ranked first, then cuts off part-way
    row = _finish(_start(mirrors))
    resumed = [r for r in nl.requests if r and r != _PROBE]
    assert resumed and resumed[0].startswith("bytes=") and resumed[0] != "bytes=0-"
    states = {r["host"]: r["state"] for r in row["mirrors"]}
    assert states[fr.host] == "failed"
    assert row["mirrors"][-1]["host"] == fr.host
    _assert_file_whole(mirrors)


def test_nothing_is_probed_once_zimi_is_offline(download_mirrors, monkeypatch):
    # A refused start probes nothing anyway; the case that matters is going
    # offline after the download has begun and before its probe.
    real_fetch = lib._fetch_mirrors

    def fetch_then_go_offline(url):
        read = real_fetch(url)
        monkeypatch.setenv("ZIMI_OFFLINE", "1")
        return read

    monkeypatch.setattr(lib, "_fetch_mirrors", fetch_then_go_offline)
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    dl_id = _start(mirrors)
    assert wait_for(lambda: download_status(dl_id)["done"], timeout=30)
    assert _probes(mirrors) == []


def test_a_bittorrent_attempt_that_falls_back_to_http_is_ranked_too(
    download_mirrors, monkeypatch
):
    from zimi import p2p

    attempts = []

    def bt_falls_back(*a, **k):
        attempts.append(1)
        return "fallback"

    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    # After the fixture, which turns BitTorrent off: an engine exists, finds
    # a torrent, and gives up on it.
    monkeypatch.setattr(p2p, "get_backend", lambda *a, **k: object())
    monkeypatch.setattr(lib, "_resolve_torrent_url", lambda url: "https://t/x.torrent")
    monkeypatch.setattr(lib, "_try_bt_download", bt_falls_back)
    slow_us, slow_nl, fast_fr = mirrors.mirrors
    slow_us.chunk_delay = slow_nl.chunk_delay = SLOW
    row = _finish(_start(mirrors))
    assert attempts, "the BitTorrent attempt never ran"
    assert _active_host(row) == [fast_fr.host]


def test_the_status_says_probing_while_the_probe_runs(download_mirrors, monkeypatch):
    monkeypatch.setattr(mirrorrank, "PROBE_CAP_SECONDS", 2.0)
    mirrors = download_mirrors(countries=("us", "nl"))
    for m in mirrors.mirrors:
        m.chunk_delay = 1.0  # each probe outlasts the cap
    dl_id = _start(mirrors)
    assert wait_for(lambda: download_status(dl_id)["probing"], timeout=5), (
        "the status never said it was probing"
    )
    for m in mirrors.mirrors:
        m.chunk_delay = 0
    row = _finish(dl_id)
    assert row["probing"] is False
    assert download_status(dl_id)["probing"] is False


def test_a_file_exactly_at_the_size_threshold_is_probed(download_mirrors, monkeypatch):
    mirrors = download_mirrors(countries=("us", "nl"))
    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", len(mirrors.body))
    _finish(_start(mirrors))
    assert all(_PROBE in m.requests for m in mirrors.mirrors)


def test_a_mirror_that_cuts_its_probe_short_is_not_ranked_on_it(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, cut_fr = mirrors.mirrors
    us.chunk_delay = nl.chunk_delay = SLOW
    cut_fr.drop_after = PIECE // 2  # the fastest answer, but only half a probe
    _finish(_start(mirrors))
    assert [r for r in cut_fr.requests if r != _PROBE] == [], (
        "the download was sent to a mirror whose probe never finished"
    )


def test_cancelling_during_the_probe_ends_it_at_once(download_mirrors, monkeypatch):
    import time

    monkeypatch.setattr(mirrorrank, "PROBE_CAP_SECONDS", 30.0)
    mirrors = download_mirrors(countries=("us", "nl"))
    for m in mirrors.mirrors:
        m.chunk_delay = 5.0  # the probe would run the full cap
    dl_id = _start(mirrors)
    assert wait_for(lambda: download_status(dl_id)["probing"], timeout=5)
    cancelled_at = time.monotonic()
    lib._cancel_download(dl_id)
    assert wait_for(lambda: download_status(dl_id)["done"], timeout=10), "never ended"
    assert time.monotonic() - cancelled_at < 2, "the probe ran on after Cancel"
    assert download_status(dl_id)["error"] == "Cancelled"


def test_on_a_link_too_slow_to_finish_any_probe_the_fastest_still_wins(
    download_mirrors, monkeypatch
):
    # Seven mirrors × 4 MiB in 10 s needs about 23 Mbps; on a slower link
    # every probe is still receiving at the cap. Its rate so far ranks it.
    monkeypatch.setattr(mirrorrank, "PROBE_CAP_SECONDS", 1.0)
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    # A chunk now and one every delay: by the 1 s cap fr has sent 3 of the
    # probe's 4 chunks, nl 2 and us 1, and none has finished.
    us.chunk_delay, nl.chunk_delay, fr.chunk_delay = 2.0, 0.55, 0.35
    dl_id = _start(mirrors)
    assert wait_for(lambda: download_status(dl_id)["probing"], timeout=5)
    assert wait_for(lambda: not download_status(dl_id)["probing"], timeout=5)
    for m in mirrors.mirrors:
        m.chunk_delay = 0  # the probe is over; let the download run
    row = _finish(dl_id)
    assert [r["host"] for r in row["mirrors"]] == [fr.host, nl.host, us.host]


def test_a_probe_that_breaks_never_fails_the_download_or_loses_its_bytes(
    download_mirrors, monkeypatch
):
    import zimi.server as srv

    def broken(*a, **k):
        raise StopIteration  # the shape the wait-loop race once raised

    monkeypatch.setattr(mirrorrank, "rank", broken)
    mirrors = download_mirrors(countries=("us", "nl"))
    partial = os.path.join(srv.ZIM_DIR, mirrors.filename + ".tmp")
    with open(partial, "wb") as f:
        f.write(mirrors.body[: 2 * PIECE])  # a download resuming after a restart
    _finish(_start(mirrors))
    _assert_file_whole(mirrors)
    us = mirrors.mirrors[0]
    assert f"bytes={2 * PIECE}-" in us.requests, "the partial was not resumed"


def test_a_meta4_without_pieces_is_probed_with_the_default_probe_size(
    download_mirrors, monkeypatch
):
    monkeypatch.setattr(mirrorrank, "DEFAULT_PROBE_BYTES", 32 * 1024)
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    mirrors.set_meta4(with_pieces=False)
    slow_us, slow_nl, fast_fr = mirrors.mirrors
    slow_us.chunk_delay = slow_nl.chunk_delay = SLOW
    row = _finish(_start(mirrors))
    assert all("bytes=0-32767" in m.requests for m in mirrors.mirrors)
    assert _active_host(row) == [fast_fr.host]


def test_pausing_during_the_probe_ends_it_and_resume_probes_again(
    download_mirrors, monkeypatch
):
    import time

    monkeypatch.setattr(mirrorrank, "PROBE_CAP_SECONDS", 30.0)
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    for m in mirrors.mirrors:
        m.chunk_delay = 5.0
    dl_id = _start(mirrors)
    assert wait_for(lambda: download_status(dl_id)["probing"], timeout=5)
    paused_at = time.monotonic()
    assert manage_post("/manage/pause", id=dl_id)["status"] == "paused"
    assert wait_for(lambda: not download_status(dl_id)["probing"], timeout=10)
    assert time.monotonic() - paused_at < 3, "the probe ran on after Pause"
    # Paused, nothing is fetched: neither the download nor another probe.
    asked = [len(m.requests) for m in mirrors.mirrors]
    time.sleep(1.5)
    assert [len(m.requests) for m in mirrors.mirrors] == asked, "fetched while paused"
    # The cut-short probe told nothing; Resume measures again, and nl is
    # now the fast one.
    us.chunk_delay, nl.chunk_delay = SLOW, 0
    assert manage_post("/manage/resume", id=dl_id)["status"] == "resumed"
    row = _finish(dl_id)
    assert [m.requests.count(_PROBE) for m in mirrors.mirrors] == [2, 2]
    assert _active_host(row) == [nl.host]


def test_a_probe_already_stopped_sends_nothing(download_mirrors):
    import time

    mirrors = download_mirrors(countries=("us", "nl"))
    urls = [m.url for m in mirrors.mirrors]
    got = mirrorrank.rank(urls, PIECE, bytes_left=10**12, stop=lambda: True)
    assert got == urls
    time.sleep(1.0)  # time for any request already on its way to land
    assert [m.requests for m in mirrors.mirrors] == [[], []]


def test_a_download_with_one_download_mirror_is_not_probed(download_mirrors):
    mirrors = download_mirrors(countries=("us",))
    _finish(_start(mirrors))
    assert _probes(mirrors) == []


@pytest.mark.parametrize("abruptly", [False, True])
def test_a_mirror_that_dropped_a_paused_download_carries_on_after_resume(
    download_mirrors, monkeypatch, abruptly
):
    # A paused download leaves its connection idle; a mirror may drop it.
    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 10**12)  # no probe
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.chunk_delay = 0.3
    dl_id = _start(mirrors)
    _pause_mid_file(mirrors, dl_id, 0.5, hang_up=True, abruptly=abruptly)
    row = _finish(dl_id)
    assert nl.requests == [], "the paused download left a mirror that was fine"
    assert len(us.requests) == 2 and us.requests[1].startswith("bytes="), us.requests
    assert _active_host(row) == [us.host]
    _assert_file_whole(mirrors)


def test_a_failed_mirror_is_tried_again_after_the_rest(download_mirrors, monkeypatch):
    # "failed" = errored this download, still retried after the rest.
    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 10**12)  # no probe
    mirrors = download_mirrors(countries=("us", "nl"))
    for m in mirrors.mirrors:
        m.fail_first = 1  # a passing hiccup on each download mirror
    mirrors.origin.fail_status = 503  # and the direct URL is down
    row = _finish(_start(mirrors))
    us, nl = mirrors.mirrors
    assert len(us.requests) == 2, "us was not tried again after the rest"
    assert _active_host(row) == [us.host]


def test_a_download_without_a_meta4_is_not_tried_again(download_mirrors):
    # Peer pulls and direct URLs keep their behaviour: one try, then fail.
    mirrors = download_mirrors(countries=("us",))
    mirrors.origin.fail_status = 503
    dl_id, err = lib._start_download(mirrors.origin.url)
    assert err is None, err
    assert wait_for(lambda: download_status(dl_id)["done"], timeout=30)
    assert len(mirrors.origin.requests) == 1
    assert "tries" not in download_status(dl_id)["error"]  # its error as before


def test_a_resumed_download_with_little_left_is_not_probed(download_mirrors, monkeypatch):
    import zimi.server as srv

    mirrors = download_mirrors(countries=("us", "nl"))
    have = len(mirrors.body) - 2 * PIECE  # all but two pieces already on disk
    with open(os.path.join(srv.ZIM_DIR, mirrors.filename + ".tmp"), "wb") as f:
        f.write(mirrors.body[:have])
    # The file is over the threshold; what is left of it is not.
    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 3 * PIECE)
    _finish(_start(mirrors))
    assert _probes(mirrors) == []


def _ranked_after_probe(dl_id):
    assert wait_for(lambda: download_status(dl_id)["probing"], timeout=5)
    assert wait_for(lambda: not download_status(dl_id)["probing"], timeout=10)
    return [r["host"] for r in download_status(dl_id)["mirrors"]]


def test_a_mirror_gone_silent_is_ranked_by_what_it_sent(download_mirrors, monkeypatch):
    monkeypatch.setattr(mirrorrank, "PROBE_CAP_SECONDS", 1.0)
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.stall_after = 16 * 1024  # both still connected at the cap, silent;
    nl.stall_after = 48 * 1024  # nl sent three times as much first
    ranked = _ranked_after_probe(_start(mirrors))
    for m in mirrors.mirrors:
        m.stall_after = None
    assert ranked == [nl.host, us.host]


def test_a_mirror_that_ended_its_reply_early_ranks_below_one_still_sending(
    download_mirrors, monkeypatch
):
    monkeypatch.setattr(mirrorrank, "PROBE_CAP_SECONDS", 1.0)
    mirrors = download_mirrors(countries=("fr", "us"))
    cut_fr, us = mirrors.mirrors
    cut_fr.drop_after = 48 * 1024  # more bytes, but the reply ended short
    us.stall_after = 16 * 1024  # fewer bytes, still sending
    dl_id = _start(mirrors)
    _ranked_after_probe(dl_id)
    for m in mirrors.mirrors:
        m.stall_after = m.drop_after = None
    _finish(dl_id)
    assert [r for r in cut_fr.requests if r != _PROBE] == [], (
        "the download went first to the mirror whose reply ended early"
    )


def test_failed_mirrors_get_exactly_one_more_try(download_mirrors, monkeypatch):
    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 10**12)  # no probe
    mirrors = download_mirrors(countries=("us", "nl"))
    for m in [mirrors.origin, *mirrors.mirrors]:
        m.fail_status = 503  # down for good
    dl_id = _start(mirrors)
    assert wait_for(lambda: download_status(dl_id)["done"], timeout=30), "it kept trying"
    assert download_status(dl_id)["error"]
    assert [len(m.requests) for m in mirrors.mirrors] == [2, 2]
    assert len(mirrors.origin.requests) == 1
    # Every try counts: two mirrors twice each, and the direct URL once.
    assert "after 5 tries" in download_status(dl_id)["error"]


def test_the_retry_waits_a_moment_first(download_mirrors, monkeypatch):
    import time

    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 10**12)  # no probe
    monkeypatch.setattr(lib, "MIRROR_RETRY_WAIT_SECONDS", 1.5)
    mirrors = download_mirrors(countries=("us",))
    us = mirrors.mirrors[0]
    us.fail_first = 1  # a passing hiccup
    mirrors.origin.fail_status = 503
    started = time.monotonic()
    _finish(_start(mirrors))
    assert time.monotonic() - started >= 1.5, "tried again at once"
    assert len(us.requests) == 2


def test_cancelling_during_the_wait_before_the_retry_ends_it_at_once(
    download_mirrors, monkeypatch
):
    import time

    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 10**12)  # no probe
    monkeypatch.setattr(lib, "MIRROR_RETRY_WAIT_SECONDS", 30.0)
    mirrors = download_mirrors(countries=("us",))
    for m in [mirrors.origin, *mirrors.mirrors]:
        m.fail_status = 503
    dl_id = _start(mirrors)
    # The direct URL is tried last in the first pass; then the wait.
    assert wait_for(lambda: len(mirrors.origin.requests) == 1, timeout=10)
    time.sleep(0.3)
    cancelled_at = time.monotonic()
    manage_post("/manage/cancel", id=dl_id)
    assert wait_for(lambda: download_status(dl_id)["done"], timeout=10)
    assert time.monotonic() - cancelled_at < 3, "the wait ran on after Cancel"
    assert len(mirrors.mirrors[0].requests) == 1


READ = lib.DOWNLOAD_READ_BYTES  # what the download asks of the connection at a time


def _pause_between_reads(mirror, dl_id):
    """Pause a download while its read loop is holding, not mid-read.

    The mirror stops at a read boundary past what it has sent; Pause comes
    while the next read waits; one more read is let through, so that read
    lands and the loop meets the pause. The mirror is then silent until the
    test changes `stall_after`. For a download whose reply started at byte 0,
    with a quick `chunk_delay`.
    """
    stop = (mirror.sent // READ + 2) * READ
    mirror.stall_after = stop
    assert wait_for(lambda: download_status(dl_id)["downloaded_bytes"] == stop)
    _HOLDING.discard(dl_id)
    manage_post("/manage/pause", id=dl_id)
    mirror.stall_after = stop + READ
    assert wait_for(
        lambda: dl_id in _HOLDING and download_status(dl_id)["downloaded_bytes"] == stop + READ
    ), "the read loop did not take the one read and come to the pause"


def _drop_while_paused(mirror, dl_id, dropped, monkeypatch):
    """The paused connection is lost, then Resume: `closed`, the mirror drops
    it; `silent`, it stays open but sends nothing, so the read after Resume
    times out. Either way the mirror is asked again and then sends freely."""
    if dropped == "closed":
        mirror.hang_up = True
        assert wait_for(lambda: not mirror.hang_up, timeout=5)
        mirror.stall_after = None
        manage_post("/manage/resume", id=dl_id)
    else:
        monkeypatch.setattr(lib, "PAUSED_READ_TIMEOUT_SECONDS", 1.0)
        asked = len(mirror.requests)
        manage_post("/manage/resume", id=dl_id)
        assert wait_for(lambda: len(mirror.requests) == asked + 1, timeout=6)
        mirror.stall_after = None


def _pause_and_read_on(mirror, dl_id, chunks):
    """Pause between reads, resume, and wait until `chunks` more have arrived."""
    _pause_between_reads(mirror, dl_id)
    at_resume = download_status(dl_id)["downloaded_bytes"]
    mirror.stall_after = None
    manage_post("/manage/resume", id=dl_id)
    assert wait_for(
        lambda: download_status(dl_id)["downloaded_bytes"] >= at_resume + chunks * CHUNK,
        timeout=15,
    )


def _pause_mid_file(mirrors, dl_id, seconds, hang_up=False, abruptly=False):
    """Pause once bytes are flowing, for `seconds`; the first mirror may hang up meanwhile."""
    import time

    us = mirrors.mirrors[0]
    assert wait_for(lambda: download_status(dl_id)["downloaded_bytes"] > 0, timeout=10)
    manage_post("/manage/pause", id=dl_id)
    time.sleep(0.5)  # the read in flight lands; the download sits paused
    us.hang_up, us.hang_up_abruptly = hang_up, abruptly
    time.sleep(seconds)  # the mirror notices at its next write, and hangs up
    us.hang_up = us.hang_up_abruptly = False
    us.chunk_delay = 0
    manage_post("/manage/resume", id=dl_id)


def test_a_long_pause_on_a_connection_still_open_reads_on(download_mirrors, monkeypatch):
    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 10**12)  # no probe
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.chunk_delay = 0.3
    dl_id = _start(mirrors)
    _pause_mid_file(mirrors, dl_id, 6.0)
    row = _finish(dl_id)
    assert len(us.requests) == 1, "asked again though the connection was fine"
    assert nl.requests == [] and _active_host(row) == [us.host]


@pytest.mark.parametrize("abruptly", [False, True])
def test_a_mirror_that_cannot_resume_is_not_asked_again_after_a_pause(
    download_mirrors, monkeypatch, abruptly
):
    # Asked for the rest, it would send the whole file and the partial
    # would be thrown away; the next mirror takes over from the partial.
    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 10**12)  # no probe
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.no_range = True
    us.advertise_ranges = False
    us.chunk_delay = 0.3
    dl_id = _start(mirrors)
    _pause_mid_file(mirrors, dl_id, 6.0, hang_up=True, abruptly=abruptly)
    _finish(dl_id)
    assert len(us.requests) == 1, us.requests
    assert nl.requests and nl.requests[0].startswith("bytes=") and nl.requests[0] != "bytes=0-"
    _assert_file_whole(mirrors)


def test_a_probe_stopped_by_pause_stays_stopped_after_resume(download_mirrors, monkeypatch):
    # A probe still waiting on its mirror when Pause ends the run lets go of
    # it once the mirror speaks again, even if Resume has come meanwhile.
    import threading
    import time

    monkeypatch.setattr(mirrorrank, "PROBE_CAP_SECONDS", 30.0)
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.stall_after = CHUNK  # its probe gets one chunk, then waits mid-read
    urls = [m.url for m in mirrors.mirrors]
    paused = {"on": False}
    t = threading.Thread(
        target=mirrorrank.rank,
        args=(urls, 16 * CHUNK),
        kwargs={"bytes_left": 10**12, "stop": lambda: paused["on"]},
    )
    t.start()
    assert wait_for(lambda: us.requests and nl.requests, timeout=5)
    time.sleep(0.5)  # us's probe is waiting on the silent mirror
    paused["on"] = True  # Pause: the run ends
    t.join(5)
    assert not t.is_alive()
    paused["on"] = False  # Resume: a new run would start; this one is over
    us.chunk_delay = 0.2
    us.stall_after = None  # the mirror speaks again
    assert wait_for(lambda: us.abandoned == 1, timeout=6), "the stopped probe read on"


def test_pausing_during_the_wait_before_the_retry_holds_the_retry(
    download_mirrors, monkeypatch
):
    import time

    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 10**12)  # no probe
    monkeypatch.setattr(lib, "MIRROR_RETRY_WAIT_SECONDS", 1.0)
    mirrors = download_mirrors(countries=("us",))
    us = mirrors.mirrors[0]
    us.fail_first = 1
    mirrors.origin.fail_status = 503
    dl_id = _start(mirrors)
    assert wait_for(lambda: len(mirrors.origin.requests) == 1, timeout=10)
    manage_post("/manage/pause", id=dl_id)
    time.sleep(2.5)  # past the wait
    assert len(us.requests) == 1, "tried again while paused"
    manage_post("/manage/resume", id=dl_id)
    _finish(dl_id)
    assert len(us.requests) == 2


def test_cancelling_while_the_last_try_fails_says_cancelled(download_mirrors, monkeypatch):
    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 10**12)  # no probe
    monkeypatch.setattr(lib, "MIRROR_RETRY_WAIT_SECONDS", 0.0)
    mirrors = download_mirrors(countries=("us",))
    us = mirrors.mirrors[0]
    us.fail_status = 503
    us.fail_delay = 1.0  # each refusal takes a second to come
    mirrors.origin.fail_status = 503
    dl_id = _start(mirrors)
    assert wait_for(lambda: len(us.requests) == 2, timeout=10)  # the last try
    manage_post("/manage/cancel", id=dl_id)
    assert wait_for(lambda: download_status(dl_id)["done"], timeout=10)
    assert download_status(dl_id)["error"] == "Cancelled"


def test_a_connection_that_went_silent_during_a_pause_is_asked_again_soon_after_resume(
    download_mirrors, monkeypatch
):
    # A NAT timeout or a laptop's sleep can kill an idle connection with no
    # reset ever arriving: the mirror is simply silent from then on.
    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 10**12)  # no probe
    monkeypatch.setattr(lib, "PAUSED_READ_TIMEOUT_SECONDS", 1.0)
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.chunk_delay = 0.05
    dl_id = _start(mirrors)
    _pause_between_reads(us, dl_id)  # from here on the connection says nothing
    manage_post("/manage/resume", id=dl_id)
    assert wait_for(lambda: len(us.requests) == 2, timeout=6), "sat on the silent connection"
    assert us.requests[1].startswith("bytes=") and us.requests[1] != "bytes=0-"
    us.stall_after = None
    us.chunk_delay = 0
    row = _finish(dl_id)
    assert nl.requests == [] and _active_host(row) == [us.host]
    _assert_file_whole(mirrors)


def test_an_error_long_after_a_pause_moves_to_the_next_mirror(download_mirrors, monkeypatch):
    # Only a connection a pause may have killed is asked again; once it has
    # carried on for a while, an error is the mirror's own.
    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 10**12)  # no probe
    monkeypatch.setattr(lib, "PAUSE_SURVIVED_BYTES", 2 * CHUNK)
    monkeypatch.setattr(lib, "PAUSE_SURVIVED_BUFFERS", 0)
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.chunk_delay = 0.05
    dl_id = _start(mirrors)
    _pause_and_read_on(us, dl_id, 6)
    us.hang_up = True  # long after the pause, the mirror drops the download
    _finish(dl_id)
    assert len(us.requests) == 1, us.requests
    assert nl.requests and nl.requests[0].startswith("bytes=") and nl.requests[0] != "bytes=0-"
    _assert_file_whole(mirrors)


def test_a_slow_mirror_that_lived_through_a_pause_gets_the_usual_patience(
    download_mirrors, monkeypatch
):
    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 10**12)  # no probe
    monkeypatch.setattr(lib, "PAUSED_READ_TIMEOUT_SECONDS", 0.5)
    monkeypatch.setattr(lib, "PAUSE_SURVIVED_BYTES", 2 * CHUNK)
    monkeypatch.setattr(lib, "PAUSE_SURVIVED_BUFFERS", 0)
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.chunk_delay = 0.05
    dl_id = _start(mirrors)
    _pause_and_read_on(us, dl_id, 6)
    total = len(mirrors.body)
    assert wait_for(
        lambda: download_status(dl_id)["downloaded_bytes"] >= total - 4 * CHUNK, timeout=15
    )
    us.chunk_delay = 1.0  # slower than the after-pause patience, still sending
    row = _finish(dl_id)
    assert len(us.requests) == 1 and nl.requests == [], (us.requests, nl.requests)
    assert _active_host(row) == [us.host]


def test_each_pause_starts_the_count_again(download_mirrors, monkeypatch):
    # What arrived after an earlier pause proves nothing about a connection
    # the latest pause left idle, even while that earlier count still runs.
    from download_mirrors_fixture import fake_zim

    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 10**12)  # no probe
    monkeypatch.setattr(lib, "PAUSE_SURVIVED_BYTES", 40 * CHUNK)
    monkeypatch.setattr(lib, "PAUSE_SURVIVED_BUFFERS", 0)
    mirrors = download_mirrors(countries=("us", "nl"), body=fake_zim(n_pieces=24))
    us, nl = mirrors.mirrors
    us.chunk_delay = 0.05
    dl_id = _start(mirrors)
    # The second pause lands with the first count still short of 40 chunks
    # (8 read on, and at most three reads while the helper finds a boundary).
    _pause_and_read_on(us, dl_id, 8)
    _pause_and_read_on(us, dl_id, 30)  # short of 40 since this pause; past it counting both
    us.stall_after = us.sent  # hold still, so the count stops where it is
    us.hang_up = True
    _finish(dl_id)
    assert nl.requests == [], "the drop after the latest pause counted as the mirror's"
    assert len(us.requests) == 2 and us.requests[1].startswith("bytes="), us.requests


def _partial_on_disk(mirrors, pieces=2):
    import zimi.server as srv

    with open(os.path.join(srv.ZIM_DIR, mirrors.filename + ".tmp"), "wb") as f:
        f.write(mirrors.body[: pieces * PIECE])


def test_a_mirror_that_resumed_the_partial_is_asked_again_after_a_pause_without_saying_it_can(
    download_mirrors, monkeypatch
):
    # It answered the Range with 206: that shows it resumes, header or not.
    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 10**12)  # no probe
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.advertise_ranges = False
    us.chunk_delay = 0.3
    _partial_on_disk(mirrors)
    dl_id = _start(mirrors)
    _pause_mid_file(mirrors, dl_id, 0.5, hang_up=True)
    _finish(dl_id)
    assert nl.requests == [], "the paused download left a mirror that resumes"
    assert len(us.requests) == 2 and us.requests[1].startswith("bytes="), us.requests
    _assert_file_whole(mirrors)


def test_a_mirror_that_ignored_the_range_is_not_asked_again_though_it_says_it_can(
    download_mirrors, monkeypatch
):
    # Asked for the rest, it sent the whole file: asking again after a pause
    # would throw the partial away, whatever its Accept-Ranges says.
    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 10**12)  # no probe
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.no_range = True  # advertise_ranges stays on
    us.chunk_delay = 0.3
    _partial_on_disk(mirrors)
    dl_id = _start(mirrors)
    _pause_mid_file(mirrors, dl_id, 0.5, hang_up=True)
    _finish(dl_id)
    assert len(us.requests) == 1, us.requests
    assert nl.requests and nl.requests[0].startswith("bytes=") and nl.requests[0] != "bytes=0-"
    _assert_file_whole(mirrors)


def test_a_pause_that_lands_after_the_probe_finished_does_not_probe_again(download_mirrors, monkeypatch):
    # The probe told us what it measured; a Pause after it doesn't undo that.
    # The real probe runs; the wrapper only lands the Pause the moment it
    # returns, a window too narrow to hit from outside.
    import time

    mirrors = download_mirrors(countries=("us", "nl"))
    real_rank = mirrorrank.rank
    started, returned = [], []

    def rank_then_pause(*a, **k):
        ranked = real_rank(*a, **k)
        if not returned:  # only the first probe; another must run unpaused
            assert wait_for(lambda: started, timeout=5)
            manage_post("/manage/pause", id=started[0])
            returned.append(True)
        return ranked

    monkeypatch.setattr(mirrorrank, "rank", rank_then_pause)
    dl_id = _start(mirrors)
    started.append(dl_id)
    assert wait_for(lambda: returned, timeout=10)
    time.sleep(0.5)  # the download has seen the probe's result, paused
    manage_post("/manage/resume", id=dl_id)
    _finish(dl_id)
    assert [m.requests.count(_PROBE) for m in mirrors.mirrors] == [1, 1]


def test_a_mirror_that_cannot_resume_keeps_the_usual_patience_after_a_pause(
    download_mirrors, monkeypatch
):
    # Nothing could ask it again for the rest, so a short wait only loses it.
    import time

    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 10**12)  # no probe
    monkeypatch.setattr(lib, "PAUSED_READ_TIMEOUT_SECONDS", 1.0)
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.no_range = True
    us.advertise_ranges = False
    us.chunk_delay = 0.05
    dl_id = _start(mirrors)
    _pause_between_reads(us, dl_id)
    us.chunk_delay = 2.0  # alive, but slower than the after-pause patience
    us.stall_after = None
    manage_post("/manage/resume", id=dl_id)
    time.sleep(3.0)
    us.chunk_delay = 0
    row = _finish(dl_id)
    assert len(us.requests) == 1 and nl.requests == [], (us.requests, nl.requests)
    assert _active_host(row) == [us.host]
    _assert_file_whole(mirrors)


@pytest.mark.parametrize("dropped", ["closed", "silent"])
def test_asked_again_after_a_pause_a_mirror_that_sends_the_whole_file_does_not_cost_the_partial(
    download_mirrors, monkeypatch, dropped
):
    # It said it takes Range requests and was never seen ignoring one, so it
    # is asked again; the whole file back is not the rest, and the next
    # download mirror goes on from the partial instead.
    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 10**12)  # no probe
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.no_range = True  # advertise_ranges stays on
    us.chunk_delay = 0.05
    dl_id = _start(mirrors)
    _pause_between_reads(us, dl_id)
    have = download_status(dl_id)["downloaded_bytes"]
    _drop_while_paused(us, dl_id, dropped, monkeypatch)
    _finish(dl_id)
    assert us.requests == [None, f"bytes={have}-"], us.requests
    assert nl.requests == [f"bytes={have}-"], "the partial was thrown away"
    _assert_file_whole(mirrors)


def test_bytes_already_buffered_at_resume_do_not_prove_the_connection_alive(
    download_mirrors, monkeypatch
):
    # During the pause the system kept taking bytes for the download; reading
    # them after Resume says nothing about whether the connection still lives.
    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 10**12)  # no probe
    monkeypatch.setattr(lib, "PAUSED_READ_TIMEOUT_SECONDS", 1.0)
    monkeypatch.setattr(lib, "PAUSE_SURVIVED_BYTES", 2 * CHUNK)  # less than one buffer holds
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.chunk_delay = 0.05
    dl_id = _start(mirrors)
    _pause_between_reads(us, dl_id)
    paused_at = us.sent
    us.stall_after = paused_at + 2 * READ  # sent while paused, then silent
    assert wait_for(lambda: us.sent == paused_at + 2 * READ, timeout=5)
    manage_post("/manage/resume", id=dl_id)
    assert wait_for(lambda: len(us.requests) == 2, timeout=6), "sat on the silent connection"
    us.stall_after = None
    us.chunk_delay = 0
    row = _finish(dl_id)
    assert nl.requests == [] and _active_host(row) == [us.host]
    _assert_file_whole(mirrors)


@pytest.mark.parametrize("dropped", ["closed", "silent"])
def test_a_download_with_one_source_that_sends_the_whole_file_after_a_pause_still_finishes(
    download_mirrors, monkeypatch, dropped
):
    # With no other download mirror to go on from the partial, starting the
    # file again is the only way to finish it.
    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 10**12)  # no probe
    mirrors = download_mirrors(countries=())
    only = mirrors.origin
    only.no_range = True  # advertise_ranges stays on
    only.chunk_delay = 0.05
    dl_id, err = lib._start_download(only.url, size_bytes=len(mirrors.body))
    assert err is None, err
    _pause_between_reads(only, dl_id)
    _drop_while_paused(only, dl_id, dropped, monkeypatch)
    _finish(dl_id)
    _assert_file_whole(mirrors)


@pytest.mark.parametrize("dropped", ["closed", "silent"])
def test_the_last_download_mirror_of_the_retry_round_that_sends_the_whole_file_after_a_pause_still_finishes(
    download_mirrors, monkeypatch, dropped
):
    # Every source has failed once, so the retry round is the download's last
    # chance: with nothing after this download mirror, starting the file again
    # is the way to finish it.
    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 10**12)  # no probe
    monkeypatch.setattr(lib, "MIRROR_RETRY_WAIT_SECONDS", 0.0)
    mirrors = download_mirrors(countries=("us",))
    (us,) = mirrors.mirrors
    us.fail_first = 1  # fails in the first round, serves in the retry round
    mirrors.origin.fail_status = 503  # the direct URL fails too
    us.no_range = True  # advertise_ranges stays on
    us.chunk_delay = 0.05
    dl_id = _start(mirrors)
    assert wait_for(lambda: len(us.requests) == 2), us.requests
    _pause_between_reads(us, dl_id)
    _drop_while_paused(us, dl_id, dropped, monkeypatch)
    _finish(dl_id)
    _assert_file_whole(mirrors)


def test_the_direct_url_that_sends_the_whole_file_after_a_pause_leaves_the_partial_to_the_retry_round(
    download_mirrors, monkeypatch
):
    # The direct URL is the last source of the first round, but a .meta4
    # download still has its retry round to go on from the partial.
    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 10**12)  # no probe
    monkeypatch.setattr(lib, "MIRROR_RETRY_WAIT_SECONDS", 0.0)
    mirrors = download_mirrors(countries=("us",))
    (us,) = mirrors.mirrors
    direct = mirrors.origin
    us.fail_first = 1  # fails in the first round, serves in the retry round
    direct.no_range = True  # advertise_ranges stays on
    direct.chunk_delay = 0.05
    dl_id = _start(mirrors)
    assert wait_for(lambda: len(direct.requests) == 1), direct.requests
    _pause_between_reads(direct, dl_id)
    have = download_status(dl_id)["downloaded_bytes"]
    _drop_while_paused(direct, dl_id, "closed", monkeypatch)
    _finish(dl_id)
    assert direct.requests == [None, f"bytes={have}-"], direct.requests
    assert us.requests == [None, f"bytes={have}-"], "the partial was thrown away"
    _assert_file_whole(mirrors)


def test_in_the_retry_round_the_next_download_mirror_goes_on_from_the_partial(
    download_mirrors, monkeypatch
):
    # In the retry round a download mirror that sends the whole file after a
    # pause still has another after it, which goes on from the partial.
    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 10**12)  # no probe
    monkeypatch.setattr(lib, "MIRROR_RETRY_WAIT_SECONDS", 0.0)
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.fail_first = nl.fail_first = 1  # both fail in the first round
    mirrors.origin.fail_status = 503  # the direct URL fails too
    us.no_range = True  # advertise_ranges stays on
    us.chunk_delay = 0.05
    dl_id = _start(mirrors)
    assert wait_for(lambda: len(us.requests) == 2), "the retry round did not start with us"
    _pause_between_reads(us, dl_id)
    have = download_status(dl_id)["downloaded_bytes"]
    _drop_while_paused(us, dl_id, "closed", monkeypatch)
    _finish(dl_id)
    assert us.requests == [None, None, f"bytes={have}-"], us.requests
    assert nl.requests == [None, f"bytes={have}-"], "the partial was thrown away"
    _assert_file_whole(mirrors)
