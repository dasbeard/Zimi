"""Speed estimates: Zimi remembers how fast each download mirror served this
machine, from mirror probes and from running downloads, so a later download
probes only the download mirrors it knows nothing fresh about.

Driven end to end against fake download mirrors
(tests/download_mirrors_fixture.py): downloads are started the way the
catalog starts one, and the tests read what each download mirror was asked
for and the speeds the downloads status reports. Every fake download mirror
is on 127.0.0.1, so hosts are told apart by their port.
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
    manage_post,
    restart_paused_in_its_check,
    restart_with_partial,
    speed_estimates_file,
    wait_for,
)

SLOW = 0.05  # seconds between 16 KiB writes: about 320 KiB/s
_PROBE = f"bytes=0-{PIECE - 1}"


@pytest.fixture(autouse=True)
def _probe_every_file(monkeypatch):
    """The fake ZIMs are tiny; probe them as if they were large."""
    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 0)


def _start(mirrors):
    dl_id, err = lib._start_download(mirrors.meta4_url, size_bytes=len(mirrors.body))
    assert err is None, err
    return dl_id


def _finish(dl_id, timeout=30):
    assert wait_for(lambda: download_status(dl_id)["done"], timeout=timeout), "never finished"
    row = download_status(dl_id)
    assert row["error"] is None, row["error"]
    return row


def _download_again(mirrors):
    """Remove the finished file and forget what each download mirror was asked,
    then start the same download again."""
    import zimi.server as srv

    os.remove(os.path.join(srv.ZIM_DIR, mirrors.filename))
    for m in mirrors.mirrors:
        m.requests.clear()
    return _start(mirrors)


def _probed(mirrors):
    """The download mirrors that were sent a probe."""
    return [m for m in mirrors.mirrors if _PROBE in m.requests]


def _speeds(row):
    return {r["host"]: r["speed_bps"] for r in row["mirrors"]}


# ── starting a download ──


def test_a_second_download_soon_after_the_first_sends_no_probes(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    _finish(_start(mirrors))
    assert _probed(mirrors) == mirrors.mirrors
    _finish(_download_again(mirrors))
    assert _probed(mirrors) == [], "a download mirror with a fresh estimate was probed"


def test_only_the_download_mirrors_with_no_fresh_estimate_are_probed(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    nl.fail_first = 1  # refuses its first probe: no estimate
    _finish(_start(mirrors))
    _finish(_download_again(mirrors))
    assert _probed(mirrors) == [nl]


def test_a_small_file_starts_on_the_fastest_estimate_without_a_probe(download_mirrors, monkeypatch, tmp_path):
    import time

    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 10**12)  # every file is small
    mirrors = download_mirrors(countries=("us", "nl", "fr", "de"))
    us, nl, fr, de = mirrors.mirrors
    now = time.time()
    _restart_with(
        monkeypatch, tmp_path,
        speed_estimates_file({
            nl.host: (2e6, now),
            fr.host: (5e6, now - 3600),
            us.host: (9e6, now - 25 * 3600),  # stale: unknown
        }),
    )
    row = _finish(_start(mirrors))
    assert _probed(mirrors) == []
    assert active_hosts(row) == [fr.host]
    # By fresh estimate, then the rest in Kiwix's order.
    assert [r["host"] for r in row["mirrors"]] == [fr.host, nl.host, us.host, de.host]


# ── blending ──


@pytest.mark.parametrize("refused", [False, True], ids=["all answer", "one refuses"])
def test_a_probe_of_three_download_mirrors_at_once_moves_each_estimate_a_sixth_of_the_way(download_mirrors, refused):
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    before = _speeds(_finish(_start(mirrors)))  # fast on loopback: MB/s
    assert all(bps > 1024 * 1024 for bps in before.values()), before
    for m in mirrors.mirrors:
        m.chunk_delay = 0.3  # a 64 KiB piece takes at least 0.9 s: under 73 KB/s
    slow_most = PIECE / 0.9
    dl_id = _download_again(mirrors)
    assert wait_for(lambda: active_hosts(download_status(dl_id))), "never started"
    fr = mirrors.mirrors[2]
    if refused:
        fr.fail_first = 1  # refuses the probe: it still shared the line with the others
    answered = [m.host for m in mirrors.mirrors if not (refused and m is fr)]
    # "Fastest (test again)" probes every download mirror, fresh or not.
    assert lib._change_mirror(dl_id, "fastest") == ("moving", 200)
    assert wait_for(
        lambda: all(_speeds(download_status(dl_id))[h] < before[h] for h in answered), timeout=15
    ), "the probe never measured them again"
    # The rows show the probe's speeds; the saved estimates moved only so far.
    after = {m.host: mirrorrank.fresh_estimates([m.url])[m.url].bps for m in mirrors.mirrors}
    for host in answered:
        old = before[host]
        # Probed three at once, each shared the line: weight 0.5 / 3. Five
        # sixths of the old estimate, plus a sixth of a measurement under 73 KB/s.
        assert old * 5 / 6 <= after[host] <= old * 5 / 6 + slow_most / 6 + 1, (host, old, after[host])
    if refused:
        assert round(after[fr.host]) == before[fr.host]  # the rows round


def test_fastest_goes_by_its_own_probe_not_an_old_high_estimate(download_mirrors, monkeypatch, tmp_path):
    import time

    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    high = 50 * 1024 * 1024  # measured once, an hour ago; no longer true
    _restart_with(
        monkeypatch, tmp_path,
        speed_estimates_file({
            us.host: (high, time.time() - 3600),
            nl.host: (1e6, time.time() - 3600),
        }),
    )
    us.chunk_delay = SLOW  # a probe of us takes 0.2 s or more
    fr.chunk_delay = 0.1  # and of fr, 0.4 s or more
    dl_id = _start(mirrors)
    assert wait_for(lambda: active_hosts(download_status(dl_id)) == [us.host]), "not started on the estimate"
    assert lib._change_mirror(dl_id, "fastest") == ("moving", 200)
    # nl answers its probe far faster than us (loopback, no delay).
    assert wait_for(lambda: active_hosts(download_status(dl_id)) == [nl.host], timeout=10), (
        "Fastest stayed on the download mirror its own probe found slower"
    )
    row = download_status(dl_id)
    assert [r["host"] for r in row["mirrors"]] == [nl.host, us.host, fr.host]
    # The rows show what this probe measured, so they agree with the order:
    # us at its probe's speed (330 KB/s or so), not its old 50 MB/s.
    assert _speeds(row)[us.host] < 1024 * 1024, _speeds(row)
    assert _speeds(row)[nl.host] > _speeds(row)[us.host] > _speeds(row)[fr.host], _speeds(row)
    us_row = next(r for r in row["mirrors"] if r["host"] == us.host)
    assert time.time() - 60 < us_row["measured_at"] <= time.time(), us_row
    # The probe still blends into the saved estimates, a sixth of the way.
    saved = mirrorrank.fresh_estimates([us.url])[us.url].bps
    assert high * 5 / 6 <= saved < high, saved
    _finish(dl_id)
    # After 24 h, what the probe measured is as old as an estimate: not shown.
    later = time.time() + 24 * 3600 + 5
    monkeypatch.setattr(mirrorrank, "_now", lambda: later)
    assert all(r["speed_bps"] is None for r in download_status(dl_id)["mirrors"]), download_status(dl_id)


# ── freshness ──


def test_an_estimate_older_than_24_hours_counts_as_unknown_and_is_probed_again(
    download_mirrors, monkeypatch
):
    import time

    later = {"by": 0.0}
    base = time.time()
    monkeypatch.setattr(mirrorrank, "_now", lambda: base + later["by"])  # stands still till moved
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    assert all(bps > 1024 * 1024 for bps in _speeds(_finish(_start(mirrors))).values())
    later["by"] = 24 * 3600  # 24 h old exactly: not older than 24 h, so still fresh
    dl_id = _download_again(mirrors)
    _finish(dl_id)
    assert _probed(mirrors) == []
    later["by"] = 24 * 3600 + 5
    assert all(r["speed_bps"] is None for r in download_status(dl_id)["mirrors"]), "a stale estimate was shown"
    for m in mirrors.mirrors:
        m.chunk_delay = 0.1  # a piece takes at least 0.3 s: under 220 KB/s
    row = _finish(_download_again(mirrors))
    assert _probed(mirrors) == mirrors.mirrors
    # The new measurement is the estimate: nothing of the stale one is left.
    assert all(bps <= PIECE / 0.3 for bps in _speeds(row).values()), _speeds(row)


@pytest.mark.parametrize("ahead", [3600, 6 * 60])
def test_an_estimate_dated_in_the_future_counts_as_unknown(download_mirrors, monkeypatch, tmp_path, ahead):
    # A clock set back since it was measured, or a hand-edited file: no
    # telling how old it is, so it is not shown as "just now".
    import time

    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 10**12)  # no probe: the estimates decide
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    _restart_with(
        monkeypatch, tmp_path,
        speed_estimates_file({
            us.host: (9e6, time.time() + ahead),
            nl.host: (2e6, time.time() - 60),
        }),
    )
    row = _finish(_start(mirrors))
    assert active_hosts(row) == [nl.host]
    assert _speeds(row) == {nl.host: 2e6, us.host: None}


def test_an_estimate_a_little_ahead_of_the_clock_still_counts(download_mirrors, monkeypatch, tmp_path):
    # Clocks drift: a few minutes ahead is still fresh.
    import time

    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 10**12)
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    _restart_with(
        monkeypatch, tmp_path,
        speed_estimates_file({us.host: (9e6, time.time() + 4 * 60)}),
    )
    row = _finish(_start(mirrors))
    assert _speeds(row) == {us.host: 9e6, nl.host: None}


# ── the file ──


def _restart_with(monkeypatch, tmp_path, saved):
    """As if Zimi started again with `saved` (bytes, or None for no file) as
    its speed estimates file: a data directory it has not read yet."""
    import zimi.server as srv

    data = tmp_path / f"data-after-restart-{len(os.listdir(tmp_path))}"
    data.mkdir()
    if saved is not None:
        (data / "mirror_speeds.json").write_bytes(saved)
    monkeypatch.setattr(srv, "ZIMI_DATA_DIR", str(data))


def _saved_estimates():
    """The speed estimates file's bytes, once it has been written."""
    import zimi.server as srv

    path = os.path.join(srv.ZIMI_DATA_DIR, "mirror_speeds.json")
    return open(path, "rb").read() if os.path.exists(path) else None


def test_estimates_measured_before_the_data_directory_changes_are_saved_there_not_in_the_new_one(
    monkeypatch, tmp_path
):
    import json
    import time

    import zimi.server as srv

    monkeypatch.setattr(mirrorrank, "SAVE_DELAY_SECONDS", 0.3)
    before, after = tmp_path / "before", tmp_path / "after"
    before.mkdir()
    after.mkdir()
    monkeypatch.setattr(srv, "ZIMI_DATA_DIR", str(before))
    mirrorrank.record("https://mirror.example:8443/x.zim", 5e6)  # saved in a moment
    monkeypatch.setattr(srv, "ZIMI_DATA_DIR", str(after))
    mirrorrank.load_estimates()  # before that moment
    assert wait_for(lambda: (before / "mirror_speeds.json").exists(), timeout=3), "lost, not saved"
    saved = json.loads((before / "mirror_speeds.json").read_text(encoding="utf-8"))
    assert saved["estimates"]["mirror.example:8443"]["bps"] == 5e6
    time.sleep(3 * mirrorrank.SAVE_DELAY_SECONDS)  # past when it was due
    assert not (after / "mirror_speeds.json").exists(), (after / "mirror_speeds.json").read_text(encoding="utf-8")


def test_a_copy_taken_before_a_newer_one_was_written_is_never_written_over_it(monkeypatch, tmp_path):
    # The background saver takes its copy, then a measurement and a change
    # of data directory write a newer copy there before the saver gets to.
    import json
    import threading

    import zimi.server as srv

    saver_waiting, newer_written, saver_done = threading.Event(), threading.Event(), threading.Event()
    real = threading.Lock()

    class SaverGoesLast:
        """The write lock, held from the background saver until the newer copy is written."""

        def acquire(self, timeout=-1):
            if threading.current_thread().name == "mirror-speeds-save":
                saver_waiting.set()
                newer_written.wait(10)
            return real.acquire(timeout=timeout)

        def release(self):
            real.release()
            if threading.current_thread().name == "mirror-speeds-save":
                saver_done.set()

    monkeypatch.setattr(mirrorrank, "_write_lock", SaverGoesLast())
    monkeypatch.setattr(mirrorrank, "SAVE_DELAY_SECONDS", 0.05)
    before, after = tmp_path / "before", tmp_path / "after"
    before.mkdir()
    after.mkdir()
    monkeypatch.setattr(srv, "ZIMI_DATA_DIR", str(before))
    url = "https://mirror.example:8443/x.zim"
    mirrorrank.record(url, 1e6)
    assert saver_waiting.wait(5), "the saver never took its copy"
    mirrorrank.record(url, 3e6)  # 2e6 now
    monkeypatch.setattr(srv, "ZIMI_DATA_DIR", str(after))
    mirrorrank.load_estimates()  # writes the newer copy to before/
    newer_written.set()
    assert saver_done.wait(5), "the saver never finished"
    saved = json.loads((before / "mirror_speeds.json").read_text(encoding="utf-8"))
    assert saved["estimates"]["mirror.example:8443"]["bps"] == 2e6, "an older copy was written last"


def test_estimates_survive_a_restart(download_mirrors, monkeypatch, tmp_path):
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    before = _speeds(_finish(_start(mirrors)))
    saved = wait_for(_saved_estimates, timeout=10)
    assert saved, "the speed estimates were never written"
    _restart_with(monkeypatch, tmp_path, saved)
    dl_id = _download_again(mirrors)
    row = _finish(dl_id)
    assert _probed(mirrors) == [], "a download mirror with a saved fresh estimate was probed"
    assert _speeds(row) == before


def _for_each(mirrors, entry):
    """A speed estimates file giving each download mirror `entry`."""
    return speed_estimates_file({m.host: entry for m in mirrors.mirrors})


@pytest.mark.parametrize(
    "saved",
    [
        lambda mirrors: None,
        lambda mirrors: b"{not json",
        lambda mirrors: b"[1, 2, 3]",
        lambda mirrors: b'{"estimates": [1]}',
        lambda mirrors: _for_each(mirrors, "fast"),
        lambda mirrors: _for_each(mirrors, {"bps": "fast", "measured_at": __import__("time").time()}),
        lambda mirrors: _for_each(mirrors, {"bps": -5, "measured_at": __import__("time").time()}),
        lambda mirrors: _for_each(mirrors, {"bps": 5e6, "measured_at": "today"}),
        lambda mirrors: _for_each(mirrors, {"bps": float("inf"), "measured_at": __import__("time").time()}),
        lambda mirrors: _for_each(mirrors, {"bps": 5e6, "measured_at": float("inf")}),
        lambda mirrors: _for_each(mirrors, {"bps": "1e6", "measured_at": __import__("time").time()}),
        lambda mirrors: _for_each(mirrors, {"bps": True, "measured_at": __import__("time").time()}),
        lambda mirrors: _for_each(mirrors, {"bps": False, "measured_at": __import__("time").time()}),
        lambda mirrors: _for_each(mirrors, {"bps": 5e6, "measured_at": str(__import__("time").time())}),
        lambda mirrors: _for_each(mirrors, {"bps": 5e6, "measured_at": True}),
        lambda mirrors: _for_each(mirrors, {"bps": 5e6, "measured_at": False}),
    ],
    ids=[
        "missing", "corrupt", "a list", "bad estimates", "a bad entry", "a bad speed",
        "a negative speed", "a bad date", "an endless speed", "fresh forever",
        "a speed in a string", "a speed of true", "a speed of false",
        "a date in a string", "a date of true", "a date of false",
    ],
)
def test_a_missing_or_corrupt_file_counts_as_no_estimates(download_mirrors, monkeypatch, tmp_path, saved):
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    _restart_with(monkeypatch, tmp_path, saved(mirrors))
    row = _finish(_start(mirrors))
    assert _probed(mirrors) == mirrors.mirrors
    assert all(_speeds(row).values()), "the probe's results were not kept"


def test_a_deeply_nested_file_counts_as_no_estimates_and_fastest_still_probes(
    download_mirrors, monkeypatch, tmp_path
):
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    _restart_with(monkeypatch, tmp_path, b"[" * 200000 + b"]" * 200000)  # too deep for json
    us.chunk_delay = nl.chunk_delay = fr.chunk_delay = SLOW  # still running when Fastest is asked
    dl_id = _start(mirrors)
    assert wait_for(lambda: active_hosts(download_status(dl_id))), "never started"
    assert _probed(mirrors) == mirrors.mirrors
    for m in mirrors.mirrors:
        m.requests.clear()
    assert lib._change_mirror(dl_id, "fastest") == ("moving", 200)
    assert wait_for(lambda: _probed(mirrors) == mirrors.mirrors, timeout=10), "Fastest sent no probe"
    _finish(dl_id)


# ── running downloads ──


@pytest.fixture
def short_stints(monkeypatch):
    """A running download's measurement counts after 0.3 s of reading, not 10 s."""
    monkeypatch.setattr(lib, "STINT_MIN_SECONDS", 0.3)


def test_estimates_that_cannot_be_kept_never_fail_a_download_or_its_fastest(
    download_mirrors, short_stints, monkeypatch
):
    def no_saver_thread():
        raise RuntimeError("can't create new thread at interpreter shutdown")

    monkeypatch.setattr(mirrorrank, "_save_soon", no_saver_thread)  # every measurement fails to keep
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.chunk_delay = SLOW  # reads long enough for a measurement
    nl.chunk_delay = 0.3  # slower than us at the start
    dl_id = _start(mirrors)
    assert wait_for(lambda: active_hosts(download_status(dl_id)) == [us.host]), "never started on us"
    assert wait_for(lambda: download_status(dl_id)["downloaded_bytes"] >= 2 * PIECE), "never got going"
    nl.chunk_delay = 0  # and now faster
    for m in mirrors.mirrors:
        m.requests.clear()
    assert lib._change_mirror(dl_id, "fastest") == ("moving", 200)
    assert wait_for(lambda: active_hosts(download_status(dl_id)) == [nl.host], timeout=10), "Fastest stayed"
    assert _probed(mirrors) == mirrors.mirrors
    _finish(dl_id)


def test_a_running_download_updates_its_download_mirrors_estimate_leaving_out_paused_time(
    download_mirrors, short_stints
):
    import time

    mirrors = download_mirrors(countries=("us",))  # one download mirror: nothing to probe
    (us,) = mirrors.mirrors
    us.chunk_delay = SLOW  # at most 16 KiB per 0.05 s: about 330 KB/s
    dl_id = _start(mirrors)
    assert wait_for(lambda: download_status(dl_id)["downloaded_bytes"] >= 3 * PIECE), "never got going"
    manage_post("/manage/pause", id=dl_id)
    time.sleep(4)  # four times what the whole file takes
    manage_post("/manage/resume", id=dl_id)
    row = _finish(dl_id)
    assert _probed(mirrors) == []
    # Counting the pause, the file came at under 90 KB/s; counting what the
    # system took in during the pause as read at once, at far more than the
    # download mirror's 330 KB/s.
    assert _speeds(row)[us.host] and 150 * 1024 < _speeds(row)[us.host] < 330 * 1024, _speeds(row)


def test_what_arrived_during_a_pause_does_not_count_as_reading(download_mirrors, monkeypatch):
    # While a download is paused, its download mirror keeps sending until the
    # system's buffers are full; on Resume that arrives at once. The stint
    # after a pause starts once that much has been read again.
    import time

    from download_mirrors_fixture import fake_zim

    # Short enough that the read of the pause's bytes would count if it measured.
    monkeypatch.setattr(lib, "STINT_MIN_SECONDS", 0.3)
    # More than the download mirror can send in twice the pause, so more than
    # arrives meanwhile however much the system buffers; more than the rest
    # of the file, too: only what came before the pause measures.
    monkeypatch.setattr(lib, "PAUSE_SURVIVED_BYTES", 4 * 1024 * 1024)
    monkeypatch.setattr(lib, "PAUSE_SURVIVED_BUFFERS", 0)
    mirrors = download_mirrors(countries=("us",), body=fake_zim(n_pieces=24))  # 1.5 MiB
    (us,) = mirrors.mirrors
    us.chunk_delay = 0.04  # at most 16 KiB per 0.04 s: 400 KiB/s
    dl_id = _start(mirrors)
    assert wait_for(lambda: download_status(dl_id)["downloaded_bytes"] >= 640 * 1024), "never got going"
    manage_post("/manage/pause", id=dl_id)
    time.sleep(2)  # up to 800 KiB arrives meanwhile, as much as the system buffers
    manage_post("/manage/resume", id=dl_id)
    row = _finish(dl_id)
    # What came before the pause, at the download mirror's speed (a little
    # over 400 KiB/s where sleeps run short). Counted, the read of the
    # pause's bytes at once (640 KiB on macOS) with the 256 KiB or so left
    # after it puts the estimate well over 600 KiB/s.
    assert _speeds(row)[us.host] and 200 * 1024 < _speeds(row)[us.host] < 600 * 1024, _speeds(row)


@pytest.mark.parametrize("how", ["a .meta4 falling back to the direct URL", "no .meta4"])
def test_only_a_download_mirror_gets_a_speed_estimate(download_mirrors, short_stints, monkeypatch, how):
    monkeypatch.setattr(mirrorrank, "DEFAULT_PROBE_BYTES", PIECE)  # a piece, with no .meta4 to say
    mirrors = download_mirrors(countries=("us",))
    (us,) = mirrors.mirrors
    mirrors.origin.chunk_delay = SLOW  # it reads for 1.5 s or more: long enough to count
    if how == "no .meta4":
        dl_id, err = lib._start_download(mirrors.origin.url, size_bytes=len(mirrors.body))
        assert err is None, err
    else:
        us.fail_status = 503
        dl_id = _start(mirrors)
    _finish(dl_id)
    assert lib._active_downloads[dl_id].get("downloaded_bytes") == len(mirrors.body)
    assert mirrorrank.fresh_estimates([mirrors.origin.url, us.url]) == {}
    assert _saved_estimates() is None, _saved_estimates()


@pytest.mark.parametrize("how", ["a transfer error", "a mirror move"])
def test_a_connection_that_ends_part_way_measures_its_download_mirror_and_the_next_its_own(
    download_mirrors, short_stints, monkeypatch, tmp_path, how
):
    import time

    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    known = 10 * 1024 * 1024  # fresh for both: nothing is probed, and us goes first
    _restart_with(
        monkeypatch, tmp_path,
        speed_estimates_file({m.host: (known, time.time()) for m in (us, nl)}),
    )
    us.chunk_delay = nl.chunk_delay = SLOW  # each reads at about 330 KB/s
    dl_id = _start(mirrors)
    assert wait_for(lambda: active_hosts(download_status(dl_id)) == [us.host]), "not started on us"
    # A piece and more than 0.3 s of reading from us: enough to measure.
    assert wait_for(lambda: download_status(dl_id)["downloaded_bytes"] >= 3 * PIECE), "never got going"
    if how == "a transfer error":
        us.hang_up = us.hang_up_abruptly = True  # a reset part-way
    else:
        assert lib._change_mirror(dl_id, nl.url) == ("moving", 200)
    row = _finish(dl_id)
    assert active_hosts(row) == [nl.host], row["mirrors"]
    # Each blended in at half weight, from what each one read.
    for host in (us.host, nl.host):
        assert known * 0.5 <= _speeds(row)[host] <= known * 0.5 + 0.5 * 330 * 1024, (host, _speeds(row))


def test_two_concurrent_downloads_update_estimates_at_a_quarter_weight(
    download_mirrors, short_stints, monkeypatch, tmp_path
):
    import time

    first = download_mirrors(countries=("us",))
    second = download_mirrors(same_mirrors_as=first, filename="secondfile_2026-01.zim")
    (us,) = first.mirrors
    us.chunk_delay = SLOW  # each download reads at most about 330 KB/s
    known = 10 * 1024 * 1024
    _restart_with(
        monkeypatch, tmp_path,
        speed_estimates_file({us.host: (known, time.time())}),
    )
    a, b = _start(first), _start(second)
    _finish(a)
    row = _finish(b)
    assert _probed(first) == []
    # Each blended in at 0.5 / 2: the estimate keeps (3/4)² of the 10 MB/s it
    # had, plus the rest of measurements under 330 KB/s. At half weight it
    # would keep a quarter.
    kept = known * 0.75 * 0.75
    assert kept <= _speeds(row)[us.host] <= kept + 0.4375 * 330 * 1024, _speeds(row)


@pytest.fixture
def speed_cap(monkeypatch):
    """Set the download speed cap (KB/s) the way Manage does, and take it off after."""
    from zimi import p2p

    def cap(kb):
        monkeypatch.setattr(p2p, "get_download_limit_kb", lambda: kb)
        lib._rate_cache["ts"] = 0.0  # read the cap again now
        lib._download_throttle.reset()

    yield cap
    monkeypatch.undo()
    lib._rate_cache["ts"] = 0.0
    lib._rate_cache["bps"] = 0
    lib._download_throttle.reset()


def test_a_download_the_speed_cap_held_back_records_nothing(download_mirrors, short_stints, speed_cap):
    mirrors = download_mirrors(countries=("us",))
    (us,) = mirrors.mirrors
    us.chunk_delay = SLOW  # it reads for 1.5 s or more: long enough to count
    speed_cap(100)  # the cap holds it back for a second or more besides
    row = _finish(_start(mirrors))
    assert _speeds(row) == {us.host: None}, "the speed cap was taken for the download mirror's speed"


def test_a_download_the_speed_cap_held_back_a_little_counts_without_the_time_held(
    download_mirrors, short_stints, speed_cap, monkeypatch
):
    monkeypatch.setattr(lib, "STINT_MAX_CAPPED", 0.9)  # "a little" made larger, to hit it surely
    mirrors = download_mirrors(countries=("us",))
    (us,) = mirrors.mirrors
    us.chunk_delay = SLOW  # it reads at about 330 KB/s
    speed_cap(100)
    row = _finish(_start(mirrors))
    # The download mirror's speed, not the cap's.
    assert _speeds(row)[us.host] and _speeds(row)[us.host] > 150 * 1024, _speeds(row)


def test_a_long_download_updates_its_estimate_as_it_goes(download_mirrors, short_stints, monkeypatch):
    monkeypatch.setattr(lib, "STINT_MAX_SECONDS", 0.5)  # every 10 minutes, made shorter
    mirrors = download_mirrors(countries=("us",))
    (us,) = mirrors.mirrors
    us.chunk_delay = 0.1  # the file takes about 3 s
    dl_id = _start(mirrors)

    def measured_while_running():
        row = download_status(dl_id)
        return _speeds(row).get(us.host) if row["downloaded_bytes"] < len(mirrors.body) // 2 else None

    assert wait_for(measured_while_running, timeout=10), "nothing was measured until the end"


_QUIT_MID_DOWNLOAD = r"""
import os, ssl, sys, time
sys.path.insert(0, sys.argv[1])
from download_mirrors_fixture import FakeMirror, PIECE, fake_zim, make_cert, make_meta4
import zimi.library as lib
import zimi.server as srv
from zimi import p2p

work = sys.argv[2]
cert, key = make_cert(work)
srv.SSL_CTX = ssl.create_default_context(cafile=cert)
srv.ZIM_DIR, srv.ZIMI_DATA_DIR = os.path.join(work, "zims"), os.path.join(work, "data")
os.makedirs(srv.ZIM_DIR)
os.makedirs(srv.ZIMI_DATA_DIR)
lib._is_trusted_kiwix_url = lambda url: True
p2p.get_backend = lambda *a, **k: None
lib.STINT_MIN_SECONDS = 0.3
body = fake_zim()
origin = FakeMirror(cert, key, "quit_2026-01.zim", body, "")
us = FakeMirror(cert, key, "quit_2026-01.zim", body, "us")
us.chunk_delay = 0.2  # 80 KB/s: the file takes six seconds
origin.meta4 = make_meta4("quit_2026-01.zim", body, [us])
dl_id, err = lib._start_download(origin.url + ".meta4", size_bytes=len(body))
assert err is None, err
deadline = time.time() + 15
while lib._active_downloads[dl_id].get("downloaded_bytes", 0) < 2 * PIECE and time.time() < deadline:
    time.sleep(0.05)
assert not lib._active_downloads[dl_id].get("done")
pause = float(sys.argv[3])
if pause:
    with srv._download_lock:  # as the Pause button does
        lib._active_downloads[dl_id]["paused"] = True
    time.sleep(pause)
print(us.host, flush=True)
sys.exit(0)  # Quit, mid-download (or while paused)
"""


@pytest.mark.parametrize("pause", [0, 8], ids=["reading", "paused"])
def test_quitting_mid_download_keeps_what_the_running_download_measured(tmp_path, pause):
    # Quit while it reads, or while it is paused: the time paused is not reading.
    import json
    import subprocess

    tests = os.path.dirname(os.path.abspath(__file__))
    work = tmp_path / "quit"
    work.mkdir()
    done = subprocess.run(
        [sys.executable, "-c", _QUIT_MID_DOWNLOAD, tests, str(work), str(pause)],
        capture_output=True, text=True, timeout=60,
        env={**os.environ, "PYTHONPATH": os.pathsep.join([os.path.dirname(tests), os.environ.get("PYTHONPATH", "")])},
    )
    assert done.returncode == 0, done.stderr[-2000:]
    host = done.stdout.split()[-1]
    path = work / "data" / "mirror_speeds.json"
    assert path.exists(), "nothing was saved"
    bps = json.loads(path.read_text(encoding="utf-8"))["estimates"][host]["bps"]
    # 16 KiB per 0.2 s, the first with no wait: about 80 KB/s for what it
    # read. Counting 8 s paused, under 20 KB/s.
    assert 40 * 1024 < bps < 100 * 1024, bps


def test_the_desktop_apps_restart_keeps_what_the_running_download_measured(
    download_mirrors, short_stints, monkeypatch
):
    # Changing the library folder in the desktop app restarts it at once,
    # with no exit hooks: it saves first, as Quit does.
    import json

    from download_mirrors_fixture import fake_zim

    import zimi.server as srv
    from zimi import desktop

    mirrors = download_mirrors(countries=("us",), body=fake_zim(n_pieces=40))  # 2.5 MB
    (us,) = mirrors.mirrors
    us.chunk_delay = SLOW  # at most 16 KiB per 0.05 s: about 330 KB/s
    dl_id = _start(mirrors)
    assert wait_for(lambda: download_status(dl_id)["downloaded_bytes"] >= 3 * PIECE), "never got going"
    exits = []
    monkeypatch.setattr(os, "_exit", exits.append)
    desktop.DesktopAPI(None, {}).restart()
    assert exits == [42]
    path = os.path.join(srv.ZIMI_DATA_DIR, "mirror_speeds.json")
    assert os.path.exists(path), "nothing was saved"
    with open(path, encoding="utf-8") as f:
        bps = json.load(f)["estimates"][us.host]["bps"]
    assert 150 * 1024 < bps < 330 * 1024, bps
    # And how much of the partial passed its piece checks: the next start
    # need not check it all again.
    with open(lib._pending_downloads_path(), encoding="utf-8") as f:
        (pending,) = json.load(f)["pending"]
    assert (pending["verified_bytes"] or 0) >= 2 * PIECE, pending


def test_a_download_paused_across_a_restart_shows_the_saved_estimates(download_mirrors, monkeypatch, tmp_path):
    # The Change mirror menu of a download still paused after a restart,
    # before it has probed or fetched anything, shows what was measured before.
    import time

    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    _restart_with(
        monkeypatch, tmp_path,
        speed_estimates_file({us.host: (3e6, time.time() - 60)}),
    )
    dl_id = restart_paused_in_its_check(mirrors, mirrors.body[: 2 * PIECE])
    assert wait_for(lambda: _speeds(download_status(dl_id)).get(us.host), timeout=5), _speeds(download_status(dl_id))
    assert _speeds(download_status(dl_id)) == {us.host: 3e6, nl.host: None}
    assert us.requests == [] and nl.requests == []


def test_a_stint_shorter_than_a_piece_records_nothing(download_mirrors, short_stints, monkeypatch):
    monkeypatch.setattr(lib, "STINT_MAX_SECONDS", 0.6)
    mirrors = download_mirrors(countries=("us",))
    mirrors.set_meta4(piece=4 * PIECE)  # 256 KiB pieces
    (us,) = mirrors.mirrors
    us.chunk_delay = 0.1  # 64 KiB every 0.4 s: each stint gets 128 KiB, and the last no more
    row = _finish(_start(mirrors))
    assert _speeds(row) == {us.host: None}, "a stint of less than a piece was counted"


def test_a_paused_download_does_not_count_as_sharing_the_line(
    download_mirrors, short_stints, monkeypatch, tmp_path
):
    import time

    first = download_mirrors(countries=("us",))
    second = download_mirrors(same_mirrors_as=first, filename="secondfile_2026-01.zim")
    first.set_meta4(piece=8 * PIECE)  # one piece, more than the paused one reads: it measures nothing
    (us,) = first.mirrors
    us.chunk_delay = SLOW
    known = 10 * 1024 * 1024
    _restart_with(
        monkeypatch, tmp_path,
        speed_estimates_file({us.host: (known, time.time())}),
    )
    paused = _start(first)
    assert wait_for(lambda: download_status(paused)["downloaded_bytes"] > 0), "never got going"
    manage_post("/manage/pause", id=paused)
    assert wait_for(lambda: paused not in lib._reading_now), "it never saw the pause"
    row = _finish(_start(second))
    # The paused one read less than a piece: not a measurement. The
    # second's blends in at half weight alone.
    assert known * 0.5 <= _speeds(row)[us.host] <= known * 0.5 + 0.5 * 330 * 1024, _speeds(row)


def test_a_download_measures_its_download_mirror_after_a_pause(download_mirrors, short_stints, monkeypatch):
    monkeypatch.setattr(lib, "STINT_MIN_SECONDS", 1.0)
    # What arrives during the pause (under 192 KiB) is read before it starts.
    monkeypatch.setattr(lib, "PAUSE_SURVIVED_BYTES", 3 * PIECE)
    monkeypatch.setattr(lib, "PAUSE_SURVIVED_BUFFERS", 0)
    mirrors = download_mirrors(countries=("us",))
    (us,) = mirrors.mirrors
    us.chunk_delay = 0.1  # 64 KiB every 0.4 s: the file takes about 3 s
    dl_id = _start(mirrors)
    assert wait_for(lambda: download_status(dl_id)["downloaded_bytes"] > 0), "never got going"
    manage_post("/manage/pause", id=dl_id)  # before it had read for a second: nothing measured
    import time

    time.sleep(1)
    manage_post("/manage/resume", id=dl_id)
    row = _finish(dl_id)
    assert _speeds(row)[us.host], "what it read after the pause was not measured"


# ── this download's probe across a restart ──


def _probe_results(results):
    """What a pending download's record saves of its own probe: each
    download mirror URL's (bytes per second, measured_at)."""
    return {url: {"bps": bps, "measured_at": at} for url, (bps, at) in results.items()}


def test_a_restart_keeps_what_this_downloads_probe_measured(download_mirrors, monkeypatch, tmp_path):
    # Fastest measured us slow, but its saved estimate moved only a sixth of
    # the way: after a restart the download still goes by its probe.
    import time

    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    now = time.time()
    _restart_with(monkeypatch, tmp_path, speed_estimates_file({us.host: (41.8e6, now - 3600)}))
    fr.chunk_delay = SLOW  # nothing known about it: probed, and slower than nl
    dl_id = restart_with_partial(
        mirrors, mirrors.body[:PIECE],
        probed=_probe_results({us.url: (0.54e6, now - 600), nl.url: (5e6, now - 600)}),
    )
    row = _finish(dl_id)
    assert active_hosts(row) == [nl.host], "started on the saved estimate, not this download's probe"
    assert _probed(mirrors) == [fr], "a download mirror with a fresh probe result was probed again"
    speeds = _speeds(row)
    assert speeds[us.host] == 0.54e6 and speeds[nl.host] == 5e6, speeds
    assert [r["host"] for r in row["mirrors"]] == [nl.host, us.host, fr.host]
    # The saved estimate is as it was: nothing new measured us.
    assert mirrorrank.fresh_estimates([us.url])[us.url].bps == 41.8e6


@pytest.mark.parametrize("when", [-25 * 3600, 3600], ids=["over 24 h ago", "an hour ahead"])
def test_a_saved_probe_result_that_is_not_fresh_gives_way_to_the_saved_estimate(
    download_mirrors, monkeypatch, tmp_path, when
):
    import time

    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    now = time.time()
    _restart_with(
        monkeypatch, tmp_path,
        speed_estimates_file({us.host: (41.8e6, now - 60), nl.host: (5e6, now - 60), fr.host: (2e6, now - 60)}),
    )
    dl_id = restart_with_partial(
        mirrors, mirrors.body[:PIECE],
        probed=_probe_results({us.url: (0.54e6, now + when), nl.url: (0.3e6, now - 60)}),
    )
    row = _finish(dl_id)
    assert _probed(mirrors) == []
    assert active_hosts(row) == [us.host]
    assert _speeds(row) == {us.host: 41.8e6, fr.host: 2e6, nl.host: 0.3e6}
    assert [r["host"] for r in row["mirrors"]] == [us.host, fr.host, nl.host]


_A_DATE_IN_A_STRING = {"measured_at": str(__import__("time").time() - 60)}


def _deep(depth):
    value = {"bps": 5e6, "measured_at": 0}
    for _ in range(depth):
        value = {"bps": value}
    return value


@pytest.mark.parametrize(
    "broken",
    [
        "fast",
        [1, 2],
        {"bps": "fast", "measured_at": "now"},
        {"bps": -5e6},
        {"bps": 0},
        {"bps": float("nan")},
        {"bps": float("inf")},
        {"bps": 10**400},
        {"measured_at": float("nan")},
        {"measured_at": None},
        {"bps": [5e6]},
        _deep(200),
        {"bps": "1e6"},
        {"bps": True},
        {"bps": False},
        _A_DATE_IN_A_STRING,
        {"measured_at": True},
        {"measured_at": False},
    ],
    ids=lambda v: "a date in a string" if v is _A_DATE_IN_A_STRING else repr(v)[:40],
)
def test_a_malformed_saved_probe_result_counts_as_none(download_mirrors, monkeypatch, tmp_path, broken):
    import time

    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    now = time.time()
    _restart_with(monkeypatch, tmp_path, None)
    good = {"bps": 5e6, "measured_at": now - 60}
    entry = {**good, **broken} if isinstance(broken, dict) and len(broken) < 2 else broken
    dl_id = restart_with_partial(
        mirrors, mirrors.body[:PIECE], probed={us.url: entry, nl.url: good},
    )
    row = _finish(dl_id)
    assert _probed(mirrors) == [us], "a malformed probe result counted, or a good one did not"
    assert _speeds(row)[nl.host] == 5e6


@pytest.mark.parametrize("probed", ["fast", [1, 2], None, 7, {"": []}], ids=repr)
def test_saved_probe_results_that_are_not_a_mapping_of_probe_results_count_as_none(
    download_mirrors, monkeypatch, tmp_path, probed
):
    mirrors = download_mirrors(countries=("us", "nl"))
    _restart_with(monkeypatch, tmp_path, None)
    _finish(restart_with_partial(mirrors, mirrors.body[:PIECE], probed=probed))
    assert _probed(mirrors) == mirrors.mirrors


def test_a_downloads_file_nested_too_deep_to_read_is_skipped_quietly(download_mirrors, monkeypatch, tmp_path):
    import json

    download_mirrors(countries=("us", "nl"))
    _restart_with(monkeypatch, tmp_path, None)
    with open(lib._pending_downloads_path(), "w", encoding="utf-8") as f:
        f.write('{"pending": [{"probed": ' + "[" * 200000 + "]" * 200000 + "}]}")
    assert lib.resume_pending_downloads() == 0
    with pytest.raises(RecursionError):
        json.loads("[" * 200000 + "]" * 200000)  # what the file holds is past json's reach


def test_fastest_saves_what_its_probe_measured_with_the_pending_download(download_mirrors):
    import json

    from download_mirrors_fixture import fake_zim

    mirrors = download_mirrors(countries=("us", "nl"), body=fake_zim(n_pieces=40))  # 2.5 MB
    us, nl = mirrors.mirrors
    us.chunk_delay = nl.chunk_delay = SLOW  # about 8 s: long enough to ask for Fastest
    dl_id = _start(mirrors)
    assert wait_for(lambda: download_status(dl_id)["downloaded_bytes"] > 0), "never got going"
    probed_before = _speeds(download_status(dl_id))  # the start's probe
    for m in mirrors.mirrors:
        m.requests.clear()
    assert lib._change_mirror(dl_id, "fastest") == ("moving", 200)
    assert wait_for(lambda: _probed(mirrors) == mirrors.mirrors and not download_status(dl_id)["probing"]), (
        "Fastest never probed"
    )

    def saved():
        with open(lib._pending_downloads_path(), encoding="utf-8") as f:
            pending = json.load(f)["pending"]
        return pending[0].get("probed") or {} if pending else {}

    row = download_status(dl_id)
    assert wait_for(lambda: set(saved()) == {us.url, nl.url}), saved()
    for m in mirrors.mirrors:
        # The rows round.
        assert round(saved()[m.url]["bps"]) == _speeds(row)[m.host] != probed_before[m.host], (saved(), row)


def test_a_second_fastest_that_cannot_time_a_download_mirror_shows_its_saved_estimate(download_mirrors):
    # Its row agrees with the order: a download mirror this Fastest could not
    # time is ordered by its saved estimate, so its row shows that, not what
    # the Fastest before measured.
    from download_mirrors_fixture import fake_zim

    mirrors = download_mirrors(countries=("us", "nl"), body=fake_zim(n_pieces=40))  # 2.5 MB
    us, nl = mirrors.mirrors
    us.chunk_delay = nl.chunk_delay = SLOW  # about 8 s: long enough for two Fastests
    dl_id = _start(mirrors)

    def fastest():
        for m in mirrors.mirrors:
            m.requests.clear()
        assert lib._change_mirror(dl_id, "fastest") == ("moving", 200)
        assert wait_for(lambda: _probed(mirrors) and not download_status(dl_id)["probing"]), "never probed"

    assert wait_for(lambda: download_status(dl_id)["downloaded_bytes"] > 0), "never got going"
    fastest()
    first = _speeds(download_status(dl_id))[nl.host]
    nl.fail_first = 1  # refuses the next probe
    fastest()
    assert nl.requests[:1] == [_PROBE] and nl.fail_first == 0, "nl was not asked"
    saved = mirrorrank.fresh_estimates([nl.url])[nl.url].bps
    assert saved != first
    assert _speeds(download_status(dl_id))[nl.host] == round(saved), (first, saved)


def test_saving_while_a_probe_changes_its_results_never_fails_the_save_or_the_download(download_mirrors, caplog):
    # A probe adds and drops this download's probe results without the
    # downloads lock, while another thread saves the pending downloads.
    import logging
    import threading
    import time

    from download_mirrors_fixture import fake_zim

    mirrors = download_mirrors(countries=("us", "nl"), body=fake_zim(n_pieces=40))  # 2.5 MB
    us, nl = mirrors.mirrors
    us.chunk_delay = nl.chunk_delay = SLOW  # about 8 s
    dl_id = _start(mirrors)
    assert wait_for(lambda: download_status(dl_id)["downloaded_bytes"] > 0), "never got going"
    probed = lib._active_downloads[dl_id]["_probed"]
    now = time.time()
    for i in range(200):
        probed[f"{us.url}?{i}"] = mirrorrank.Estimate(1e6, now)
    stop = threading.Event()

    def probe_changes_its_results():
        while not stop.is_set():
            probed[nl.url + "?new"] = mirrorrank.Estimate(2e6, time.time())
            probed.pop(nl.url + "?new", None)

    changer = threading.Thread(target=probe_changes_its_results, daemon=True)
    old = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    changer.start()
    try:
        with caplog.at_level(logging.WARNING, logger="zimi"):
            for _ in range(300):
                lib._save_pending_downloads()
    finally:
        stop.set()
        changer.join(5)
        sys.setswitchinterval(old)
    assert not [r for r in caplog.records if "pending downloads" in r.getMessage()], "a save failed"
    _finish(dl_id)


def test_a_save_of_the_pending_downloads_that_fails_never_fails_the_download(download_mirrors, monkeypatch, caplog):
    # Whatever goes wrong saving the pending downloads (here, its probe
    # results cannot be read), the download carries on: the save is only
    # what a restart goes by.
    import logging

    from download_mirrors_fixture import fake_zim

    class Unreadable(dict):
        def _fail(self, *a):
            raise RuntimeError("cannot be read")

        keys = items = values = __iter__ = _fail

    monkeypatch.setattr(lib, "VERIFIED_SAVE_SECONDS", 0)  # saves after every read
    mirrors = download_mirrors(countries=("us",), body=fake_zim(n_pieces=20))
    (us,) = mirrors.mirrors
    us.chunk_delay = SLOW
    dl_id = _start(mirrors)
    assert wait_for(lambda: download_status(dl_id)["downloaded_bytes"] > 0), "never got going"
    lib._active_downloads[dl_id]["_probed"] = Unreadable({us.url: mirrorrank.Estimate(1e6, 0)})
    with caplog.at_level(logging.WARNING, logger="zimi"):
        _finish(dl_id)
    assert any("pending downloads" in r.getMessage() for r in caplog.records), [r.getMessage() for r in caplog.records]


def test_a_huge_probe_result_is_saved_so_the_file_still_reads(download_mirrors):
    # Whatever this download's probe results hold, what Zimi writes of them
    # reads back: a number past what Python reads would lose every pending
    # download in the file.
    import json
    import time

    from download_mirrors_fixture import fake_zim

    mirrors = download_mirrors(countries=("us", "nl"), body=fake_zim(n_pieces=40))  # 2.5 MB
    us, nl = mirrors.mirrors
    us.chunk_delay = nl.chunk_delay = SLOW  # about 8 s
    dl_id = _start(mirrors)
    assert wait_for(lambda: download_status(dl_id)["downloaded_bytes"] > 0), "never got going"
    lib._active_downloads[dl_id]["_probed"][us.url] = mirrorrank.Estimate(10**5000, time.time())
    os.remove(lib._pending_downloads_path())  # what this save writes, not an earlier one
    lib._save_pending_downloads()
    assert os.path.exists(lib._pending_downloads_path()), "nothing could be saved"
    with open(lib._pending_downloads_path(), encoding="utf-8") as f:
        pending = json.load(f)["pending"]
    assert [p["filename"] for p in pending] == [mirrors.filename]
    assert us.url not in pending[0]["probed"], "a speed past what a float holds was kept"


@pytest.mark.parametrize("which", ["stale", "unlisted"])
def test_a_probe_result_that_no_longer_counts_is_not_saved(download_mirrors, which):
    # One measured over 24 h ago, or of a download mirror the download no
    # longer lists, would never be gone by again: it is left out of the file.
    import json
    import time

    from download_mirrors_fixture import fake_zim

    mirrors = download_mirrors(countries=("us", "nl"), body=fake_zim(n_pieces=40))  # 2.5 MB
    us, nl = mirrors.mirrors
    us.chunk_delay = nl.chunk_delay = SLOW  # about 8 s
    dl_id = _start(mirrors)
    assert wait_for(lambda: download_status(dl_id)["downloaded_bytes"] > 0), "never got going"
    now = time.time()
    gone = nl.url if which == "stale" else "https://127.0.0.1:1/gone/" + mirrors.filename
    probed = lib._active_downloads[dl_id]["_probed"]
    probed[us.url] = mirrorrank.Estimate(3e6, now - 60)
    probed[gone] = mirrorrank.Estimate(5e6, now - 25 * 3600 if which == "stale" else now - 60)
    lib._save_pending_downloads()
    with open(lib._pending_downloads_path(), encoding="utf-8") as f:
        saved = json.load(f)["pending"][0]["probed"]
    assert us.url in saved and gone not in saved, saved


def test_a_download_saved_before_it_has_read_its_meta4_keeps_its_probe_results(download_mirrors, monkeypatch, tmp_path):
    # Until the .meta4 says which download mirrors it has, none is unlisted:
    # a second restart that soon still goes by this download's probe.
    import json
    import time

    from download_mirrors_fixture import restart_held_at_its_meta4

    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    _restart_with(monkeypatch, tmp_path, None)
    results = _probe_results({us.url: (0.5e6, time.time() - 60), nl.url: (5e6, time.time() - 60)})
    dl_id, gate = restart_held_at_its_meta4(mirrors, mirrors.body[:PIECE], probed=results)
    try:
        lib._save_pending_downloads()
        with open(lib._pending_downloads_path(), encoding="utf-8") as f:
            saved = json.load(f)["pending"][0]["probed"]
    finally:
        gate.set()
    assert set(saved) == {us.url, nl.url}, saved
    _finish(dl_id)
