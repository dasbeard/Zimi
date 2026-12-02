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
    import json
    import time

    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 10**12)  # every file is small
    mirrors = download_mirrors(countries=("us", "nl", "fr", "de"))
    us, nl, fr, de = mirrors.mirrors
    now = time.time()
    _restart_with(
        monkeypatch, tmp_path,
        json.dumps({"estimates": {
            nl.host: {"bps": 2e6, "measured_at": now},
            fr.host: {"bps": 5e6, "measured_at": now - 3600},
            us.host: {"bps": 9e6, "measured_at": now - 25 * 3600},  # stale: unknown
        }}).encode(),
    )
    row = _finish(_start(mirrors))
    assert _probed(mirrors) == []
    assert active_hosts(row) == [fr.host]
    # By fresh estimate, then the rest in Kiwix's order.
    assert [r["host"] for r in row["mirrors"]] == [fr.host, nl.host, us.host, de.host]


# ── blending ──


def test_one_slow_measurement_moves_an_estimate_only_half_way(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    before = _speeds(_finish(_start(mirrors)))  # fast on loopback: MB/s
    assert all(bps > 1024 * 1024 for bps in before.values()), before
    for m in mirrors.mirrors:
        m.chunk_delay = 0.3  # a 64 KiB piece takes at least 0.9 s: under 73 KB/s
    slow_most = PIECE / 0.9
    dl_id = _download_again(mirrors)
    assert wait_for(lambda: active_hosts(download_status(dl_id))), "never started"
    # "Fastest (test again)" probes every download mirror, fresh or not.
    assert lib._change_mirror(dl_id, "fastest") == ("moving", 200)
    assert wait_for(
        lambda: all(_speeds(download_status(dl_id))[h] < before[h] for h in before), timeout=15
    ), "the probe never measured them again"
    after = _speeds(download_status(dl_id))
    for host, old in before.items():
        # Half the old estimate, plus half of a measurement under 73 KB/s.
        assert old / 2 <= after[host] <= old / 2 + slow_most / 2 + 1, (host, old, after[host])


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
    import json

    return json.dumps({"estimates": {m.host: entry for m in mirrors.mirrors}}).encode()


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
    ],
    ids=[
        "missing", "corrupt", "a list", "bad estimates", "a bad entry", "a bad speed",
        "a negative speed", "a bad date", "an endless speed", "fresh forever",
    ],
)
def test_a_missing_or_corrupt_file_counts_as_no_estimates(download_mirrors, monkeypatch, tmp_path, saved):
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    _restart_with(monkeypatch, tmp_path, saved(mirrors))
    row = _finish(_start(mirrors))
    assert _probed(mirrors) == mirrors.mirrors
    assert all(_speeds(row).values()), "the probe's results were not kept"


# ── running downloads ──


@pytest.fixture
def short_stints(monkeypatch):
    """A running download's measurement counts after 0.3 s of reading, not 10 s."""
    monkeypatch.setattr(lib, "STINT_MIN_SECONDS", 0.3)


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
    # Counting the pause, the file came at under 90 KB/s.
    assert _speeds(row)[us.host] and _speeds(row)[us.host] > 150 * 1024, _speeds(row)


def test_two_concurrent_downloads_update_estimates_at_a_quarter_weight(
    download_mirrors, short_stints, monkeypatch, tmp_path
):
    import json
    import time

    first = download_mirrors(countries=("us",))
    second = download_mirrors(same_mirrors_as=first, filename="secondfile_2026-01.zim")
    (us,) = first.mirrors
    us.chunk_delay = SLOW  # each download reads at most about 330 KB/s
    known = 10 * 1024 * 1024
    _restart_with(
        monkeypatch, tmp_path,
        json.dumps({"estimates": {us.host: {"bps": known, "measured_at": time.time()}}}).encode(),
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


def test_a_download_paused_across_a_restart_shows_the_saved_estimates(download_mirrors, monkeypatch, tmp_path):
    # The Change mirror menu of a download still paused after a restart,
    # before it has probed or fetched anything, shows what was measured before.
    import json
    import time

    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    _restart_with(
        monkeypatch, tmp_path,
        json.dumps({"estimates": {us.host: {"bps": 3e6, "measured_at": time.time() - 60}}}).encode(),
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
    import json
    import time

    first = download_mirrors(countries=("us",))
    second = download_mirrors(same_mirrors_as=first, filename="secondfile_2026-01.zim")
    (us,) = first.mirrors
    us.chunk_delay = SLOW
    known = 10 * 1024 * 1024
    _restart_with(
        monkeypatch, tmp_path,
        json.dumps({"estimates": {us.host: {"bps": known, "measured_at": time.time()}}}).encode(),
    )
    paused = _start(first)
    assert wait_for(lambda: download_status(paused)["downloaded_bytes"] > 0), "never got going"
    manage_post("/manage/pause", id=paused)
    time.sleep(0.5)  # it has seen the pause
    row = _finish(_start(second))
    # The paused one's first moments came before, at most 0.4 s and under a
    # piece: not a measurement. The second's blends in at half weight alone.
    assert known * 0.5 <= _speeds(row)[us.host] <= known * 0.5 + 0.5 * 330 * 1024, _speeds(row)


def test_a_download_measures_its_download_mirror_after_a_pause(download_mirrors, short_stints, monkeypatch):
    monkeypatch.setattr(lib, "STINT_MIN_SECONDS", 1.0)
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
