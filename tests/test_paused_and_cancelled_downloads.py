"""A paused download stays paused across a restart, and a cancelled one leaves
no partial behind.

Driven end to end against fake download mirrors
(tests/download_mirrors_fixture.py): downloads are started the way the
catalog starts one, or resumed the way a restart resumes one, paused and
resumed through the real /manage routes, and the tests read the pending
downloads file, the downloads status, what lands in ZIM_DIR and what each
mirror was asked for.
"""

import json
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import zimi.library as lib  # noqa: E402
from download_mirrors_fixture import (  # noqa: E402,F401
    PIECE,
    download_mirrors,
    download_status,
    manage_post,
    restart_held_at_its_meta4,
    restart_with_partial,
    wait_for,
)


@pytest.fixture(autouse=True)
def _no_wait_before_the_retry_round(monkeypatch):
    monkeypatch.setattr(lib, "MIRROR_RETRY_WAIT_SECONDS", 0.0)


def _start(mirrors):
    dl_id, err = lib._start_download(mirrors.meta4_url)
    assert err is None, err
    return dl_id


def _finish(dl_id, timeout=30):
    assert wait_for(lambda: download_status(dl_id)["done"], timeout=timeout), "never finished"
    return download_status(dl_id)


def _zim_dir_file(name):
    import zimi.server as srv

    return os.path.join(srv.ZIM_DIR, name)


def _saved_record(filename):
    with open(lib._pending_downloads_path(), encoding="utf-8") as f:
        return next(it for it in json.load(f)["pending"] if it["filename"] == filename)


def _asked_anything(mirrors):
    """Every request the origin and the download mirrors received."""
    return {
        m.host: (m.meta4_requests, list(m.requests)) for m in [mirrors.origin, *mirrors.mirrors]
    }


def _asked_nothing(mirrors):
    return {m.host: (0, []) for m in [mirrors.origin, *mirrors.mirrors]}


# ── paused across a restart ──


def test_pausing_a_download_saves_that_it_is_paused_and_resuming_saves_that_it_is_not(
    download_mirrors,
):
    mirrors = download_mirrors(countries=("us",))
    # Held before it has read its .meta4: nothing in the download itself saves.
    dl_id, gate = restart_held_at_its_meta4(mirrors, mirrors.body[: 2 * PIECE])
    try:
        manage_post("/manage/pause", id=dl_id)
        assert _saved_record(mirrors.filename).get("paused") is True
        manage_post("/manage/resume", id=dl_id)
        assert _saved_record(mirrors.filename).get("paused") is False
    finally:
        gate.set()
    _finish(dl_id)


def test_a_download_paused_before_a_restart_is_shown_paused_and_asks_for_nothing(
    download_mirrors,
):
    mirrors = download_mirrors(countries=("us", "nl"))
    partial = mirrors.body[: 3 * PIECE]
    dl_id = restart_with_partial(mirrors, partial, paused=True, verified_bytes=3 * PIECE)
    row = download_status(dl_id)
    assert row["paused"] is True
    time.sleep(1.5)
    assert download_status(dl_id)["paused"] is True
    assert not download_status(dl_id)["done"]
    # No .meta4 read, no probe, no Range fetch, from any of them.
    assert _asked_anything(mirrors) == _asked_nothing(mirrors)
    # Still paused: the next restart keeps it paused too.
    assert _saved_record(mirrors.filename).get("paused") is True


def test_a_download_paused_before_a_restart_shows_how_much_of_it_is_here(download_mirrors):
    # The partial is 3 pieces of a file of 7 and a half: 40%, as /manage/downloads says.
    mirrors = download_mirrors(countries=("us",))
    dl_id = restart_with_partial(mirrors, mirrors.body[: 3 * PIECE], paused=True, verified_bytes=3 * PIECE)
    time.sleep(0.5)
    row = download_status(dl_id)
    assert row["paused"] is True
    assert (row["downloaded_bytes"], row["total_bytes"], row["percent"]) == (3 * PIECE, 7 * PIECE + PIECE // 2, 40.0)


def test_a_download_paused_before_a_restart_and_queued_shows_how_much_of_it_is_here(download_mirrors, monkeypatch):
    # More downloads were paused than run at once: this one waits in the
    # queue, and its row still shows the 3 pieces of 7 and a half it has.
    mirrors = download_mirrors(countries=("us",))
    monkeypatch.setattr(lib, "_max_concurrent", lambda: 0)
    monkeypatch.setattr(lib, "_download_queue", [])  # this test's own: it stays queued
    with open(_zim_dir_file(mirrors.filename + ".tmp"), "wb") as f:
        f.write(mirrors.body[: 3 * PIECE])
    record = {"url": mirrors.meta4_url, "filename": mirrors.filename, "size_bytes": len(mirrors.body), "paused": True}
    with open(lib._pending_downloads_path(), "w", encoding="utf-8") as f:
        json.dump({"pending": [record]}, f)
    assert lib.resume_pending_downloads() == 1
    (row,) = [r for r in lib._get_downloads() if r["filename"] == mirrors.filename]
    assert row["queued"] is True
    assert (row["downloaded_bytes"], row["total_bytes"], row["percent"]) == (3 * PIECE, 7 * PIECE + PIECE // 2, 40.0)


def test_a_download_paused_before_a_restart_with_nothing_here_yet_shows_nothing_yet(download_mirrors):
    mirrors = download_mirrors(countries=("us",))
    with open(lib._pending_downloads_path(), "w", encoding="utf-8") as f:
        json.dump({"pending": [{"url": mirrors.meta4_url, "filename": mirrors.filename, "paused": True}]}, f)
    assert lib.resume_pending_downloads() == 1
    (dl_id,) = [i for i, d in lib._active_downloads.items() if d["filename"] == mirrors.filename]
    row = download_status(dl_id)
    assert (row["paused"], row["downloaded_bytes"]) == (True, 0)


def test_resuming_a_download_paused_before_a_restart_goes_on_from_its_partial(download_mirrors):
    mirrors = download_mirrors(countries=("us",))
    us = mirrors.mirrors[0]
    partial = mirrors.body[: 3 * PIECE]
    dl_id = restart_with_partial(mirrors, partial, paused=True, verified_bytes=3 * PIECE)
    time.sleep(0.5)
    assert download_status(dl_id)["paused"] is True
    manage_post("/manage/resume", id=dl_id)
    row = _finish(dl_id)
    assert row["error"] is None
    assert us.requests == [f"bytes={3 * PIECE}-"], us.requests
    with open(_zim_dir_file(mirrors.filename), "rb") as f:
        assert f.read() == mirrors.body


def test_cancelling_a_download_paused_before_a_restart_ends_it_asking_for_nothing(
    download_mirrors,
):
    mirrors = download_mirrors(countries=("us",))
    dl_id = restart_with_partial(mirrors, mirrors.body[: 2 * PIECE], paused=True)
    assert lib._cancel_download(dl_id)[0] == "cancelling"
    assert _finish(dl_id)["error"] == "Cancelled"
    assert _asked_anything(mirrors) == _asked_nothing(mirrors)


def test_a_paused_download_kept_for_a_later_run_starts_running_when_started_by_hand(
    download_mirrors, monkeypatch
):
    mirrors = download_mirrors(countries=("us",))
    with open(lib._pending_downloads_path(), "w", encoding="utf-8") as f:
        json.dump({"pending": [{"url": mirrors.meta4_url, "filename": mirrors.filename, "paused": True}]}, f)
    monkeypatch.setenv("ZIMI_OFFLINE", "1")
    assert lib.resume_pending_downloads() == 0  # kept for a run that may use the internet
    monkeypatch.delenv("ZIMI_OFFLINE")
    dl_id = _start(mirrors)
    assert download_status(dl_id)["paused"] is False
    assert _finish(dl_id)["error"] is None


@pytest.mark.parametrize("paused", ["yes", 1, None])
def test_a_saved_paused_that_is_not_true_or_false_is_not_a_record_zimi_saves(
    download_mirrors, paused
):
    mirrors = download_mirrors(countries=("us",))
    with open(lib._pending_downloads_path(), "w", encoding="utf-8") as f:
        json.dump({"pending": [{"url": mirrors.meta4_url, "filename": mirrors.filename, "paused": paused}]}, f)
    assert lib.resume_pending_downloads() == 0


# ── cancel deletes the partial ──


def _partials():
    import zimi.server as srv

    return sorted(n for n in os.listdir(srv.ZIM_DIR) if n.endswith(".zim.tmp"))


def test_cancelling_a_running_download_deletes_its_partial_and_no_other(download_mirrors):
    mirrors = download_mirrors(countries=("us",))
    mirrors.mirrors[0].chunk_delay = 0.05
    with open(_zim_dir_file("other_2026-01.zim.tmp"), "wb") as f:
        f.write(b"another download's partial")
    dl_id = _start(mirrors)
    assert wait_for(lambda: download_status(dl_id)["downloaded_bytes"] >= PIECE)
    assert _partials() == sorted(["other_2026-01.zim.tmp", mirrors.filename + ".tmp"])
    assert lib._cancel_download(dl_id)[0] == "cancelling"
    assert _finish(dl_id)["error"] == "Cancelled"
    assert _partials() == ["other_2026-01.zim.tmp"]
    with open(_zim_dir_file("other_2026-01.zim.tmp"), "rb") as f:
        assert f.read() == b"another download's partial"


def test_cancelling_a_queued_download_deletes_its_partial(download_mirrors, monkeypatch):
    monkeypatch.setenv("ZIMI_MAX_CONCURRENT_DOWNLOADS", "1")
    running = download_mirrors(countries=("us",))
    running.mirrors[0].chunk_delay = 0.05
    waiting = download_mirrors(same_mirrors_as=running, filename="waiting_2026-01.zim")
    first = _start(running)
    assert wait_for(lambda: download_status(first)["downloaded_bytes"] > 0)
    with open(_zim_dir_file(waiting.filename + ".tmp"), "wb") as f:
        f.write(waiting.body[:PIECE])
    queued = _start(waiting)
    assert download_status(queued)["queued"] is True
    assert lib._cancel_download(queued) == ("removed", 200)
    assert _partials() == [running.filename + ".tmp"]


def test_a_download_started_again_while_the_cancelled_one_ends_keeps_its_partial(download_mirrors, monkeypatch):
    # Cancel a paused download, then Download again at once: the new download
    # takes up the same partial before the cancelled one's thread has ended
    # (paused, it writes nothing more; held here until the new one is
    # started). That partial is the new download's now, and it finishes.
    import threading

    mirrors = download_mirrors(countries=("us",))
    us = mirrors.mirrors[0]
    us.chunk_delay = 0.05
    cancelled = _start(mirrors)
    go_on = threading.Event()
    real_wait = lib._wait_while_paused

    def held(dl):
        real_wait(dl)
        if dl.get("id") == cancelled and dl.get("cancelled"):
            go_on.wait(30)

    monkeypatch.setattr(lib, "_wait_while_paused", held)
    assert wait_for(lambda: download_status(cancelled)["downloaded_bytes"] >= PIECE)
    manage_post("/manage/pause", id=cancelled)
    us.chunk_delay = 0.2
    try:
        assert lib._cancel_download(cancelled)[0] == "cancelling"
        again = _start(mirrors)
        assert again != cancelled
        assert not download_status(cancelled)["done"], "the cancelled download ended before the new one started"
    finally:
        go_on.set()
    assert _finish(cancelled)["error"] == "Cancelled"
    assert _partials() == [mirrors.filename + ".tmp"]
    us.chunk_delay = 0
    row = _finish(again)
    assert row["error"] is None, row["error"]
    with open(_zim_dir_file(mirrors.filename), "rb") as f:
        assert f.read() == mirrors.body


def test_a_download_that_failed_keeps_its_partial_for_retry(download_mirrors):
    mirrors = download_mirrors(countries=("us",))
    mirrors.mirrors[0].drop_after = PIECE  # cut off every time, a piece in
    mirrors.origin.fail_status = 503
    dl_id = _start(mirrors)
    assert _finish(dl_id)["error"] not in (None, "Cancelled")
    assert _partials() == [mirrors.filename + ".tmp"]
    assert os.path.getsize(_zim_dir_file(mirrors.filename + ".tmp")) >= PIECE
