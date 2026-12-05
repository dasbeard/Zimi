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
