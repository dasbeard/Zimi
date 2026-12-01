"""Piece checks: each piece of a download is checked against the SHA-1 its
.meta4 publishes, whichever download mirror sent it.

Driven end to end against fake download mirrors
(tests/download_mirrors_fixture.py): a download is started the way the catalog
starts one, or resumed the way a restart resumes one, and the tests read the
downloads status, which bytes land, and what each mirror was asked for. The
fake ZIMs are far under the probe's size threshold, so mirrors are tried in
Kiwix's order.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import zimi.library as lib  # noqa: E402
from download_mirrors_fixture import (  # noqa: E402,F401
    PIECE,
    download_mirrors,
    fake_zim,
    download_status,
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


def _finished_bytes(mirrors):
    import zimi.server as srv

    with open(os.path.join(srv.ZIM_DIR, mirrors.filename), "rb") as f:
        return f.read()


def _states(row):
    return {r["host"]: (r["state"], r["reason"]) for r in row["mirrors"]}


def test_a_mirror_that_sends_a_bad_piece_is_dropped_and_the_piece_comes_from_another(
    download_mirrors,
):
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    us.corrupt_piece = 3
    row = _finish(_start(mirrors))
    assert row["error"] is None
    assert _finished_bytes(mirrors) == mirrors.body
    assert _states(row)[us.host] == ("dropped", "bad_piece")
    # The bad piece and everything after it came from the next mirror.
    assert nl.requests == [f"bytes={3 * PIECE}-"], nl.requests
    assert us.requests == [None], "a dropped mirror was asked again"


def test_a_bad_piece_through_the_direct_url_drops_the_mirror_it_landed_on(download_mirrors):
    # Kiwix's direct URL is a redirector: the bad piece came from wherever it
    # sent the download, so that listed mirror is dropped as well.
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    mirrors.set_meta4(listed=[nl, us])
    nl.fail_first = us.fail_first = 1  # both refuse in the first round
    nl.corrupt_piece = 2
    mirrors.origin.redirect_to = nl.url
    row = _finish(_start(mirrors))
    assert row["error"] is None
    assert _finished_bytes(mirrors) == mirrors.body
    assert _states(row)[nl.host] == ("dropped", "bad_piece")
    # Refused once, then reached through the redirect; never again after.
    assert len(nl.requests) == 2, nl.requests


@pytest.mark.parametrize("with_size", [True, False])
def test_the_last_short_piece_is_checked_too(download_mirrors, with_size):
    # Without a <size> in the .meta4, the mirror's reply says where the file ends.
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    mirrors.set_meta4(with_size=with_size)
    us.corrupt_piece = 7  # the fake ZIM's last piece is half a piece long
    row = _finish(_start(mirrors))
    assert _finished_bytes(mirrors) == mirrors.body
    assert _states(row)[us.host] == ("dropped", "bad_piece")
    assert nl.requests == [f"bytes={7 * PIECE}-"], nl.requests


def test_a_bad_piece_partly_from_another_mirror_is_fetched_again_without_dropping_anyone(
    download_mirrors,
):
    # us breaks off half-way through piece 2, whose first half it sent wrong.
    # nl goes on from there, so piece 2 fails with bytes from both: it is cut
    # off and nl sends all of it again, and nl is not blamed for it.
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    us.corrupt_piece = 2
    us.drop_after = 2 * PIECE + PIECE // 2
    row = _finish(_start(mirrors))
    assert row["error"] is None
    assert _finished_bytes(mirrors) == mirrors.body
    assert nl.requests == [f"bytes={2 * PIECE + PIECE // 2}-", f"bytes={2 * PIECE}-"], nl.requests
    assert _states(row)[nl.host][0] != "dropped"
    assert fr.requests == []


@pytest.mark.parametrize("with_pieces", [True, False])
def test_when_every_mirror_is_dropped_or_failed_the_error_is_generic(
    download_mirrors, monkeypatch, with_pieces
):
    from zimi import manage

    # The journal is read once per process: this test's comes from its own data dir.
    monkeypatch.setattr(manage, "_activity", None)
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    mirrors.set_meta4(with_pieces=with_pieces)
    if with_pieces:
        us.corrupt_piece = 1
    else:
        us.fail_status = 404
    nl.fail_status = 503
    mirrors.origin.fail_status = 503
    row = _finish(_start(mirrors))
    assert row["error"]
    told = [row["error"]] + [
        r.get("detail", "")
        for r in manage.activity_payload()["records"]
        if r.get("outcome") == "failed"
    ]
    for text in told:
        for detail in ("127.0.0.1", "503", "404", "HTTP", "piece", "Last"):
            assert detail not in text, f"{detail!r} in {text!r}"
    if with_pieces:
        assert _states(row)[us.host] == ("dropped", "bad_piece")
        assert us.requests == [None], "a dropped mirror was asked again"


def test_a_meta4_without_pieces_downloads_as_before_with_nothing_checked(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    mirrors.set_meta4(with_pieces=False)
    us.corrupt_piece = 2  # nothing to check it against: it lands as sent
    row = _finish(_start(mirrors))
    assert row["error"] is None
    assert _finished_bytes(mirrors) == us.served_bytes()
    assert us.requests == [None] and nl.requests == []
    assert all(r["state"] != "dropped" for r in row["mirrors"])


def _flipped(data):
    return bytes(b ^ 0xFF for b in data)


def test_after_a_restart_the_download_trusts_its_verified_bytes_and_checks_the_rest(
    download_mirrors,
):
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    body = mirrors.body
    # Piece 0 is planted wrong but was verified before the restart: it is not
    # hashed again, so it stays. Piece 3, past the verified bytes, is checked.
    planted = _flipped(body[:PIECE])
    partial = planted + body[PIECE : 3 * PIECE] + _flipped(body[3 * PIECE : 4 * PIECE]) + body[4 * PIECE : 4 * PIECE + PIECE // 2]
    row = _finish(restart_with_partial(mirrors, partial, verified_bytes=3 * PIECE))
    assert row["error"] is None
    assert us.requests == [f"bytes={3 * PIECE}-"], us.requests
    assert _finished_bytes(mirrors) == planted + body[PIECE:]
    # Bytes from before the restart came from no mirror this run can name.
    assert all(r["state"] != "dropped" for r in row["mirrors"])


def test_a_partial_from_before_piece_checks_is_checked_from_the_start_and_says_so(
    download_mirrors,
):
    import threading

    from download_mirrors_fixture import manage_post

    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    body = mirrors.body
    partial = body[:PIECE] + _flipped(body[PIECE : 2 * PIECE]) + body[2 * PIECE : 4 * PIECE + PIECE // 2]
    mirrors.origin.meta4_gate = threading.Event()
    dl_id = restart_with_partial(mirrors, partial)  # a record with no verified_bytes
    # Paused before it has read its .meta4: it holds once the check begins.
    manage_post("/manage/pause", id=dl_id)
    mirrors.origin.meta4_gate.set()
    assert wait_for(lambda: download_status(dl_id)["checking"]), "the row never said checking"
    assert download_status(dl_id)["total_bytes"] == len(body)  # what the bar counts toward
    assert us.requests == [] and nl.requests == []
    manage_post("/manage/resume", id=dl_id)
    row = _finish(dl_id)
    assert row["error"] is None and not row["checking"]
    assert _finished_bytes(mirrors) == body
    assert us.requests == [f"bytes={PIECE}-"], us.requests
    assert all(r["state"] != "dropped" for r in row["mirrors"])


def _saved_verified_bytes(monkeypatch):
    """Every verified_bytes value written to the pending-downloads file, in
    order (the file on disk is what a restart reads)."""
    import zimi.server as srv

    saved = []
    real = srv._atomic_write_json

    def write(path, data, *a, **k):
        if os.path.basename(path) == "downloads.json":
            saved.extend(p.get("verified_bytes") for p in data.get("pending", []))
        return real(path, data, *a, **k)

    monkeypatch.setattr(srv, "_atomic_write_json", write)
    return saved


def test_verified_bytes_are_saved_now_and_then_not_after_every_piece(
    download_mirrors, monkeypatch
):
    monkeypatch.setattr(lib, "VERIFIED_SAVE_SECONDS", 0.3)
    saved = _saved_verified_bytes(monkeypatch)
    body = fake_zim(n_pieces=40)
    mirrors = download_mirrors(countries=("us",), body=body)
    mirrors.mirrors[0].chunk_delay = 0.01  # 160 writes: about two seconds
    _finish(_start(mirrors))
    during = [v for v in saved if v and v < len(body)]
    assert len(set(during)) >= 2, f"saved only {saved} while it ran"
    assert len(during) < 20, f"{len(during)} saves for 40 pieces"
    assert all(v % PIECE == 0 for v in during), during


def test_pausing_saves_the_verified_bytes(download_mirrors, monkeypatch):
    from download_mirrors_fixture import manage_post

    monkeypatch.setattr(lib, "VERIFIED_SAVE_SECONDS", 3600.0)  # never by the timer
    saved = _saved_verified_bytes(monkeypatch)
    mirrors = download_mirrors(countries=("us",))
    mirrors.mirrors[0].chunk_delay = 0.1
    dl_id = _start(mirrors)
    assert wait_for(lambda: download_status(dl_id)["downloaded_bytes"] >= 2 * PIECE)
    manage_post("/manage/pause", id=dl_id)
    assert wait_for(lambda: any(saved), timeout=5), f"pausing saved only {saved}"
    assert max(v for v in saved if v) >= 2 * PIECE
    mirrors.mirrors[0].chunk_delay = 0
    manage_post("/manage/resume", id=dl_id)
    _finish(dl_id)


def test_leaving_saves_the_verified_bytes(download_mirrors, monkeypatch):
    monkeypatch.setattr(lib, "VERIFIED_SAVE_SECONDS", 3600.0)  # never by the timer
    monkeypatch.setattr(lib, "_exiting", False)  # restored after the test
    saved = _saved_verified_bytes(monkeypatch)
    mirrors = download_mirrors(countries=("us",))
    mirrors.mirrors[0].chunk_delay = 0.1
    dl_id = _start(mirrors)
    assert wait_for(lambda: download_status(dl_id)["downloaded_bytes"] >= 2 * PIECE)
    lib.note_exiting()  # what the server's exit hook calls
    assert saved and max(v or 0 for v in saved) >= 2 * PIECE, saved


def test_leaving_with_nothing_running_keeps_downloads_still_to_resume(
    download_mirrors, monkeypatch
):
    # Zimi started offline: the restart kept its pending download in the file
    # for a later run, and nothing is running when it leaves.
    import json

    import zimi.server as srv

    monkeypatch.setattr(lib, "_exiting", False)
    path = os.path.join(srv.ZIMI_DATA_DIR, "downloads.json")
    pending = {"pending": [{"url": "https://download.kiwix.org/zim/a_2026-01.zim", "filename": "a_2026-01.zim"}]}
    with open(path, "w") as f:
        json.dump(pending, f)
    lib.note_exiting()
    with open(path) as f:
        assert json.load(f) == pending


def test_cancelling_during_the_check_stops_it(download_mirrors):
    import threading

    from download_mirrors_fixture import manage_post

    mirrors = download_mirrors(countries=("us",))
    partial = mirrors.body[: 4 * PIECE]
    mirrors.origin.meta4_gate = threading.Event()
    dl_id = restart_with_partial(mirrors, partial)
    manage_post("/manage/pause", id=dl_id)
    mirrors.origin.meta4_gate.set()
    assert wait_for(lambda: download_status(dl_id)["checking"])
    assert lib._cancel_download(dl_id)[0] == "cancelling"
    row = _finish(dl_id)
    assert row["error"] == "Cancelled"
    assert row["downloaded_bytes"] < len(partial), "it read on after the cancel"
    assert mirrors.mirrors[0].requests == []


def test_a_saved_verified_bytes_that_is_not_a_number_is_checked_from_the_start(
    download_mirrors,
):
    mirrors = download_mirrors(countries=("us",))
    body = mirrors.body
    partial = _flipped(body[:PIECE]) + body[PIECE : 3 * PIECE]
    row = _finish(restart_with_partial(mirrors, partial, verified_bytes="3"))
    assert row["error"] is None
    assert _finished_bytes(mirrors) == body
    assert mirrors.mirrors[0].requests == [None]


def test_saved_verified_bytes_past_the_end_of_the_partial_go_on_from_its_end(
    download_mirrors,
):
    # The partial is shorter than the record says (cut short by a crash).
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    row = _finish(restart_with_partial(mirrors, mirrors.body[: 2 * PIECE], verified_bytes=5 * PIECE))
    assert row["error"] is None
    assert _finished_bytes(mirrors) == mirrors.body
    assert us.requests == [f"bytes={2 * PIECE}-"], us.requests
    assert all(r["state"] != "dropped" for r in row["mirrors"])


def _rewrite_piece_hashes(mirrors, change):
    import re

    mirrors.origin.meta4 = re.sub(
        rb"(<pieces[^>]*>)(.*?)(</pieces>)",
        lambda m: m.group(1) + change(m.group(2)) + m.group(3),
        mirrors.origin.meta4,
        flags=re.S,
    )


def test_piece_checksums_written_in_capitals_are_read_the_same(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    _rewrite_piece_hashes(mirrors, lambda hashes: hashes.upper().replace(b"<HASH>", b"<hash>").replace(b"</HASH>", b"</hash>"))
    us.corrupt_piece = 4
    row = _finish(_start(mirrors))
    assert row["error"] is None
    assert _finished_bytes(mirrors) == mirrors.body
    assert nl.requests == [f"bytes={4 * PIECE}-"], nl.requests


def test_pieces_the_meta4_has_no_checksum_for_land_unchecked(download_mirrors):
    import re

    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    # Checksums for the first six of the eight pieces only.
    _rewrite_piece_hashes(mirrors, lambda h: b"".join(re.findall(rb"\s*<hash>[^<]*</hash>", h)[:6]) + b"\n")
    us.corrupt_piece = 6
    row = _finish(_start(mirrors))
    assert row["error"] is None
    assert _finished_bytes(mirrors) == us.served_bytes()
    assert nl.requests == []


def test_a_resumed_reply_says_where_the_last_piece_ends_when_the_meta4_does_not(
    download_mirrors,
):
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    mirrors.set_meta4(with_size=False)
    us.drop_after = 3 * PIECE  # nl goes on from there with a 206
    nl.corrupt_piece = 7  # the last, short piece
    row = _finish(_start(mirrors))
    assert row["error"] is None
    assert _finished_bytes(mirrors) == mirrors.body
    assert _states(row)[nl.host] == ("dropped", "bad_piece")
    assert fr.requests == [f"bytes={7 * PIECE}-"], fr.requests


def test_a_meta4_with_a_piece_length_of_zero_downloads_as_before(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl"))
    mirrors.origin.meta4 = mirrors.origin.meta4.replace(
        f'<pieces length="{PIECE}"'.encode(), b'<pieces length="0"'
    )
    row = _finish(_start(mirrors))
    assert row["error"] is None
    assert _finished_bytes(mirrors) == mirrors.body


def test_after_a_restart_the_size_saved_with_the_download_ends_the_last_piece(
    download_mirrors,
):
    # The .meta4 gives no size; the record does. The whole file is on disk,
    # its last, short piece wrong: it is checked and fetched again, not taken
    # as finished.
    mirrors = download_mirrors(countries=("us",))
    mirrors.set_meta4(with_size=False)
    body = mirrors.body
    partial = body[: 7 * PIECE] + _flipped(body[7 * PIECE :])
    row = _finish(restart_with_partial(mirrors, partial))
    assert row["error"] is None
    assert _finished_bytes(mirrors) == body
    assert mirrors.mirrors[0].requests == [f"bytes={7 * PIECE}-"]


def test_a_mirror_that_sent_the_start_of_a_bad_piece_is_blamed_when_it_sends_the_rest(
    download_mirrors,
):
    # us breaks off half-way through piece 2, whose first half it sent wrong;
    # nothing else serves, so the retry round comes back to us for the rest.
    # All of piece 2 came from us: us is dropped at once, not asked again.
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.corrupt_piece = 2
    us.drop_after = 2 * PIECE + PIECE // 2
    nl.fail_first = 1
    mirrors.origin.fail_status = 503
    row = _finish(_start(mirrors))
    assert row["error"] is None
    assert _finished_bytes(mirrors) == mirrors.body
    assert us.requests == [None, f"bytes={2 * PIECE + PIECE // 2}-"], us.requests
    assert _states(row)[us.host] == ("dropped", "bad_piece")


def test_leaving_after_a_download_finished_keeps_downloads_still_to_resume(
    download_mirrors, monkeypatch
):
    # A finished download stays in the list for a while; it has nothing left
    # to save, so leaving rewrites nothing.
    import json

    import zimi.server as srv

    monkeypatch.setattr(lib, "_exiting", False)
    mirrors = download_mirrors(countries=("us",))
    _finish(_start(mirrors))
    path = os.path.join(srv.ZIMI_DATA_DIR, "downloads.json")
    pending = {"pending": [{"url": "https://download.kiwix.org/zim/a_2026-01.zim", "filename": "a_2026-01.zim"}]}
    with open(path, "w") as f:
        json.dump(pending, f)
    lib.note_exiting()
    with open(path) as f:
        assert json.load(f) == pending
