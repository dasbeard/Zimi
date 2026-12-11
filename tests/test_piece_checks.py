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
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import zimi.library as lib  # noqa: E402
from download_mirrors_fixture import (  # noqa: E402,F401
    PIECE,
    download_mirrors,
    fake_zim,
    download_status,
    restart_held_at_its_meta4,
    restart_paused_in_its_check,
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


def _pending_on_disk():
    import json

    with open(lib._pending_downloads_path()) as f:
        return json.load(f)


def _write_pending(*entries):
    import json

    with open(lib._pending_downloads_path(), "w") as f:
        json.dump({"pending": list(entries)}, f)


# A pending download as a stopped Zimi leaves it, for a file no test serves.
_ELSEWHERE = {"url": "https://download.kiwix.org/zim/a_2026-01.zim", "filename": "a_2026-01.zim"}


def _kept_for_a_later_run(monkeypatch, entry):
    """Zimi restarted offline: `entry` waits in the pending downloads for a
    run that may use the internet. Back online once this returns."""
    _write_pending(entry)
    monkeypatch.setenv("ZIMI_OFFLINE", "1")
    assert lib.resume_pending_downloads() == 0
    monkeypatch.delenv("ZIMI_OFFLINE")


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
    mirrors.set_meta4(with_pieces=False, with_sha256=False)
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
    # With no whole-file sha-256 in the .meta4 to say otherwise:
    mirrors.set_meta4(with_sha256=False)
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
    from download_mirrors_fixture import manage_post

    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    body = mirrors.body
    partial = body[:PIECE] + _flipped(body[PIECE : 2 * PIECE]) + body[2 * PIECE : 4 * PIECE + PIECE // 2]
    dl_id = restart_paused_in_its_check(mirrors, partial)  # a record with no verified_bytes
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
        if path == lib._pending_downloads_path():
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
    began = time.monotonic()
    _finish(_start(mirrors))
    ran = time.monotonic() - began
    during = [v for v in saved if v and v < len(body)]
    assert len(set(during)) >= 2, f"saved only {saved} while it ran"
    # One save per 0.3 s it ran, however slow the machine: not one per piece.
    assert len(during) <= ran / lib.VERIFIED_SAVE_SECONDS + 2, f"{len(during)} saves in {ran:.1f} s"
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
    monkeypatch.setattr(lib, "_exiting", False)
    _write_pending(_ELSEWHERE)
    lib.note_exiting()
    assert _pending_on_disk() == {"pending": [_ELSEWHERE]}


def test_cancelling_during_the_check_stops_it(download_mirrors):
    mirrors = download_mirrors(countries=("us",))
    partial = mirrors.body[: 4 * PIECE]
    dl_id = restart_paused_in_its_check(mirrors, partial)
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
    # Checksums for the first six of the eight pieces only, and none for the
    # whole file.
    mirrors.set_meta4(with_sha256=False)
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
    monkeypatch.setattr(lib, "_exiting", False)
    mirrors = download_mirrors(countries=("us",))
    _finish(_start(mirrors))
    _write_pending(_ELSEWHERE)
    lib.note_exiting()
    assert _pending_on_disk() == {"pending": [_ELSEWHERE]}


def test_saved_verified_bytes_past_a_partial_cut_inside_a_piece_go_on_from_that_piece(
    download_mirrors,
):
    # A crash cut the partial half-way through piece 2, short of what the
    # record says was verified. Piece 2 is checked whole, its first half from
    # disk: the mirror that sends the second half is not blamed for it.
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    cut = 2 * PIECE + PIECE // 2
    row = _finish(restart_with_partial(mirrors, mirrors.body[:cut], verified_bytes=5 * PIECE))
    assert row["error"] is None
    assert _finished_bytes(mirrors) == mirrors.body
    assert us.requests == [f"bytes={cut}-"], us.requests
    assert all(r["state"] != "dropped" for r in row["mirrors"])


def _partial_reads(monkeypatch, mirrors):
    """How many times the download opens its partial file to read it back."""
    import builtins

    reads = []
    real = builtins.open

    def counting(path, mode="r", *a, **k):
        if str(path).endswith(mirrors.filename + ".tmp") and "r" in mode and "+" not in mode:
            reads.append(path)
        return real(path, mode, *a, **k)

    monkeypatch.setattr(lib, "open", counting, raising=False)
    return reads


def test_a_partial_from_before_piece_checks_is_read_back_once_whichever_mirrors_follow(
    download_mirrors, monkeypatch
):
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.fail_status = 503  # the next mirror goes on from the same partial
    mirrors.set_meta4(with_sha256=False)  # its hash would read the whole file once more
    reads = _partial_reads(monkeypatch, mirrors)
    row = _finish(restart_with_partial(mirrors, mirrors.body[: 4 * PIECE]))
    assert row["error"] is None
    assert _finished_bytes(mirrors) == mirrors.body
    assert nl.requests == [f"bytes={4 * PIECE}-"], nl.requests
    assert len(reads) == 1, f"the partial was read back {len(reads)} times"


def test_a_partial_from_before_piece_checks_has_its_check_saved_once_done(
    download_mirrors, monkeypatch
):
    monkeypatch.setattr(lib, "VERIFIED_SAVE_SECONDS", 3600.0)  # never by the timer
    saved = _saved_verified_bytes(monkeypatch)
    mirrors = download_mirrors(countries=("us",))
    dl_id, gate = restart_held_at_its_meta4(mirrors, mirrors.body[: 4 * PIECE + PIECE // 2])
    gate.set()
    _finish(dl_id)
    assert 4 * PIECE in saved, f"the check was never saved: {saved}"


def test_a_mirror_that_starts_the_file_again_saves_that_nothing_is_verified_yet(
    download_mirrors, monkeypatch
):
    # A crash before the next timer save must not leave the record trusting
    # bytes the new start has already written over.
    monkeypatch.setattr(lib, "VERIFIED_SAVE_SECONDS", 3600.0)  # never by the timer
    saved = _saved_verified_bytes(monkeypatch)
    mirrors = download_mirrors(countries=("us",))
    mirrors.mirrors[0].no_range = True
    row = _finish(restart_with_partial(mirrors, mirrors.body[: 3 * PIECE], verified_bytes=3 * PIECE))
    assert row["error"] is None
    assert _finished_bytes(mirrors) == mirrors.body
    assert 0 in saved, f"the start again was never saved: {saved}"


def test_a_whole_file_sent_with_no_length_still_has_its_last_short_piece_checked(
    download_mirrors,
):
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.no_length = True
    us.corrupt_piece = 7  # the last, short piece
    row = _finish(_start(mirrors))
    assert row["error"] is None
    assert _finished_bytes(mirrors) == mirrors.body
    assert _states(row)[us.host] == ("dropped", "bad_piece")
    assert nl.requests == [f"bytes={7 * PIECE}-"], nl.requests


def test_a_mirror_that_sent_none_of_a_piece_is_not_blamed_for_its_start(download_mirrors):
    # The first half of piece 2 is wrong and from before the restart. us
    # answers, then hangs up before sending a byte; in the retry round it
    # sends the rest of piece 2. It sent only half the piece, so it is not
    # dropped: the piece is fetched again whole.
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    body = mirrors.body
    cut = 2 * PIECE + PIECE // 2
    partial = body[: 2 * PIECE] + _flipped(body[2 * PIECE : cut])
    us.hang_up = True
    nl.fail_first = 1
    mirrors.origin.fail_status = 503
    row = _finish(restart_with_partial(mirrors, partial, verified_bytes=2 * PIECE))
    assert row["error"] is None
    assert _finished_bytes(mirrors) == body
    assert us.requests == [f"bytes={cut}-", f"bytes={cut}-", f"bytes={2 * PIECE}-"], us.requests
    assert all(r["state"] != "dropped" for r in row["mirrors"])


def test_a_meta4_download_whose_meta4_cannot_be_read_still_fails_with_a_generic_error(
    download_mirrors,
):
    mirrors = download_mirrors(countries=("us",))
    mirrors.origin.meta4 = b"not a metalink"  # so only the direct URL is left
    mirrors.origin.fail_status = 503
    row = _finish(_start(mirrors))
    assert row["error"]
    for detail in ("127.0.0.1", "503", "HTTP", "Last"):
        assert detail not in row["error"], f"{detail!r} in {row['error']!r}"


def test_a_download_kept_for_a_later_run_stays_in_the_file_while_others_come_and_go(
    download_mirrors, monkeypatch
):
    # Zimi restarted offline: the pending download waits for a run that may
    # use the internet. Downloads started and finished meanwhile, and their
    # saves, leave it there.
    monkeypatch.setattr(lib, "VERIFIED_SAVE_SECONDS", 0.1)
    _kept_for_a_later_run(monkeypatch, _ELSEWHERE)
    mirrors = download_mirrors(countries=("us",))
    mirrors.mirrors[0].chunk_delay = 0.01
    assert _finish(_start(mirrors))["error"] is None
    assert _pending_on_disk() == {"pending": [_ELSEWHERE]}


def test_leaving_while_the_download_list_is_held_does_not_hang(download_mirrors, monkeypatch):
    import threading

    monkeypatch.setattr(lib, "_exiting", False)
    held, release = threading.Event(), threading.Event()

    def hold():
        with lib._download_lock:
            held.set()
            release.wait(30)

    threading.Thread(target=hold, daemon=True).start()
    assert held.wait(5)
    leaving = threading.Thread(target=lib.note_exiting, daemon=True)
    try:
        leaving.start()
        leaving.join(10)
        assert not leaving.is_alive(), "leaving waited on the held list"
    finally:
        release.set()
        leaving.join(10)


def test_the_check_of_a_partial_says_how_far_it_has_got(download_mirrors, monkeypatch):
    monkeypatch.setattr(lib, "_SHA_CHUNK", PIECE)  # a read per piece
    mirrors = download_mirrors(countries=("us",))
    dl_id, gate = restart_held_at_its_meta4(mirrors, mirrors.body[: 4 * PIECE])
    seen = []
    real_wait = lib._wait_while_paused

    def wait(dl):  # before each read of the check
        if dl.get("checking"):
            seen.append(download_status(dl_id)["downloaded_bytes"])
        return real_wait(dl)

    monkeypatch.setattr(lib, "_wait_while_paused", wait)
    gate.set()
    assert _finish(dl_id)["error"] is None
    assert seen[1:] == [PIECE, 2 * PIECE, 3 * PIECE], seen


def test_a_download_kept_for_a_later_run_and_started_again_is_gone_once_it_finishes(
    download_mirrors, monkeypatch
):
    mirrors = download_mirrors(countries=("us",))
    _kept_for_a_later_run(monkeypatch, {"url": mirrors.meta4_url, "filename": mirrors.filename})
    dl_id = _start(mirrors)
    assert _finish(dl_id)["error"] is None
    # The finished row leaves the list an hour on; the next save still has
    # nothing to keep.
    lib._active_downloads[dl_id]["started"] -= 7200
    lib._get_downloads()
    assert dl_id not in lib._active_downloads
    lib._save_pending_downloads()
    assert _pending_on_disk() == {"pending": []}


def test_a_mirror_that_starts_the_file_again_is_blamed_for_every_piece_it_sends(
    download_mirrors,
):
    # The partial ends half-way through piece 2, its tail from before the
    # restart. us ignores the Range and sends the whole file, piece 2 wrong:
    # all of it is us's, so us is dropped at once and nl sends the rest.
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    cut = 2 * PIECE + PIECE // 2
    us.no_range = True
    us.corrupt_piece = 2
    row = _finish(restart_with_partial(mirrors, mirrors.body[:cut], verified_bytes=2 * PIECE))
    assert row["error"] is None
    assert _finished_bytes(mirrors) == mirrors.body
    assert us.requests == [f"bytes={cut}-"], us.requests
    assert nl.requests == [f"bytes={2 * PIECE}-"], nl.requests
    assert _states(row)[us.host] == ("dropped", "bad_piece")


def test_a_mirror_cut_off_inside_a_piece_begun_before_the_restart_is_not_blamed_for_its_start(
    download_mirrors,
):
    # The first half of piece 4 is wrong and from before the restart. us
    # sends part of the second half, breaks off, and in the retry round sends
    # the rest: the piece is still partly someone else's, so it is fetched
    # again whole and no one is dropped.
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    body = mirrors.body
    cut = 4 * PIECE + PIECE // 2
    partial = body[: 4 * PIECE] + _flipped(body[4 * PIECE : cut])
    us.drop_after = PIECE // 4
    nl.fail_first = 1
    mirrors.origin.fail_status = 503
    row = _finish(restart_with_partial(mirrors, partial, verified_bytes=4 * PIECE))
    assert row["error"] is None
    assert _finished_bytes(mirrors) == body
    assert us.requests[:2] == [f"bytes={cut}-", f"bytes={cut + PIECE // 4}-"], us.requests
    assert f"bytes={4 * PIECE}-" in us.requests + nl.requests
    assert all(r["state"] != "dropped" for r in row["mirrors"]), _states(row)


def test_going_on_from_a_partial_whose_check_found_nothing_new_saves_nothing(
    download_mirrors, monkeypatch
):
    # The partial ends inside a piece: each mirror tried checks that piece
    # again, but no more is verified, so the file is not written again.
    monkeypatch.setattr(lib, "VERIFIED_SAVE_SECONDS", 3600.0)  # never by the timer
    saved = _saved_verified_bytes(monkeypatch)
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.fail_status = 503
    dl_id, gate = restart_held_at_its_meta4(
        mirrors, mirrors.body[: 4 * PIECE + PIECE // 2], verified_bytes=4 * PIECE
    )
    resumed = len(saved)
    gate.set()
    assert _finish(dl_id)["error"] is None
    assert nl.requests == [f"bytes={4 * PIECE + PIECE // 2}-"], nl.requests
    assert saved[resumed:] == [], f"saved again with nothing new verified: {saved[resumed:]}"


def test_once_the_piece_begun_before_the_restart_passes_the_mirror_owns_what_it_sends_next(
    download_mirrors,
):
    # Piece 2 is half on disk from before the restart, and good. us finishes
    # it, sends half of piece 3 wrong and breaks off; in the retry round it
    # sends the rest of piece 3. All of piece 3 came from us: us is dropped.
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    cut = 2 * PIECE + PIECE // 2
    us.corrupt_piece = 3
    us.drop_after = PIECE
    nl.fail_first = 1
    mirrors.origin.fail_status = 503
    row = _finish(restart_with_partial(mirrors, mirrors.body[:cut], verified_bytes=2 * PIECE))
    assert row["error"] is None
    assert _finished_bytes(mirrors) == mirrors.body
    assert us.requests == [f"bytes={cut}-", f"bytes={cut + PIECE}-"], us.requests
    assert _states(row)[us.host] == ("dropped", "bad_piece")


def test_a_mirror_that_sent_the_start_of_a_piece_another_got_wrong_is_not_blamed_for_it(
    download_mirrors,
):
    # us sends half of piece 3 and breaks off; nl sends the next quarter of
    # it wrong and breaks off; in the retry round us sends the rest. Piece 3
    # came from both: it is fetched again whole, and us is not dropped.
    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    us.drop_after = PIECE + PIECE // 2
    nl.corrupt_at = 3 * PIECE + PIECE // 2
    nl.drop_after = PIECE // 4
    mirrors.origin.fail_status = 503
    row = _finish(restart_with_partial(mirrors, mirrors.body[: 2 * PIECE], verified_bytes=2 * PIECE))
    assert nl.requests[0] == f"bytes={3 * PIECE + PIECE // 2}-", nl.requests
    assert us.requests[:2] == [f"bytes={2 * PIECE}-", f"bytes={3 * PIECE + 3 * PIECE // 4}-"], us.requests
    assert f"bytes={3 * PIECE}-" in us.requests, us.requests
    assert _states(row)[us.host][0] != "dropped", _states(row)


# ── the whole file against the .meta4's sha-256 ──


def _a_partial_damaged_inside_its_verified_bytes(body):
    """Piece 1 damaged on disk (after it was verified), and piece 3, past the
    verified bytes, too."""
    return (
        body[:PIECE]
        + _flipped(body[PIECE : 2 * PIECE])
        + body[2 * PIECE : 3 * PIECE]
        + _flipped(body[3 * PIECE : 4 * PIECE])
    )


def test_a_file_damaged_inside_its_verified_bytes_is_caught_by_its_sha256_and_mended_before_it_is_installed(
    download_mirrors,
):
    import zimi.server as srv

    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    body = mirrors.body
    partial = _a_partial_damaged_inside_its_verified_bytes(body)
    row = _finish(restart_with_partial(mirrors, partial, verified_bytes=3 * PIECE))
    assert row["error"] is None, row["error"]
    assert _finished_bytes(mirrors) == body
    assert not os.path.exists(os.path.join(srv.ZIM_DIR, mirrors.filename + ".tmp"))
    # The rest after the verified bytes, then everything from the bad piece on.
    assert us.requests == [f"bytes={3 * PIECE}-", f"bytes={PIECE}-"], (us.requests, nl.requests)
    # Damaged on this disk: no download mirror sent it, and none is dropped.
    assert all(r["state"] != "dropped" for r in row["mirrors"])


def test_a_file_that_never_matches_its_sha256_fails_with_a_generic_error_and_is_not_installed(
    download_mirrors,
):
    import zimi.server as srv

    mirrors = download_mirrors(countries=("us", "nl"))
    us, nl = mirrors.mirrors
    mirrors.set_meta4(sha256="0" * 64)
    row = _finish(_start(mirrors))
    assert row["error"] == "Download failed"
    assert not os.path.exists(os.path.join(srv.ZIM_DIR, mirrors.filename))
    # Every piece passed: nothing to fetch again.
    assert (us.requests, nl.requests) == ([None], [])


def test_a_file_mended_by_its_piece_checks_that_still_does_not_match_its_sha256_fails(
    download_mirrors,
):
    import zimi.server as srv

    mirrors = download_mirrors(countries=("us",))
    mirrors.set_meta4(sha256="0" * 64)
    partial = _a_partial_damaged_inside_its_verified_bytes(mirrors.body)
    row = _finish(restart_with_partial(mirrors, partial, verified_bytes=3 * PIECE))
    assert row["error"] == "Download failed"
    assert not os.path.exists(os.path.join(srv.ZIM_DIR, mirrors.filename))
    # Mended once, from the bad piece on, and no more.
    assert mirrors.mirrors[0].requests == [f"bytes={3 * PIECE}-", f"bytes={PIECE}-"]


def test_a_file_whose_pieces_cannot_say_where_it_is_wrong_fails_with_a_generic_error(
    download_mirrors,
):
    import zimi.server as srv

    mirrors = download_mirrors(countries=("us",))
    mirrors.set_meta4(sha256="0" * 64, with_pieces=False)
    row = _finish(_start(mirrors))
    assert row["error"] == "Download failed"
    assert not os.path.exists(os.path.join(srv.ZIM_DIR, mirrors.filename))
    assert mirrors.mirrors[0].requests == [None]


def _sources_fail_once_it_is_hashed(monkeypatch, mirrors):
    """From the moment the download hashes its finished file, every source of
    `mirrors` answers 503: a network outage while the file is mended."""
    real = lib._sha256_of

    def failing(dl, path):
        for m in [mirrors.origin, *mirrors.mirrors]:
            m.fail_status = 503
        return real(dl, path)

    monkeypatch.setattr(lib, "_sha256_of", failing)


def test_a_file_whose_mending_finds_no_source_keeps_its_partial_and_retry_finishes_it(
    download_mirrors, monkeypatch
):
    # The file does not match its sha-256 and a piece is bad, but no source
    # answers while it is fetched again: a passing outage, so the partial up
    # to the bad piece stays, the error is the generic one, and Retry (the
    # row's button: Download again) goes on from it.
    import zimi.server as srv
    from download_mirrors_fixture import manage_post

    mirrors = download_mirrors(countries=("us",))
    us = mirrors.mirrors[0]
    partial = _a_partial_damaged_inside_its_verified_bytes(mirrors.body)
    _sources_fail_once_it_is_hashed(monkeypatch, mirrors)
    row = _finish(restart_with_partial(mirrors, partial, verified_bytes=3 * PIECE))
    assert row["error"] == "Download failed"
    tmp = os.path.join(srv.ZIM_DIR, mirrors.filename + ".tmp")
    assert os.path.exists(tmp), "the partial was deleted"
    assert os.path.getsize(tmp) == PIECE, "the partial was not kept up to its bad piece"
    assert not os.path.exists(os.path.join(srv.ZIM_DIR, mirrors.filename))
    for m in [mirrors.origin, us]:
        m.fail_status = None
    del us.requests[:]
    again = manage_post("/manage/download", url=mirrors.meta4_url)["id"]
    row = _finish(again)
    assert row["error"] is None, row["error"]
    assert _finished_bytes(mirrors) == mirrors.body
    assert us.requests == [f"bytes={PIECE}-"], us.requests


def _ended_by_a_mending_outage(download_mirrors, monkeypatch):
    """A download whose mending finds no source (as above), ended; its
    mirrors and its row."""
    mirrors = download_mirrors(countries=("us",))
    partial = _a_partial_damaged_inside_its_verified_bytes(mirrors.body)
    _sources_fail_once_it_is_hashed(monkeypatch, mirrors)
    return mirrors, _finish(restart_with_partial(mirrors, partial, verified_bytes=3 * PIECE))


def test_a_mending_outage_is_logged_as_a_passing_failure_without_a_traceback(download_mirrors, monkeypatch, caplog):
    import logging

    with caplog.at_level(logging.INFO, logger="zimi"):
        mirrors, row = _ended_by_a_mending_outage(download_mirrors, monkeypatch)
    assert row["error"] == "Download failed"
    said = [r for r in caplog.records if mirrors.filename in r.getMessage() and r.levelno >= logging.WARNING]
    assert said, caplog.text
    assert [r.levelno for r in said if "failed" in r.getMessage()] == [logging.WARNING], caplog.text
    assert not [r for r in said if r.exc_info], "a passing outage was logged with a traceback"


def test_a_failure_that_is_not_an_outage_keeps_its_traceback_in_the_log(download_mirrors, caplog):
    import logging

    mirrors = download_mirrors(countries=("us",))
    mirrors.set_meta4(sha256="0" * 64)
    with caplog.at_level(logging.INFO, logger="zimi"):
        row = _finish(_start(mirrors))
    assert row["error"] == "Download failed"
    assert [r for r in caplog.records if r.levelno == logging.ERROR and r.exc_info], caplog.text


def test_after_a_mending_outage_the_row_shows_the_partial_kept(download_mirrors, monkeypatch):
    import zimi.server as srv

    mirrors, row = _ended_by_a_mending_outage(download_mirrors, monkeypatch)
    assert os.path.getsize(os.path.join(srv.ZIM_DIR, mirrors.filename + ".tmp")) == PIECE
    assert row["downloaded_bytes"] == PIECE, row


def _held_at_its_hash(monkeypatch, mirrors):
    """Hold the download of `mirrors` as it opens its finished file to hash it
    (no other read of a fresh download opens it), until the returned Event is
    set."""
    import builtins
    import threading

    real = builtins.open
    go_on = threading.Event()

    def held(path, mode="r", *a, **k):
        if str(path).endswith(mirrors.filename + ".tmp") and mode == "rb":
            go_on.wait(30)
        return real(path, mode, *a, **k)

    monkeypatch.setattr(lib, "open", held, raising=False)
    return go_on


def test_the_row_says_checking_while_the_whole_file_is_hashed(download_mirrors, monkeypatch):
    mirrors = download_mirrors(countries=("us",))
    go_on = _held_at_its_hash(monkeypatch, mirrors)
    dl_id = _start(mirrors)
    try:
        assert wait_for(lambda: download_status(dl_id)["checking"], timeout=30), "the row never said checking"
        row = download_status(dl_id)
        assert row["downloaded_bytes"] == len(mirrors.body) and not row["done"]
        assert not os.path.exists(os.path.join(_zim_dir(), mirrors.filename)), "installed before its hash"
    finally:
        go_on.set()
    row = _finish(dl_id)
    assert not row["checking"] and row["error"] is None
    assert _finished_bytes(mirrors) == mirrors.body


def test_cancelling_while_the_whole_file_is_hashed_installs_nothing(download_mirrors, monkeypatch):
    mirrors = download_mirrors(countries=("us",))
    go_on = _held_at_its_hash(monkeypatch, mirrors)
    dl_id = _start(mirrors)
    try:
        assert wait_for(lambda: download_status(dl_id)["checking"], timeout=30), "the row never said checking"
        lib._cancel_download(dl_id)
    finally:
        go_on.set()
    assert _finish(dl_id)["error"] == "Cancelled"
    assert not os.path.exists(os.path.join(_zim_dir(), mirrors.filename))


def _zim_dir():
    import zimi.server as srv

    return srv.ZIM_DIR


# ── a kill, and the restart after it ──


def _killed_and_restarted(mirrors, dl_id):
    """Zimi killed (no stop-time save) while `dl_id` runs, then started
    again: the pending-downloads file and the partial as the kill left them,
    then the restart's resume. Returns the record the kill left, the length
    of the partial, and the resumed download's id."""
    import json

    import zimi.server as srv

    tmp = os.path.join(srv.ZIM_DIR, mirrors.filename + ".tmp")
    with open(lib._pending_downloads_path(), "rb") as f:
        saved = f.read()
    with open(tmp, "rb") as f:
        partial = f.read()
    # The killed run's thread goes, leaving nothing of its own behind.
    assert lib._cancel_download(dl_id)[0] == "cancelling"
    assert wait_for(lambda: download_status(dl_id)["done"]), "never stopped"
    with open(lib._pending_downloads_path(), "wb") as f:
        f.write(saved)
    with open(tmp, "wb") as f:
        f.write(partial)
    for m in mirrors.mirrors:
        m.requests.clear()
    (record,) = json.loads(saved)["pending"]
    assert lib.resume_pending_downloads() == 1
    resumed = next(i for i, d in lib._active_downloads.items() if d["filename"] == mirrors.filename and not d["done"])
    return record, len(partial), resumed


def test_a_mirror_dropped_for_a_bad_piece_is_not_asked_again_after_a_restart(download_mirrors):
    mirrors = download_mirrors(countries=("us", "nl"), body=fake_zim(n_pieces=24))
    us, nl = mirrors.mirrors
    us.corrupt_piece = 2
    nl.chunk_delay = 0.05  # long enough to be killed on it
    dl_id = _start(mirrors)
    assert wait_for(lambda: download_status(dl_id)["downloaded_bytes"] >= 6 * PIECE), "never ran on nl"
    assert _states(download_status(dl_id))[us.host] == ("dropped", "bad_piece")
    _, _, resumed = _killed_and_restarted(mirrors, dl_id)
    nl.chunk_delay = 0
    row = _finish(resumed)
    assert row["error"] is None, row["error"]
    assert us.requests == [], "a dropped mirror was asked again after the restart"
    assert _states(row)[us.host] == ("dropped", "bad_piece")
    assert _finished_bytes(mirrors) == mirrors.body


def _dropped_then_restarted(download_mirrors):
    """us dropped for a bad piece, then a kill while nl sends the rest, and
    the restart. Returns the mirrors and the resumed download's id; nl
    answers 503 from the restart on."""
    mirrors = download_mirrors(countries=("us", "nl"), body=fake_zim(n_pieces=24))
    us, nl = mirrors.mirrors
    us.corrupt_piece = 2
    nl.chunk_delay = 0.05  # long enough to be killed on it
    dl_id = _start(mirrors)
    assert wait_for(lambda: download_status(dl_id)["downloaded_bytes"] >= 6 * PIECE), "never ran on nl"
    assert _states(download_status(dl_id))[us.host] == ("dropped", "bad_piece")
    nl.fail_status = 503  # its reply under way goes on; whatever it is asked next fails
    _, _, resumed = _killed_and_restarted(mirrors, dl_id)
    return mirrors, resumed


def test_after_a_restart_a_dropped_mirror_is_passed_over_for_the_direct_url(download_mirrors):
    mirrors, resumed = _dropped_then_restarted(download_mirrors)
    us, nl = mirrors.mirrors
    row = _finish(resumed)
    assert row["error"] is None, row["error"]
    assert us.requests == [], "a dropped mirror was asked again after the restart"
    assert mirrors.origin.requests, "the direct URL was never tried"
    assert _finished_bytes(mirrors) == mirrors.body


def test_after_a_restart_with_every_other_source_failing_a_dropped_mirror_is_still_not_asked(download_mirrors):
    import zimi.server as srv

    mirrors, resumed = _dropped_then_restarted(download_mirrors)
    us, nl = mirrors.mirrors
    mirrors.origin.fail_status = 503
    row = _finish(resumed)
    assert row["error"], "the download did not fail"
    for detail in ("127.0.0.1", "503", "HTTP", "piece", "Last"):
        assert detail not in row["error"], f"{detail!r} in {row['error']!r}"
    assert us.requests == [], "a dropped mirror was asked again after the restart"
    assert os.path.exists(os.path.join(srv.ZIM_DIR, mirrors.filename + ".tmp")), "the partial was deleted"


def test_retry_after_every_source_failed_may_use_a_mirror_dropped_before(download_mirrors):
    # Retry (the row's button: Download again) starts with a clean slate:
    # nothing dropped, so us, the only source that answers, sends the rest.
    from download_mirrors_fixture import manage_post

    mirrors, resumed = _dropped_then_restarted(download_mirrors)
    us, nl = mirrors.mirrors
    mirrors.origin.fail_status = 503
    row = _finish(resumed)
    assert row["error"], "the download did not fail"
    assert us.requests == [], "a dropped mirror was asked again after the restart"
    row = _finish(manage_post("/manage/download", url=mirrors.meta4_url)["id"])
    assert row["error"] is None, row["error"]
    assert us.requests, "Retry never asked the mirror dropped before"
    assert _states(row)[us.host][0] != "dropped"
    assert _finished_bytes(mirrors) == mirrors.body


def test_after_a_kill_the_restart_checks_again_at_most_the_bytes_verified_since_the_last_save(
    download_mirrors, monkeypatch
):
    every = 4 * PIECE
    monkeypatch.setattr(lib, "VERIFIED_SAVE_BYTES", every, raising=False)
    monkeypatch.setattr(lib, "VERIFIED_SAVE_SECONDS", 3600.0)  # never by the timer
    saved = _saved_verified_bytes(monkeypatch)
    mirrors = download_mirrors(countries=("us",), body=fake_zim(n_pieces=48))
    (us,) = mirrors.mirrors
    us.chunk_delay = 0.02
    dl_id = _start(mirrors)
    assert wait_for(lambda: download_status(dl_id)["downloaded_bytes"] >= 20 * PIECE), "never ran"
    during = [v for v in saved if v]  # the saves of how far it had got, before the kill
    record, have, resumed = _killed_and_restarted(mirrors, dl_id)
    trusted = record["verified_bytes"] or 0
    # Saved every 4 pieces verified: what the restart checks again (from the
    # saved point to the end of the partial) is under that, plus the piece
    # still arriving and a chunk or two read meanwhile.
    assert have - trusted < every + 2 * PIECE, (have, trusted)
    # ...and not after every piece.
    assert len(during) <= have // every + 2, during
    us.chunk_delay = 0
    row = _finish(resumed)
    assert row["error"] is None, row["error"]
    assert _finished_bytes(mirrors) == mirrors.body
