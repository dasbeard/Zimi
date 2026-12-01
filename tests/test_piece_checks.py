"""Piece checks: each piece of a download is checked against the SHA-1 its
.meta4 publishes, whichever download mirror sent it.

Driven end to end against fake download mirrors
(tests/download_mirrors_fixture.py): a download is started the way the catalog
starts one, and the tests read the downloads status, which bytes land, and
what each mirror was asked for. The fake ZIMs are far under the probe's size
threshold, so mirrors are tried in Kiwix's order.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import zimi.library as lib  # noqa: E402
from download_mirrors_fixture import (  # noqa: E402,F401
    PIECE,
    download_mirrors,
    download_status,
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
