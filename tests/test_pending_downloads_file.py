"""The pending downloads file (downloads.json): Zimi starts whatever it holds.

A file that cannot be parsed (nested too deep for json, the wrong shape, a
field in a shape Zimi never saves, a number past what Python reads) is
corrupt: Zimi starts and serves anyway, says so once in its log, and moves it
aside as downloads.json.corrupt before anything writes over it, so the pending
downloads in it can still be recovered by hand. As Zimi cannot tell which
downloads it listed, every partial download is kept for that run. Driven
against a real `zimi serve` started with that file in its data directory.
"""

import json
import os
import subprocess
import sys
import time
import urllib.request

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from serve_ready import wait_for_ready  # noqa: E402

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

CORRUPT = {
    "nested too deep": b'{"pending": ' + b"[" * 200000 + b"]" * 200000 + b"}",
    "a pending entry that is not a record": b'{"pending": [1]}',
    "pending that is not a list": b'{"pending": "x"}',
    "a list": b"[]",
    "a filename that is not text": b'{"pending": [{"filename": [1]}]}',
    "a number past what Python reads": (
        b'{"pending": [{"url": "https://download.kiwix.org/zim/a.zim", "filename": "a_2026-01.zim",'
        b' "probed": {"https://mirror.example/a.zim": {"bps": ' + b"9" * 5000 + b', "measured_at": 0}}}]}'
    ),
}


def _record(**fields):
    """A pending download as Zimi saves one, with `fields` changed."""
    return {
        "url": "https://download.kiwix.org/zim/a_2026-01.zim.meta4",
        "filename": "a_2026-01.zim",
        "size_bytes": 1000,
        "source": "",
        "peer_name": "",
        "sha256": None,
        "verified_bytes": None,
        "mirror": None,
        "mirror_locked": False,
        "probed": {},
        **fields,
    }


# A field the resume reads, in a shape Zimi never saves: the whole file is
# corrupt, rather than that one download failing to resume or the resume
# raising.
BAD_FIELDS = {
    "a url that is not text": {"url": [1]},
    "a size that is not a number": {"size_bytes": "big"},
    "a size past what a float holds": {"size_bytes": float("inf")},  # saved as 1e400 reads back as this
    "a negative size": {"size_bytes": -1},
    "a size that is true": {"size_bytes": True},
    "a source that is not text": {"source": 5},
    "a peer name that is not text": {"peer_name": [1]},
    "a checksum that is not text": {"sha256": 7},
    "a download mirror that is not text": {"mirror": 5},
    "a lock that is not true or false": {"mirror_locked": "yes"},
}
for _name, _fields in BAD_FIELDS.items():
    CORRUPT[_name] = json.dumps({"pending": [_record(**_fields)]}).replace("Infinity", "1e400").encode()


def _serve(tmp_path, downloads_json, partials=None, env=None, data_made=False):
    """Start `zimi serve` with `downloads_json` as its pending downloads
    file and `partials` ({name of a .zim.tmp file: its age in hours}) in its
    library; (process, its port, its data directory, its log path)."""
    zims, data = tmp_path / "zims", tmp_path / "data"
    zims.mkdir()
    if not data_made:
        data.mkdir()
    for name, hours in (partials or {}).items():
        (zims / name).write_bytes(b"part of a download")
        then = time.time() - hours * 3600
        os.utime(zims / name, (then, then))
    (data / "downloads.json").write_bytes(downloads_json)
    log = tmp_path / "serve.log"
    env = {
        **os.environ,
        "ZIM_DIR": str(zims),
        "ZIMI_DATA_DIR": str(data),
        "ZIMI_AUTO_UPDATE": "0",
        "ZIMI_TORRENT": "0",
        "ZIMI_PEER_DISCOVERY": "0",
        "ZIMI_OFFLINE": "1",  # nothing it resumes may reach the internet
        "PYTHONUNBUFFERED": "1",
        **(env or {}),
    }
    with open(log, "wb") as out:
        proc = subprocess.Popen(
            [sys.executable, "-m", "zimi", "serve", "--port", "0"],
            cwd=REPO_ROOT, env=env, stdout=out, stderr=subprocess.STDOUT,
        )
    return proc, wait_for_ready(proc, log), data, log


def _stop(proc):
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(5)


@pytest.mark.parametrize("saved", list(CORRUPT.values()), ids=list(CORRUPT))
def test_a_corrupt_pending_downloads_file_never_stops_zimi_starting_and_is_kept(tmp_path, saved):
    proc, port, data, log = _serve(tmp_path, saved)
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=10) as resp:
            assert resp.status == 200
        # The resume, in the background, has read the file too by now.
        time.sleep(2)
    finally:
        _stop(proc)
    said = log.read_text(encoding="utf-8", errors="replace")
    assert "Traceback" not in said, said[-3000:]
    warnings = [line for line in said.splitlines() if "downloads.json" in line]
    assert len(warnings) == 1, said[-3000:]
    assert (data / "downloads.json.corrupt").read_bytes() == saved, "the unreadable file was not kept"


@pytest.mark.parametrize(
    "saved",
    [
        b'{"pending": []}',
        b"{}",
        b'{"pending": [{"url": "https://download.kiwix.org/zim/a_2026-01.zim"}]}',
        json.dumps({"pending": [_record()]}).encode(),
        json.dumps({"pending": [_record(size_bytes=None, verified_bytes=4096, mirror="https://m.example/a.zim",
                                        mirror_locked=True, sha256="ab" * 32, probed=None)]}).encode(),
        json.dumps({"pending": [_record(size_bytes=1000.0)]}).encode(),
        json.dumps({"pending": [_record(size_bytes=10**400)]}).encode(),
        # A restart reads these two in any shape, and counts a value that
        # makes no sense as none (test_piece_checks, test_speed_estimates):
        # the file is not corrupt for it.
        json.dumps({"pending": [_record(verified_bytes="x")]}).encode(),
        json.dumps({"pending": [_record(verified_bytes=-5)]}).encode(),
        json.dumps({"pending": [_record(probed=[1])]}).encode(),
        json.dumps({"pending": [_record(probed={"https://m.example/a.zim": 1})]}).encode(),
    ],
    ids=["nothing pending", "no list", "a record with no filename", "a record as Zimi saves it",
         "a record with every optional field set", "a size with a fraction",
         "a size of more bytes than a float holds", "checked bytes that are not a number",
         "negative checked bytes", "probe results that are not a mapping", "a probe result that makes no sense"],
)
def test_a_readable_pending_downloads_file_is_not_set_aside(tmp_path, saved):
    proc, port, data, log = _serve(tmp_path, saved)
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=10) as resp:
            assert resp.status == 200
        time.sleep(2)
    finally:
        _stop(proc)
    assert not (data / "downloads.json.corrupt").exists()
    said = log.read_text(encoding="utf-8", errors="replace")
    assert not [line for line in said.splitlines() if "downloads.json" in line], said[-3000:]


def test_an_unreadable_pending_downloads_file_is_warned_about_and_kept(tmp_path, monkeypatch, caplog):
    import logging

    import zimi.library as lib
    import zimi.server as srv

    monkeypatch.setattr(srv, "ZIMI_DATA_DIR", str(tmp_path))
    saved = CORRUPT["a number past what Python reads"]
    (tmp_path / "downloads.json").write_bytes(saved)
    with caplog.at_level(logging.WARNING, logger="zimi"):
        assert lib.resume_pending_downloads() == 0
    assert [r for r in caplog.records if r.levelno == logging.WARNING and "downloads.json" in r.getMessage()]
    assert (tmp_path / "downloads.json.corrupt").read_bytes() == saved


def test_a_pending_downloads_file_that_cannot_be_opened_is_set_aside(tmp_path, monkeypatch, caplog):
    # Not a file at all: it is moved aside, so the next save can write one.
    import logging

    import zimi.library as lib
    import zimi.server as srv

    monkeypatch.setattr(srv, "ZIMI_DATA_DIR", str(tmp_path))
    (tmp_path / "downloads.json").mkdir()
    with caplog.at_level(logging.WARNING, logger="zimi"):
        assert lib.resume_pending_downloads() == 0
    assert [r for r in caplog.records if r.levelno == logging.WARNING and "downloads.json" in r.getMessage()]
    assert (tmp_path / "downloads.json.corrupt").is_dir()
    assert (tmp_path / "downloads.json").is_file(), "the resume's save could not write the file"


def test_a_directory_at_the_pending_downloads_file_is_set_aside_where_opening_it_is_refused(
    tmp_path, monkeypatch, caplog
):
    # Windows refuses to open a directory with PermissionError, not
    # IsADirectoryError: it is still not a file, so it is still moved aside
    # rather than held for the run (when no save could ever write the file).
    import builtins
    import logging

    import zimi.library as lib
    import zimi.server as srv

    monkeypatch.setattr(srv, "ZIMI_DATA_DIR", str(tmp_path))
    (tmp_path / "downloads.json").mkdir()
    real_open = builtins.open

    def windows_open(path, *args, **kwargs):
        if os.path.isdir(path):
            raise PermissionError(13, "Permission denied", str(path))
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(lib, "open", windows_open, raising=False)
    with caplog.at_level(logging.WARNING, logger="zimi"):
        assert lib.resume_pending_downloads() == 0
    assert [r for r in caplog.records if r.levelno == logging.WARNING and "corrupt" in r.getMessage()]
    assert (tmp_path / "downloads.json.corrupt").is_dir()
    assert (tmp_path / "downloads.json").is_file(), "the resume's save could not write the file"


def test_a_corrupt_pending_downloads_file_that_cannot_be_set_aside_is_never_written_over(tmp_path):
    # Something already holds the name of the copy, so the file cannot be
    # moved there: Zimi leaves it where it is, and no save that run (the
    # resume's, the one at exit) writes over it.
    saved = CORRUPT["a pending entry that is not a record"]
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "downloads.json.corrupt").mkdir()
    (tmp_path / "data" / "downloads.json.corrupt" / "in the way").write_bytes(b"")
    proc, port, data, log = _serve(tmp_path, saved, data_made=True)
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=10) as resp:
            assert resp.status == 200
        time.sleep(2)  # the resume, in the background, has read the file and saved
    finally:
        _stop(proc)
    assert (data / "downloads.json").read_bytes() == saved, "the unreadable file was written over"
    said = log.read_text(encoding="utf-8", errors="replace")
    assert "Traceback" not in said, said[-3000:]
    assert len([line for line in said.splitlines() if "downloads.json" in line]) == 1, said[-3000:]


def _cleanup_partials(port):
    """What Settings' "clean up partial downloads" removed."""
    req = urllib.request.Request(f"http://127.0.0.1:{port}/manage/cleanup-tmp", data=b"{}", method="POST")
    req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return [r["filename"] for r in json.loads(resp.read())["removed"]]


LISTED = "a_2026-01.zim"
A_LISTED_DOWNLOAD = {"url": "https://download.kiwix.org/zim/a_2026-01.zim.meta4", "filename": LISTED}


def test_a_corrupt_pending_downloads_file_keeps_every_partial_that_run(tmp_path):
    # It lists a download, so its partial is wanted; Zimi cannot tell which
    # others it lists, so it keeps unrelated partials too: an old one the
    # startup sweep would remove, and a young one only the cleanup would.
    saved = json.dumps({"pending": [A_LISTED_DOWNLOAD, 1]}).encode()
    partials = {LISTED + ".tmp": 48, "other_2026-01.zim.tmp": 48, "young_2026-01.zim.tmp": 1}
    proc, port, data, log = _serve(tmp_path, saved, partials, env={"ZIMI_MANAGE_OPEN": "1"})
    try:
        time.sleep(2)  # the resume, in the background, has read the file and saved a new one
        assert _cleanup_partials(port) == []
    finally:
        _stop(proc)
    assert sorted(os.listdir(tmp_path / "zims")) == sorted(partials)


def test_a_readable_pending_downloads_file_keeps_only_its_partials(tmp_path):
    # Against the test above: with a file Zimi can read, the cleanup still
    # removes an old partial no download wants.
    saved = json.dumps({"pending": [A_LISTED_DOWNLOAD]}).encode()
    partials = {LISTED + ".tmp": 48, "other_2026-01.zim.tmp": 48, "young_2026-01.zim.tmp": 1}
    proc, port, data, log = _serve(tmp_path, saved, partials, env={"ZIMI_MANAGE_OPEN": "1"})
    try:
        time.sleep(2)
        assert (tmp_path / "zims" / "young_2026-01.zim.tmp").exists()  # too young for the startup sweep
        assert _cleanup_partials(port) == ["young_2026-01.zim.tmp"]
    finally:
        _stop(proc)
    assert os.listdir(tmp_path / "zims") == [LISTED + ".tmp"]


def _in_process(tmp_path, monkeypatch, downloads_json, partials=()):
    """This process's Zimi with `downloads_json` as its pending downloads
    file and `partials` (.zim.tmp names, two days old) in its library; its
    data directory."""
    import zimi.server as srv

    zims, data = tmp_path / "zims", tmp_path / "data"
    zims.mkdir()
    data.mkdir()
    for name in partials:
        (zims / name).write_bytes(b"part of a download")
        then = time.time() - 48 * 3600
        os.utime(zims / name, (then, then))
    monkeypatch.setattr(srv, "ZIM_DIR", str(zims))
    monkeypatch.setattr(srv, "ZIMI_DATA_DIR", str(data))
    (data / "downloads.json").write_bytes(downloads_json)
    return data


def test_a_pending_downloads_file_zimi_cannot_read_now_is_left_alone(tmp_path, monkeypatch, caplog):
    # A passing failure to read it (no permission, too many open files) is
    # not corruption: the file stays where it is, and as Zimi cannot tell
    # what it lists, every partial is kept.
    import builtins
    import logging

    import zimi.library as lib

    saved = json.dumps({"pending": [A_LISTED_DOWNLOAD]}).encode()
    data = _in_process(tmp_path, monkeypatch, saved, ["other_2026-01.zim.tmp"])
    real_open = builtins.open

    def refusing_open(path, *args, **kwargs):
        if str(path).endswith("downloads.json"):
            raise PermissionError(13, "Permission denied", str(path))
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(lib, "open", refusing_open, raising=False)
    with caplog.at_level(logging.WARNING, logger="zimi"):
        protected, orphaned = lib.classify_partials()
        assert lib.resume_pending_downloads() == 0
    assert [p["filename"] for p in protected] == ["other_2026-01.zim.tmp"] and orphaned == []
    # Said once, though both read it.
    assert len([r for r in caplog.records if r.levelno == logging.WARNING and "downloads.json" in r.getMessage()]) == 1
    assert sorted(os.listdir(data)) == ["downloads.json"]
    assert (data / "downloads.json").read_bytes() == saved
    # Nor does a save write over what it could not read.
    lib._save_pending_downloads()
    assert (data / "downloads.json").read_bytes() == saved


def test_a_peer_name_that_is_not_text_never_stops_the_resume_with_sharing_on(tmp_path, monkeypatch):
    # With sharing on, the resume waits for the peers its pending downloads
    # name; a name that is not text made it raise, and the download
    # scheduler after it never started.
    import zimi.library as lib
    from zimi import p2p_discovery

    saved = CORRUPT["a peer name that is not text"].replace(b'"source": ""', b'"source": "peer"')
    data = _in_process(tmp_path, monkeypatch, saved)
    monkeypatch.setattr(p2p_discovery, "is_share_enabled", lambda: True)
    monkeypatch.setattr(p2p_discovery, "get_peers", lambda: [])
    assert lib.resume_pending_downloads() == 0
    assert (data / "downloads.json.corrupt").read_bytes() == saved


def test_reading_the_pending_downloads_never_waits_for_a_running_download(tmp_path, monkeypatch):
    # The disk-usage panel reads the file on its request path: a download
    # thread holding the download lock must not hold that up, nor that
    # read hold up downloads.
    import threading

    import zimi.library as lib

    _in_process(tmp_path, monkeypatch, json.dumps({"pending": [A_LISTED_DOWNLOAD]}).encode())
    found = []
    with lib._download_lock:
        reader = threading.Thread(target=lambda: found.append(lib._pending_download_filenames()), daemon=True)
        reader.start()
        reader.join(5)
        assert found == [{LISTED}], "the read waited for the download lock"


def test_a_save_that_lands_while_a_corrupt_file_is_read_is_not_set_aside(tmp_path, monkeypatch):
    # Zimi reads the corrupt file, and before it sets the file aside a save
    # writes a fresh one: the fresh one stays, and is what counts. The save
    # lands once the read has closed the file (as it is checked record by
    # record), as Windows cannot replace a file that is open.
    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, CORRUPT["a pending entry that is not a record"])
    real_check = lib._saved_as_zimi_saves
    saves = []

    def save_lands_meanwhile(record):
        if not saves:
            assert lib._download_lock.acquire(timeout=2), "the read held the download lock"
            try:
                lib._download_queue.append({"id": "q1", "url": "https://download.kiwix.org/zim/b_2026-01.zim",
                                            "filename": "b_2026-01.zim"})
                lib._persist_pending_downloads()
                saves.append(1)
            finally:
                lib._download_lock.release()
        return real_check(record)

    monkeypatch.setattr(lib, "_saved_as_zimi_saves", save_lands_meanwhile)
    monkeypatch.setattr(lib, "_download_queue", [])
    assert [it["filename"] for it in lib._read_pending_downloads()] == ["b_2026-01.zim"]
    assert not (data / "downloads.json.corrupt").exists()


def test_each_reader_of_a_file_left_in_place_is_answered_at_once(tmp_path, monkeypatch, caplog):
    # The startup sweep, the resume and the disk-usage panel each read it:
    # once Zimi has left a corrupt file in place (it could not be set
    # aside), every later read says "none" straight away, without a second
    # warning.
    import logging
    import threading

    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, CORRUPT["a pending entry that is not a record"])
    (data / "downloads.json.corrupt").mkdir()
    (data / "downloads.json.corrupt" / "in the way").write_bytes(b"")
    found = []
    with caplog.at_level(logging.WARNING, logger="zimi"):
        for _ in range(3):
            reader = threading.Thread(target=lambda: found.append(lib._read_pending_downloads()), daemon=True)
            reader.start()
            reader.join(5)
    assert found == [[], [], []], "a read never came back"
    assert len([r for r in caplog.records if "downloads.json" in r.getMessage()]) == 1


def _held_for_the_download_window(monkeypatch):
    """Downloads started now wait in the queue for a download window two
    hours away, so they are pending (and saved) without connecting anywhere,
    in a queue of this test's own."""
    import zimi.library as lib

    now = lib._now_local_minutes()
    start, end = (now + 120) % 1440, (now + 180) % 1440
    monkeypatch.setenv("ZIMI_DL_WINDOW", "%02d:%02d-%02d:%02d" % (start // 60, start % 60, end // 60, end % 60))
    monkeypatch.setattr(lib, "_active_downloads", {})
    monkeypatch.setattr(lib, "_download_queue", [])


# Sizes a LAN peer may advertise for a file that are not a size in bytes.
NOT_A_SIZE = {
    "text": "big",
    "true": True,
    "negative": -1,
    "past what a float holds": float("inf"),  # what a peer's 1e400 reads as
    "a list": [1],
}


def _peer_download_saved(tmp_path, monkeypatch, advertised):
    """Start a download of a file a LAN peer advertises at size `advertised`,
    save the pending downloads, and read them back as the next start does:
    (what it read, what is in the data directory)."""
    import zimi.library as lib
    from zimi import p2p_discovery

    data = _in_process(tmp_path, monkeypatch, json.dumps({"pending": []}).encode())
    _held_for_the_download_window(monkeypatch)
    monkeypatch.setattr(p2p_discovery, "is_share_enabled", lambda: True)
    monkeypatch.setattr(p2p_discovery, "get_peers", lambda: [{"name": "lan-peer", "host": "192.0.2.149", "port": 8899}])
    monkeypatch.setattr(
        p2p_discovery, "fetch_peer_list", lambda peer: [{"file": "peer_2026-01.zim", "size_bytes": advertised}]
    )
    dl_id, err = lib._start_peer_download("lan-peer", "peer_2026-01.zim")
    assert dl_id and err is None
    lib._save_pending_downloads()
    return lib._read_pending_downloads(), sorted(os.listdir(data))


@pytest.mark.parametrize("advertised", list(NOT_A_SIZE.values()), ids=list(NOT_A_SIZE))
def test_a_peer_advertising_a_size_that_is_not_one_leaves_the_pending_downloads_readable(
    tmp_path, monkeypatch, advertised
):
    # A LAN peer's file list is not Zimi's to vouch for: a size in it that is
    # not a size in bytes counts as unknown, so the download still starts and
    # the next start still reads (and resumes) every pending download.
    saved, in_data = _peer_download_saved(tmp_path, monkeypatch, advertised)
    assert in_data == ["downloads.json"], "the saved file was set aside as corrupt"
    assert [(it["filename"], it["source"], it["size_bytes"]) for it in saved] == [("peer_2026-01.zim", "peer", None)]


def test_the_size_a_peer_advertises_is_kept_across_a_restart(tmp_path, monkeypatch):
    # The resumed download still orders the queue and checks disk space by it.
    saved, _ = _peer_download_saved(tmp_path, monkeypatch, 12345)
    assert [(it["filename"], it["size_bytes"]) for it in saved] == [("peer_2026-01.zim", 12345)]


def test_a_size_asked_for_that_is_not_one_is_never_saved(tmp_path, monkeypatch):
    # Whatever size a download was asked for with (/manage/download takes one
    # from the request), what Zimi saves is one its next start reads back.
    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, json.dumps({"pending": []}).encode())
    _held_for_the_download_window(monkeypatch)
    dl_id, err = lib._start_download("https://download.kiwix.org/zim/a_2026-01.zim", size_bytes=True)
    assert dl_id and err is None
    lib._save_pending_downloads()
    saved = lib._read_pending_downloads()
    assert sorted(os.listdir(data)) == ["downloads.json"], "the saved file was set aside as corrupt"
    assert [(it["filename"], it["size_bytes"]) for it in saved] == [("a_2026-01.zim", None)]


def _refused_once(monkeypatch, errno_code):
    """The next open of downloads.json fails with `errno_code` (a passing
    error, such as too many open files); every other open works."""
    import builtins

    import zimi.library as lib

    real_open = builtins.open
    refused = []

    def open_refusing_once(path, *args, **kwargs):
        if str(path).endswith("downloads.json") and not refused:
            refused.append(path)
            raise OSError(errno_code, os.strerror(errno_code), str(path))
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(lib, "open", open_refusing_once, raising=False)
    return refused


def _saved_filenames(data):
    with open(data / "downloads.json", encoding="utf-8") as f:
        return [it["filename"] for it in json.load(f)["pending"]]


def _started_after_the_resume(tmp_path, monkeypatch):
    """This process's Zimi once its resume has read an empty pending
    downloads file, with download A started and saved, and an old partial no
    download wants in its library; its data directory."""
    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, json.dumps({"pending": []}).encode(), ["other_2026-01.zim.tmp"])
    _held_for_the_download_window(monkeypatch)
    assert lib.resume_pending_downloads() == 0
    dl_id, err = lib._start_download("https://download.kiwix.org/zim/a_2026-01.zim")
    assert dl_id and err is None
    lib._save_pending_downloads()
    assert _saved_filenames(data) == ["a_2026-01.zim"]
    return data


def test_a_passing_read_error_after_the_resume_counts_for_that_read_only(tmp_path, monkeypatch):
    # Once the resume has read the file, a passing error in a later read (the
    # disk-usage panel's, when too many files are open) keeps every partial
    # for that read only, and later saves still write the file.
    import errno

    import zimi.library as lib

    data = _started_after_the_resume(tmp_path, monkeypatch)
    refused = _refused_once(monkeypatch, errno.EMFILE)
    protected, orphaned = lib.classify_partials()
    assert refused, "the read was never refused"
    assert [p["filename"] for p in protected] == ["other_2026-01.zim.tmp"] and orphaned == []
    dl_id, err = lib._start_download("https://download.kiwix.org/zim/b_2026-01.zim")
    assert dl_id and err is None
    lib._save_pending_downloads()
    assert _saved_filenames(data) == ["a_2026-01.zim", "b_2026-01.zim"], "a save after the error was lost"
    protected, orphaned = lib.classify_partials()
    assert protected == [] and [o["filename"] for o in orphaned] == ["other_2026-01.zim.tmp"]


def test_a_download_cancelled_after_a_passing_read_error_does_not_come_back(tmp_path, monkeypatch):
    import errno

    import zimi.library as lib

    data = _started_after_the_resume(tmp_path, monkeypatch)
    (dl_id,) = [q["id"] for q in lib._download_queue]
    _refused_once(monkeypatch, errno.EACCES)
    lib.classify_partials()
    assert lib._cancel_download(dl_id)[0] == "removed"
    assert _saved_filenames(data) == [], "the cancelled download is still saved for the next start"
