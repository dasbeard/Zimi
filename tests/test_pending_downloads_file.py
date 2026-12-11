"""The pending downloads file (downloads.json): Zimi starts whatever it holds.

Zimi never holds the file. A record in it with a field in a shape Zimi never
saves is dropped on its own, and the others resume. A file that cannot be
parsed (not JSON, nested too deep for json, a number past what Python reads,
the wrong shape at the top), is not a file, or cannot be read at startup is
set aside: Zimi starts and serves anyway, says so once in its log, and moves
it to downloads.json.corrupt-<UTC time> (the last 3 are kept), so the pending
downloads in it can still be recovered by hand, then writes a fresh
downloads.json. When it cannot be moved, the list goes to downloads.json.new
instead, and the next start goes by that. A copy keeps the partial downloads
it names (one Zimi could not parse: every partial, for 7 days). Driven
against a real `zimi serve` started with that file in its data directory, or
this process's Zimi with real files.
"""

import calendar
import errno
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from download_mirrors_fixture import (  # noqa: E402,F401
    PIECE,
    download_mirrors,
    download_status,
    manage_post,
    manage_post_body,
    restart_with_partial,
    wait_for,
)
from serve_ready import wait_for_ready  # noqa: E402

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Files Zimi cannot parse as a list of pending downloads at all.
CORRUPT = {
    "not JSON": b"{not json",
    "nested too deep": b'{"pending": ' + b"[" * 200000 + b"]" * 200000 + b"}",
    "pending that is not a list": b'{"pending": "x"}',
    "a list": b"[]",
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
        "dropped": [],
        "probed": {},
        **fields,
    }


def _other_record(**fields):
    """Another pending download (b_2026-01.zim), with `fields` changed."""
    return _record(**{"url": "https://download.kiwix.org/zim/b_2026-01.zim.meta4", "filename": "b_2026-01.zim",
                      **fields})


# A record with a field the resume reads in a shape Zimi never saves: that
# record is dropped, rather than its download failing to resume or the resume
# raising, and the others resume.
BAD_FIELDS = {
    "a url that is not text": {"url": [1]},
    "a filename that is not text": {"filename": [1]},
    "a size that is not a number": {"size_bytes": "big"},
    "a size past what a float holds": {"size_bytes": float("inf")},  # saved as 1e400 reads back as this
    "a negative size": {"size_bytes": -1},
    "a size that is true": {"size_bytes": True},
    "a source that is not text": {"source": 5},
    "a peer name that is not text": {"peer_name": [1]},
    "a checksum that is not text": {"sha256": 7},
    "a download mirror that is not text": {"mirror": 5},
    "a lock that is not true or false": {"mirror_locked": "yes"},
    "dropped download sources that are not a list": {"dropped": "https://a.example/a_2026-01.zim"},
    "a dropped download source that is not text": {"dropped": [5]},
}
BAD_RECORDS = {"a pending entry that is not a record": "1"}
for _name, _fields in BAD_FIELDS.items():
    BAD_RECORDS[_name] = json.dumps(_other_record(**_fields)).replace("Infinity", "1e400")

COPY = "downloads.json.corrupt-"
COPY_RE = re.compile(r"^downloads\.json\.corrupt-(\d{8}T\d{6}Z)(-\d+)?$")


def _copies(data):
    """The copies of downloads.json set aside in `data`, oldest first."""
    return sorted(n for n in os.listdir(data) if n.startswith(COPY))


def _copy_name(at):
    """The name of a copy of downloads.json set aside at `at` (epoch seconds)."""
    return COPY + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(at))


def _the_copy(data):
    """The one copy of downloads.json set aside in `data`."""
    copies = _copies(data)
    assert len(copies) == 1, "not one copy named for when it was set aside: %s" % sorted(os.listdir(data))
    return copies[0]


def _set_aside_at(name):
    """When the copy called `name` was set aside (epoch seconds)."""
    return calendar.timegm(time.strptime(COPY_RE.match(name).group(1), "%Y%m%dT%H%M%SZ"))


def _with_one_bad_record(bad):
    """A downloads.json listing a_2026-01.zim, as Zimi saves it, and `bad`
    (JSON text) after it."""
    return ('{"pending": [' + json.dumps(_record()) + ", " + bad + "]}").encode()


def _serve(tmp_path, downloads_json, partials=None, env=None, data_made=False, prelude=""):
    """Start `zimi serve` with `downloads_json` as its pending downloads
    file and `partials` ({name of a .zim.tmp file: its age in hours}) in its
    library; (process, its port, its data directory, its log path).
    `prelude`: Python run in the server's process before Zimi starts."""
    zims, data = tmp_path / "zims", tmp_path / "data"
    zims.mkdir()
    if not data_made:
        data.mkdir()
    for name, hours in (partials or {}).items():
        (zims / name).write_bytes(b"part of a download")
        then = time.time() - hours * 3600
        os.utime(zims / name, (then, then))
    if downloads_json is not None:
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
    command = [sys.executable, "-m", "zimi", "serve", "--port", "0"]
    if prelude:
        command = [
            sys.executable,
            "-c",
            prelude + "\nimport runpy, sys\nsys.argv = ['zimi', 'serve', '--port', '0']\n"
            "runpy.run_module('zimi', run_name='__main__', alter_sys=True)\n",
        ]
    with open(log, "wb") as out:
        proc = subprocess.Popen(command, cwd=REPO_ROOT, env=env, stdout=out, stderr=subprocess.STDOUT)
    return proc, wait_for_ready(proc, log), data, log


def _stop(proc):
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(5)


def _served(tmp_path, saved, **kwargs):
    """Start `zimi serve` with `saved` as downloads.json, let its resume read
    the file, and stop it; (its data directory, what it logged)."""
    proc, port, data, log = _serve(tmp_path, saved, **kwargs)
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=10) as resp:
            assert resp.status == 200
        # The resume, in the background, has read the file too by now.
        time.sleep(2)
    finally:
        _stop(proc)
    said = log.read_text(encoding="utf-8", errors="replace")
    assert "Traceback" not in said, said[-3000:]
    return data, said


def _warnings(said):
    return [line for line in said.splitlines() if "downloads.json" in line]


def _saved_filenames(data, name="downloads.json"):
    assert (data / name).is_file(), "%s was never written" % name
    with open(data / name, encoding="utf-8") as f:
        return [it["filename"] for it in json.load(f)["pending"]]


@pytest.mark.parametrize("saved", list(CORRUPT.values()), ids=list(CORRUPT))
def test_a_corrupt_pending_downloads_file_never_stops_zimi_starting_and_is_kept(tmp_path, saved):
    started = time.time()
    data, said = _served(tmp_path, saved)
    assert len(_warnings(said)) == 1, said[-3000:]
    copy = _the_copy(data)
    assert (data / copy).read_bytes() == saved, "the unreadable file was not kept"
    assert COPY_RE.match(copy), copy
    assert started - 60 <= _set_aside_at(copy) <= time.time() + 60, "the copy is not named for when it was set aside"
    assert _saved_filenames(data) == [], "no fresh downloads.json was written"


@pytest.mark.parametrize("bad", list(BAD_RECORDS.values()), ids=list(BAD_RECORDS))
def test_one_bad_record_drops_only_that_record(tmp_path, bad):
    # The good record resumes (with ZIMI_OFFLINE it waits for a run that may
    # use the internet, and stays saved); the bad one is said once, and the
    # file as it was is kept as a copy, so it can be recovered by hand.
    saved = _with_one_bad_record(bad)
    data, said = _served(tmp_path, saved)
    assert "Not resuming a_2026-01.zim while offline" in said, said[-3000:]
    assert _saved_filenames(data) == ["a_2026-01.zim"]
    assert len(_warnings(said)) == 1, said[-3000:]
    copy = _the_copy(data)
    assert (data / copy).read_bytes() == saved


def test_a_file_saved_by_1_15_7_with_one_odd_size_resumes_its_other_downloads(tmp_path):
    # Zimi 1.15.7 saved whatever size a download was asked for with.
    def saved_by_1_15_7(name, size):
        return {"url": f"https://download.kiwix.org/zim/{name}.meta4", "filename": name, "size_bytes": size,
                "source": "", "peer_name": "", "sha256": None}

    saved = json.dumps(
        {"pending": [saved_by_1_15_7("a_2026-01.zim", "4.2 GB"), saved_by_1_15_7("c_2026-01.zim", 1000)]}
    ).encode()
    data, said = _served(tmp_path, saved)
    assert "Not resuming c_2026-01.zim while offline" in said, said[-3000:]
    assert _saved_filenames(data) == ["c_2026-01.zim"]
    assert len(_copies(data)) == 1


@pytest.mark.skipif(sys.platform == "win32" or os.geteuid() == 0, reason="needs POSIX permissions, not as root")
def test_a_pending_downloads_file_zimi_may_not_read_is_set_aside_at_startup(tmp_path):
    saved = json.dumps({"pending": [_record()]}).encode()
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "downloads.json").write_bytes(saved)
    os.chmod(tmp_path / "data" / "downloads.json", 0)
    data, said = _served(tmp_path, None, data_made=True)
    assert len(_warnings(said)) == 1, said[-3000:]
    copy = _the_copy(data)
    os.chmod(data / copy, 0o600)
    assert (data / copy).read_bytes() == saved
    assert _saved_filenames(data) == []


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
        json.dumps({"pending": [_record(size_bytes=1.5)]}).encode(),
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
         "a record with every optional field set", "a whole size written with a fraction", "a size with a fraction",
         "a size of more bytes than a float holds", "checked bytes that are not a number",
         "negative checked bytes", "probe results that are not a mapping", "a probe result that makes no sense"],
)
def test_a_readable_pending_downloads_file_is_not_set_aside(tmp_path, saved):
    data, said = _served(tmp_path, saved)
    assert _copies(data) == []
    assert not _warnings(said), said[-3000:]


def _in_process(tmp_path, monkeypatch, downloads_json, partials=()):
    """This process's Zimi with `downloads_json` as its pending downloads
    file (a directory there when it is "dir", nothing when None) and
    `partials` (.zim.tmp names, two days old) in its library; its data
    directory."""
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
    if downloads_json == "dir":
        (data / "downloads.json").mkdir()
    elif downloads_json is not None:
        (data / "downloads.json").write_bytes(downloads_json)
    return data


def _restart(monkeypatch):
    """This process's Zimi as a restart leaves it: nothing in memory about
    downloads or their file (the files on disk stay). The /manage routes
    see the same downloads (zimi.server's names for them)."""
    import zimi.library as lib
    import zimi.server as srv

    for name, fresh in (("_active_downloads", {}), ("_download_queue", [])):
        monkeypatch.setattr(lib, name, fresh)
        if hasattr(srv, name):
            monkeypatch.setattr(srv, name, fresh)
    monkeypatch.setattr(lib, "_kept_pending", {})
    lib._forget_pending_file()


def _fake_clock(monkeypatch, at=1_800_000_000):
    """Zimi's clock for its copies of downloads.json, stopped at `at`: a
    one-item list the test moves on."""
    import zimi.library as lib

    now = [at]
    monkeypatch.setattr(lib, "_clock", lambda: now[0])
    return now


def _refuse_opening(monkeypatch, error, which=None, once=False):
    """Opening downloads.json (or any path `which` picks) fails with `error`
    (an OSError, or a function of the path giving one): a refused read, as
    no permission, too many open files or Windows opening a directory give.
    With `once`, only the first such open fails. Every other open works.
    Returns the paths it refused."""
    import builtins

    import zimi.library as lib

    real_open = builtins.open
    which = which or (lambda path: str(path).endswith("downloads.json"))
    refused = []

    def refusing_open(path, *args, **kwargs):
        if which(path) and not (once and refused):
            refused.append(path)
            raise error(path) if callable(error) else error
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(lib, "open", refusing_open, raising=False)
    return refused


def _os_error(code):
    return lambda path: OSError(code, os.strerror(code), str(path))


def _refuse_setting_aside(monkeypatch, name="downloads.json"):
    """Moving downloads.json (or the file called `name`) anywhere fails (as
    when another program has it open on Windows); every other move works."""
    real_replace = os.replace

    def refusing_replace(src, dst, *args, **kwargs):
        if os.path.basename(os.fspath(src)) == name:
            raise PermissionError(13, "Permission denied", os.fspath(src))
        return real_replace(src, dst, *args, **kwargs)

    monkeypatch.setattr(os, "replace", refusing_replace)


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


def _start_b():
    """Start (and save) a download of b_2026-01.zim, as the catalog does."""
    import zimi.library as lib

    dl_id, err = lib._start_download("https://download.kiwix.org/zim/b_2026-01.zim")
    assert dl_id and err is None
    lib._save_pending_downloads()
    return dl_id


@pytest.mark.parametrize(
    "found",
    ["corrupt", "dir", "refused", "too many open files"],
    ids=["unparseable", "a directory", "no permission at startup", "too many open files at startup"],
)
def test_downloads_started_after_the_file_was_set_aside_survive_a_restart(tmp_path, monkeypatch, found):
    import zimi.library as lib

    listed = json.dumps({"pending": [_record()]}).encode()
    data = _in_process(tmp_path, monkeypatch, {"corrupt": b"[]", "dir": "dir"}.get(found, listed))
    _held_for_the_download_window(monkeypatch)
    if found == "refused":
        _refuse_opening(monkeypatch, _os_error(errno.EACCES), once=True)
    elif found == "too many open files":
        _refuse_opening(monkeypatch, _os_error(errno.EMFILE), once=True)
    assert lib.resume_pending_downloads() == 0
    _start_b()
    _restart(monkeypatch)
    assert [it["filename"] for it in lib._read_pending_downloads()] == ["b_2026-01.zim"]
    assert len(_copies(data)) == 1


@pytest.mark.parametrize("windows", [False, True], ids=["opening it fails as not a file", "opening it is refused"])
def test_a_directory_at_the_pending_downloads_file_is_set_aside(tmp_path, monkeypatch, caplog, windows):
    # Not a file at all: it is moved aside, so the next save can write one.
    # Windows refuses to open a directory with PermissionError, not
    # IsADirectoryError: it is still not a file, so it is still moved aside.
    import logging

    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, "dir")
    if windows:
        _refuse_opening(
            monkeypatch, lambda path: PermissionError(13, "Permission denied", str(path)), which=os.path.isdir
        )
    with caplog.at_level(logging.WARNING, logger="zimi"):
        assert lib.resume_pending_downloads() == 0
    assert [r for r in caplog.records if r.levelno == logging.WARNING and "downloads.json" in r.getMessage()]
    copy = _the_copy(data)
    assert (data / copy).is_dir()
    assert (data / "downloads.json").is_file(), "the resume's save could not write the file"


def test_only_the_last_three_copies_are_kept(tmp_path, monkeypatch):
    # The oldest, here a directory found at downloads.json, goes first.
    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, "dir")
    now = _fake_clock(monkeypatch)
    assert lib._read_pending_downloads() == []
    for i in range(4):
        now[0] += 60
        (data / "downloads.json").write_bytes(b"not json %d" % i)
        assert lib._read_pending_downloads() == []
    assert [(data / c).read_bytes() for c in _copies(data)] == [b"not json 1", b"not json 2", b"not json 3"]


def test_a_directory_copy_with_something_in_it_is_kept_beyond_the_last_three(tmp_path, monkeypatch):
    # What is in a directory is not Zimi's to delete: only an empty one goes.
    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, "dir")
    (data / "downloads.json" / "kept by hand").write_bytes(b"mine")
    now = _fake_clock(monkeypatch)
    assert lib._read_pending_downloads() == []
    for i in range(3):
        now[0] += 60
        (data / "downloads.json").write_bytes(b"not json %d" % i)
        assert lib._read_pending_downloads() == []
    oldest = _copies(data)[0]
    assert len(_copies(data)) == 4
    assert (data / oldest / "kept by hand").read_bytes() == b"mine"


def test_copies_set_aside_in_the_same_second_each_keep_their_own(tmp_path, monkeypatch):
    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, None)
    _fake_clock(monkeypatch)
    for i in range(2):
        (data / "downloads.json").write_bytes(b"not json %d" % i)
        assert lib._read_pending_downloads() == []
    assert sorted((data / c).read_bytes() for c in _copies(data)) == [b"not json 0", b"not json 1"]


def test_a_file_that_cannot_be_set_aside_is_left_and_the_list_saved_beside_it(tmp_path, monkeypatch, caplog):
    # It is never written over; this run's downloads go to downloads.json.new
    # (said once), and as what the file lists is unknown, every partial is kept.
    import logging

    import zimi.library as lib

    saved = CORRUPT["a list"]
    data = _in_process(tmp_path, monkeypatch, saved, ["other_2026-01.zim.tmp"])
    _held_for_the_download_window(monkeypatch)
    _refuse_setting_aside(monkeypatch)
    with caplog.at_level(logging.WARNING, logger="zimi"):
        assert lib.resume_pending_downloads() == 0
        _start_b()
        protected, orphaned = lib.classify_partials()
    assert (data / "downloads.json").read_bytes() == saved, "the unreadable file was written over"
    assert _saved_filenames(data, "downloads.json.new") == ["b_2026-01.zim"]
    assert len([r for r in caplog.records if "downloads.json" in r.getMessage()]) == 1
    assert [p["filename"] for p in protected] == ["other_2026-01.zim.tmp"] and orphaned == []
    # The next start, with the file still unreadable, goes by what it saved.
    _restart(monkeypatch)
    lib.resume_pending_downloads()
    assert [q["filename"] for q in lib._download_queue] == ["b_2026-01.zim"]
    assert (data / "downloads.json").read_bytes() == saved
    assert _copies(data) == []


def test_the_next_start_goes_by_the_list_saved_beside_a_file_still_unreadable(tmp_path):
    # The file still cannot be set aside: downloads.json.new, saved by the
    # run before, is what this start resumes and saves to.
    saved = CORRUPT["a list"]
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "downloads.json.new").write_text(json.dumps({"pending": [_record()]}), encoding="utf-8")
    prelude = (
        "import os\n"
        "_replace = os.replace\n"
        "def _refuse(src, dst, *a, **k):\n"
        "    if os.path.basename(os.fspath(src)) == 'downloads.json':\n"
        "        raise PermissionError(13, 'Permission denied', os.fspath(src))\n"
        "    return _replace(src, dst, *a, **k)\n"
        "os.replace = _refuse\n"
    )
    data, said = _served(tmp_path, saved, data_made=True, prelude=prelude)
    assert "Not resuming a_2026-01.zim while offline" in said, said[-3000:]
    assert _saved_filenames(data, "downloads.json.new") == ["a_2026-01.zim"]
    assert (data / "downloads.json").read_bytes() == saved
    assert _copies(data) == []
    assert len(_warnings(said)) == 1, said[-3000:]


def test_once_the_unreadable_file_is_set_aside_the_list_saved_beside_it_takes_its_place(tmp_path, monkeypatch):
    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, CORRUPT["a list"])
    (data / "downloads.json.new").write_text(json.dumps({"pending": [_record()]}), encoding="utf-8")
    monkeypatch.setenv("ZIMI_OFFLINE", "1")  # a_2026-01.zim waits, saved, for a run that may use the internet
    assert lib.resume_pending_downloads() == 0
    assert _saved_filenames(data) == ["a_2026-01.zim"]
    assert not (data / "downloads.json.new").exists()
    assert len(_copies(data)) == 1


def _cleanup_partials(port):
    """What Settings' "clean up partial downloads" removed."""
    req = urllib.request.Request(f"http://127.0.0.1:{port}/manage/cleanup-tmp", data=b"{}", method="POST")
    req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return [r["filename"] for r in json.loads(resp.read())["removed"]]


LISTED = "a_2026-01.zim"
A_LISTED_DOWNLOAD = {"url": "https://download.kiwix.org/zim/a_2026-01.zim.meta4", "filename": LISTED}
OLD_PARTIALS = {LISTED + ".tmp": 48, "b_2026-01.zim.tmp": 48, "other_2026-01.zim.tmp": 48}


def _left_after_startup_and_cleanup(tmp_path, copies):
    """Start `zimi serve` with nothing pending, `copies` ({name: bytes}) of
    downloads.json set aside before, and OLD_PARTIALS plus a young partial in
    its library; run the cleanup; the partials left."""
    (tmp_path / "data").mkdir()
    for name, content in copies.items():
        (tmp_path / "data" / name).write_bytes(content)
    partials = {**OLD_PARTIALS, "young_2026-01.zim.tmp": 1}
    proc, port, data, log = _serve(
        tmp_path, b'{"pending": []}', partials, env={"ZIMI_MANAGE_OPEN": "1"}, data_made=True
    )
    try:
        time.sleep(2)  # the resume, in the background, has read the file
        _cleanup_partials(port)
    finally:
        _stop(proc)
    return sorted(os.listdir(tmp_path / "zims"))


def test_a_copy_zimi_could_parse_keeps_the_partials_its_records_name(tmp_path):
    # Its good record and its bad one each name a download: their partials
    # stay through the startup sweep and the cleanup, whatever their age.
    copy = _with_one_bad_record(json.dumps(_other_record(size_bytes="big")))
    left = _left_after_startup_and_cleanup(tmp_path, {_copy_name(time.time() - 30 * 86400): copy})
    assert left == [LISTED + ".tmp", "b_2026-01.zim.tmp"]


@pytest.mark.parametrize("days_ago, kept", [(1, True), (8, False)], ids=["set aside a day ago", "eight days ago"])
def test_a_copy_zimi_could_not_parse_keeps_every_partial_for_seven_days(tmp_path, days_ago, kept):
    left = _left_after_startup_and_cleanup(tmp_path, {_copy_name(time.time() - days_ago * 86400): b"{not json"})
    everything = sorted([*OLD_PARTIALS, "young_2026-01.zim.tmp"])
    assert left == (everything if kept else [])


def test_the_seven_days_count_from_when_the_file_was_set_aside(tmp_path, monkeypatch):
    import zimi.library as lib

    _in_process(tmp_path, monkeypatch, b"{not json", ["other_2026-01.zim.tmp"])
    now = _fake_clock(monkeypatch)
    start = now[0]
    lib.classify_partials()  # the startup sweep reads the file, and sets it aside
    now[0] = start + 7 * 86400 - 1
    protected, orphaned = lib.classify_partials()
    assert [p["filename"] for p in protected] == ["other_2026-01.zim.tmp"] and orphaned == []
    now[0] = start + 7 * 86400 + 1
    protected, orphaned = lib.classify_partials()
    assert protected == [] and [o["filename"] for o in orphaned] == ["other_2026-01.zim.tmp"]


@pytest.mark.parametrize("renamed", [True, False], ids=["renamed", "it cannot be renamed"])
def test_a_copy_dated_in_the_future_keeps_every_partial_no_longer_than_seven_days_from_now(
    tmp_path, monkeypatch, caplog, renamed
):
    # Named a year from now (a clock that was wrong when it was set aside):
    # it counts as set aside when Zimi first finds it, renamed for then. One
    # that cannot be renamed counts so for the run, and the log says so once.
    import logging

    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, b'{"pending": []}', ["other_2026-01.zim.tmp"])
    now = _fake_clock(monkeypatch)
    start = now[0]
    future = _copy_name(start + 365 * 86400)
    (data / future).write_bytes(b"{not json")
    if not renamed:
        _refuse_setting_aside(monkeypatch, future)
    with caplog.at_level(logging.WARNING, logger="zimi"):
        protected, orphaned = lib.classify_partials()
        assert [p["filename"] for p in protected] == ["other_2026-01.zim.tmp"] and orphaned == []
        assert _copies(data) == [_copy_name(start) if renamed else future]
        now[0] = start + 7 * 86400 + 1
        protected, orphaned = lib.classify_partials()
    assert protected == [] and [o["filename"] for o in orphaned] == ["other_2026-01.zim.tmp"]
    assert len([r for r in caplog.records if future in r.getMessage()]) == (0 if renamed else 1), caplog.text


def test_a_copy_dated_in_the_future_keeps_partials_seven_days_from_when_first_found_across_restarts(
    tmp_path, monkeypatch
):
    # Zimi restarts every few days: the 7 days still count from the start
    # that first found the copy, not from each start.
    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, b'{"pending": []}', ["other_2026-01.zim.tmp"])
    now = _fake_clock(monkeypatch)
    start = now[0]
    (data / _copy_name(start + 365 * 86400)).write_bytes(b"{not json")
    lib.classify_partials()
    for days in (3, 6):
        now[0] = start + days * 86400
        _restart(monkeypatch)
        protected, orphaned = lib.classify_partials()
        assert [p["filename"] for p in protected] == ["other_2026-01.zim.tmp"] and orphaned == []
    now[0] = start + 7 * 86400 + 1
    _restart(monkeypatch)
    protected, orphaned = lib.classify_partials()
    assert protected == [] and [o["filename"] for o in orphaned] == ["other_2026-01.zim.tmp"]


def test_copies_dated_in_the_future_never_push_out_a_copy_just_set_aside(tmp_path, monkeypatch, caplog):
    # Three copies named years ahead, and a downloads.json Zimi cannot parse:
    # its copy is the newest, so it is one of the last 3 kept, as the log says.
    import logging

    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, b"{not json")
    now = _fake_clock(monkeypatch)
    for years in (1, 2, 3):
        (data / _copy_name(now[0] + years * 365 * 86400)).write_bytes(b"not json %d" % years)
    with caplog.at_level(logging.WARNING, logger="zimi"):
        lib.classify_partials()
    (said,) = [r.getMessage() for r in caplog.records if r.getMessage().startswith("downloads.json could not")]
    kept = re.search(r"kept as (\S+)", said).group(1)
    assert kept in _copies(data), "the log names a copy that is gone: %s" % _copies(data)
    assert (data / kept).read_bytes() == b"{not json"
    assert sorted((data / c).read_bytes() for c in _copies(data)) == [b"not json 2", b"not json 3", b"{not json"]


def test_a_copy_dated_in_the_future_is_pruned_as_the_oldest_once_three_newer_are_set_aside(tmp_path, monkeypatch):
    # Renamed for when Zimi first found it, three copies set aside later push
    # it out of the last 3, and the partial only it named is kept no longer.
    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, b'{"pending": []}', ["p0_2026-01.zim.tmp"])
    now = _fake_clock(monkeypatch)
    (data / _copy_name(now[0] + 365 * 86400)).write_text(
        json.dumps({"pending": [{"filename": "p0_2026-01.zim"}, 1]}), encoding="utf-8"
    )
    lib.classify_partials()
    for i in range(3):
        now[0] += 60
        (data / "downloads.json").write_bytes(b"not json %d" % i)
        lib.classify_partials()
    assert [(data / c).read_bytes() for c in _copies(data)] == [b"not json 0", b"not json 1", b"not json 2"]
    now[0] += 7 * 86400 + 1  # the copies Zimi could not parse keep every partial no longer
    protected, orphaned = lib.classify_partials()
    assert protected == [] and [o["filename"] for o in orphaned] == ["p0_2026-01.zim.tmp"]


def test_a_copy_deleted_as_one_of_more_than_three_keeps_nothing(tmp_path, monkeypatch):
    import zimi.library as lib

    names = ["p%d_2026-01.zim" % i for i in range(4)]
    data = _in_process(tmp_path, monkeypatch, None, [n + ".tmp" for n in names])
    now = _fake_clock(monkeypatch)
    for name in names:
        (data / "downloads.json").write_text(json.dumps({"pending": [{"filename": name}, 1]}), encoding="utf-8")
        lib.classify_partials()
        now[0] += 60
    protected, orphaned = lib.classify_partials()
    assert sorted(p["filename"] for p in protected) == [n + ".tmp" for n in names[1:]]
    assert [o["filename"] for o in orphaned] == [names[0] + ".tmp"]


def test_the_copies_are_read_once_not_on_every_disk_usage_request(tmp_path, monkeypatch):
    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, b'{"pending": []}', [LISTED + ".tmp"])
    (data / _copy_name(time.time())).write_text(json.dumps({"pending": [A_LISTED_DOWNLOAD]}), encoding="utf-8")
    lib.classify_partials()
    read = _refuse_opening(monkeypatch, _os_error(errno.EACCES), which=lambda path: COPY in str(path))
    protected, orphaned = lib.classify_partials()
    assert [p["filename"] for p in protected] == [LISTED + ".tmp"] and orphaned == []
    assert read == [], "a copy was read again"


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
    # Zimi reads the file with a bad record, and before it sets the file
    # aside a save writes a fresh one: the fresh one stays, and is what
    # counts. The save lands once the read has closed the file (as it is
    # checked record by record), as Windows cannot replace a file that is open.
    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, b'{"pending": [1]}')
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
    assert _copies(data) == []


def test_each_reader_of_a_file_left_in_place_is_answered_at_once(tmp_path, monkeypatch, caplog):
    # The startup sweep, the resume and the disk-usage panel each read it:
    # once Zimi has left a corrupt file in place (it could not be set
    # aside), every later read goes by downloads.json.new straight away,
    # without a second warning.
    import logging
    import threading

    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, CORRUPT["a list"])
    _refuse_setting_aside(monkeypatch)
    found = []
    with caplog.at_level(logging.WARNING, logger="zimi"):
        for _ in range(3):
            reader = threading.Thread(target=lambda: found.append(lib._read_pending_downloads()), daemon=True)
            reader.start()
            reader.join(5)
    assert found == [[], [], []], "a read never came back"
    assert len([r for r in caplog.records if "downloads.json" in r.getMessage()]) == 1
    assert (data / "downloads.json.new").is_file()


def test_a_peer_name_that_is_not_text_never_stops_the_resume_with_sharing_on(tmp_path, monkeypatch):
    # With sharing on, the resume waits for the peers its pending downloads
    # name; a name that is not text made it raise, and the download
    # scheduler after it never started.
    import zimi.library as lib
    from zimi import p2p_discovery

    saved = json.dumps({"pending": [_record(source="peer", peer_name=[1])]}).encode()
    data = _in_process(tmp_path, monkeypatch, saved)
    monkeypatch.setattr(p2p_discovery, "is_share_enabled", lambda: True)
    monkeypatch.setattr(p2p_discovery, "get_peers", lambda: [])
    assert lib.resume_pending_downloads() == 0
    copy = _the_copy(data)
    assert (data / copy).read_bytes() == saved


# Sizes a LAN peer may advertise for a file that are not a size in bytes.
NOT_A_SIZE = {
    "text": "big",
    "true": True,
    "negative": -1,
    "past what a float holds": float("inf"),  # what a peer's 1e400 reads as
    "a list": [1],
    "with a fraction": 1.5,
    "more bytes than a float holds": 10**400,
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


@pytest.mark.parametrize("asked", [True, 1.5, 10**400], ids=["true", "with a fraction", "more bytes than a float holds"])
def test_a_size_asked_for_that_is_not_one_is_never_saved(tmp_path, monkeypatch, asked):
    # Whatever size a download was asked for with, what Zimi saves is one
    # its next start reads back, and a whole number of bytes.
    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, json.dumps({"pending": []}).encode())
    _held_for_the_download_window(monkeypatch)
    dl_id, err = lib._start_download("https://download.kiwix.org/zim/a_2026-01.zim", size_bytes=asked)
    assert dl_id and err is None
    lib._save_pending_downloads()
    saved = lib._read_pending_downloads()
    assert sorted(os.listdir(data)) == ["downloads.json"], "the saved file was set aside as corrupt"
    assert [(it["filename"], it["size_bytes"]) for it in saved] == [("a_2026-01.zim", None)]


@pytest.mark.parametrize("offline", [False, True], ids=["resumed", "kept for a run that may use the internet"])
@pytest.mark.parametrize("size", [1.5, 10**400], ids=["with a fraction", "more bytes than a float holds"])
def test_a_saved_size_that_is_not_a_whole_number_of_bytes_counts_as_none(tmp_path, monkeypatch, size, offline):
    # The download still resumes (or waits), keeps its partial, and is saved
    # with no size.
    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, json.dumps({"pending": [_record(size_bytes=size)]}).encode(),
                       [LISTED + ".tmp"])
    _held_for_the_download_window(monkeypatch)
    if offline:
        monkeypatch.setenv("ZIMI_OFFLINE", "1")
    assert lib.resume_pending_downloads() == (0 if offline else 1)
    lib._save_pending_downloads()
    with open(data / "downloads.json", encoding="utf-8") as f:
        assert [(it["filename"], it["size_bytes"]) for it in json.load(f)["pending"]] == [(LISTED, None)]
    protected, _ = lib.classify_partials()
    assert [p["filename"] for p in protected] == [LISTED + ".tmp"]


def test_a_resume_saved_with_a_fractional_size_goes_on_from_its_partial(download_mirrors):
    # 1.5 bytes is no file's size: the download goes on from its partial
    # rather than throwing it away for not matching the mirror's size.
    mirrors = download_mirrors(countries=("us",))
    (us,) = mirrors.mirrors
    partial = mirrors.body[: 3 * PIECE]
    dl_id = restart_with_partial(mirrors, partial, size_bytes=1.5, verified_bytes=3 * PIECE)
    assert wait_for(lambda: download_status(dl_id)["done"], timeout=30), "never finished"
    assert download_status(dl_id)["error"] is None
    assert us.requests == [f"bytes={3 * PIECE}-"], us.requests


def _ask_for_a_download(tmp_path, monkeypatch, route, size):
    """Ask `route` for a download of a_2026-01.zim of `size` (the JSON sent);
    (status, JSON answer)."""
    import zimi.server as srv

    _in_process(tmp_path, monkeypatch, None)
    _held_for_the_download_window(monkeypatch)
    monkeypatch.setattr(srv, "ZIMI_MANAGE", True)
    url = '"https://download.kiwix.org/zim/a_2026-01.zim"'
    if route == "/manage/download":
        body = '{"url": %s, "size_bytes": %s}' % (url, size)
    else:
        body = '{"urls": [%s], "sizes": [%s]}' % (url, size)
    return manage_post_body(route, body.encode())


# Sizes a request may ask a download for that are not a size in bytes, as
# the JSON sent.
BAD_SIZES = {
    "text": '"big"',
    "true": "true",
    "negative": "-1",
    "with a fraction": "1.5",
    "past what a float holds": "1e400",
    "more bytes than a float holds": "1" + "0" * 400,
    "a list": "[1]",
}


@pytest.mark.parametrize("size", list(BAD_SIZES.values()), ids=list(BAD_SIZES))
@pytest.mark.parametrize("route", ["/manage/download", "/manage/download-batch"])
def test_a_download_asked_for_with_a_size_that_is_not_one_is_refused(tmp_path, monkeypatch, route, size):
    import zimi.library as lib

    status, answer = _ask_for_a_download(tmp_path, monkeypatch, route, size)
    assert status == 400
    assert list(answer) == ["error"] and isinstance(answer["error"], str)
    assert lib._download_queue == [] and lib._active_downloads == {}


@pytest.mark.parametrize("size", ["null", "0", "1000", "1000.0"])
@pytest.mark.parametrize("route", ["/manage/download", "/manage/download-batch"])
def test_a_download_asked_for_with_a_size_in_bytes_starts(tmp_path, monkeypatch, route, size):
    import zimi.library as lib

    status, _ = _ask_for_a_download(tmp_path, monkeypatch, route, size)
    assert status == 200
    assert [q["filename"] for q in lib._download_queue] == ["a_2026-01.zim"]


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
    # for that read only, sets nothing aside, and later saves still write the
    # file.
    import zimi.library as lib

    data = _started_after_the_resume(tmp_path, monkeypatch)
    refused = _refuse_opening(monkeypatch, _os_error(errno.EMFILE), once=True)
    protected, orphaned = lib.classify_partials()
    assert refused, "the read was never refused"
    assert [p["filename"] for p in protected] == ["other_2026-01.zim.tmp"] and orphaned == []
    assert sorted(os.listdir(data)) == ["downloads.json"], "something was set aside"
    dl_id, err = lib._start_download("https://download.kiwix.org/zim/b_2026-01.zim")
    assert dl_id and err is None
    lib._save_pending_downloads()
    assert _saved_filenames(data) == ["a_2026-01.zim", "b_2026-01.zim"], "a save after the error was lost"
    protected, orphaned = lib.classify_partials()
    assert protected == [] and [o["filename"] for o in orphaned] == ["other_2026-01.zim.tmp"]


def test_a_download_cancelled_after_a_passing_read_error_does_not_come_back(tmp_path, monkeypatch):
    import zimi.library as lib

    data = _started_after_the_resume(tmp_path, monkeypatch)
    (dl_id,) = [q["id"] for q in lib._download_queue]
    _refuse_opening(monkeypatch, _os_error(errno.EACCES), once=True)
    lib.classify_partials()
    assert lib._cancel_download(dl_id)[0] == "removed"
    assert _saved_filenames(data) == [], "the cancelled download is still saved for the next start"


def test_a_passing_read_error_between_the_startup_sweep_and_the_resume_holds_nothing(tmp_path, monkeypatch):
    # The Manage page's disk panel may read the file after the startup sweep
    # and before the resume: an error there counts for that read only, and
    # the resume still resumes what the file lists.
    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, json.dumps({"pending": [_record()]}).encode(), ["other_2026-01.zim.tmp"])
    _held_for_the_download_window(monkeypatch)
    lib.classify_partials()  # the startup sweep
    _refuse_opening(monkeypatch, _os_error(errno.EMFILE), once=True)
    protected, orphaned = lib.classify_partials()
    assert [p["filename"] for p in protected] == ["other_2026-01.zim.tmp"] and orphaned == []
    assert lib.resume_pending_downloads() == 1
    assert sorted(os.listdir(data)) == ["downloads.json"], "something was set aside"
    assert _saved_filenames(data) == ["a_2026-01.zim"]


def test_a_file_that_vanishes_after_its_open_was_refused_counts_as_missing(tmp_path, monkeypatch, caplog):
    import logging

    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, json.dumps({"pending": [_record()]}).encode())
    _held_for_the_download_window(monkeypatch)

    def gone_meanwhile(path):
        os.remove(path)
        return PermissionError(13, "Permission denied", str(path))

    _refuse_opening(monkeypatch, gone_meanwhile, once=True)
    with caplog.at_level(logging.WARNING, logger="zimi"):
        assert lib.resume_pending_downloads() == 0
        _start_b()
    assert (data / "downloads.json").exists(), "the save was held"
    assert _saved_filenames(data) == ["b_2026-01.zim"]
    assert sorted(os.listdir(data)) == ["downloads.json"]
    assert not [r for r in caplog.records if "downloads.json" in r.getMessage()]


def test_a_file_with_a_bad_record_found_later_in_the_run_keeps_each_download_once(tmp_path, monkeypatch):
    # Edited by hand while Zimi runs: what it lists that is still pending is
    # saved once, with what this run has pending.
    import zimi.library as lib

    data = _started_after_the_resume(tmp_path, monkeypatch)
    (data / "downloads.json").write_bytes(
        ('{"pending": [%s, %s, 1]}' % (json.dumps(_record(url="https://download.kiwix.org/zim/a_2026-01.zim")),
                                       json.dumps(_other_record()))).encode()
    )
    lib.classify_partials()
    assert _saved_filenames(data) == ["a_2026-01.zim", "b_2026-01.zim"]
    assert len(_copies(data)) == 1


def test_a_refused_read_in_the_resume_itself_sets_the_file_aside(tmp_path, monkeypatch):
    # After the startup sweep has read the file, the resume's own read still
    # goes by what the file lists: one it cannot read is set aside, and its
    # partials are kept, rather than lost by the resume's save.
    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, json.dumps({"pending": [_record()]}).encode(), [LISTED + ".tmp"])
    _held_for_the_download_window(monkeypatch)
    lib.classify_partials()  # the startup sweep
    _refuse_opening(monkeypatch, _os_error(errno.EMFILE), once=True)
    assert lib.resume_pending_downloads() == 0
    assert len(_copies(data)) == 1
    assert _saved_filenames(data) == []
    protected, orphaned = lib.classify_partials()
    assert [p["filename"] for p in protected] == [LISTED + ".tmp"] and orphaned == []


def test_a_directory_found_at_the_file_later_in_the_run_is_set_aside(tmp_path, monkeypatch):
    # No save could ever write over it, so it is not unknown for that read
    # only: it is set aside, and this run's downloads are saved again.
    import shutil

    import zimi.library as lib

    data = _started_after_the_resume(tmp_path, monkeypatch)
    os.remove(data / "downloads.json")
    (data / "downloads.json").mkdir()
    lib.classify_partials()
    assert _saved_filenames(data) == ["a_2026-01.zim"]
    assert (data / _the_copy(data)).is_dir()
    shutil.rmtree(data / _the_copy(data))


def test_a_list_saved_beside_a_file_since_removed_takes_its_place(tmp_path, monkeypatch, caplog):
    # Someone deleted the file Zimi could not set aside: the next start goes
    # by downloads.json.new, and saves to downloads.json again. The list
    # beside it goes then, and the log says so.
    import logging

    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, None)
    (data / "downloads.json.new").write_text(json.dumps({"pending": [_record()]}), encoding="utf-8")
    monkeypatch.setenv("ZIMI_OFFLINE", "1")  # a_2026-01.zim waits, saved, for a run that may use the internet
    with caplog.at_level(logging.INFO, logger="zimi"):
        assert lib.resume_pending_downloads() == 0
    assert _saved_filenames(data) == ["a_2026-01.zim"]
    assert sorted(os.listdir(data)) == ["downloads.json"]
    assert [r for r in caplog.records if "downloads.json.new is deleted" in r.getMessage()], "nothing said"


def test_the_resume_goes_on_when_the_list_saved_beside_the_file_is_gone(tmp_path, monkeypatch):
    # The file could not be set aside at the startup sweep, and its list
    # beside it is gone (or unreadable) by the resume: nothing resumes from
    # it, and this run's downloads are still saved beside the file.
    import zimi.library as lib

    saved = CORRUPT["a list"]
    data = _in_process(tmp_path, monkeypatch, saved)
    _held_for_the_download_window(monkeypatch)
    _refuse_setting_aside(monkeypatch)
    lib.classify_partials()  # the startup sweep
    os.remove(data / "downloads.json.new")
    assert lib.resume_pending_downloads() == 0
    _start_b()
    assert _saved_filenames(data, "downloads.json.new") == ["b_2026-01.zim"]
    assert (data / "downloads.json").read_bytes() == saved


def _c_record(**fields):
    """A third pending download (c_2026-01.zim), with `fields` changed."""
    return _record(**{"url": "https://download.kiwix.org/zim/c_2026-01.zim.meta4", "filename": "c_2026-01.zim",
                      **fields})


def _a_list_saved_beside(data):
    """downloads.json.new as a run that could not read downloads.json leaves
    it: c_2026-01.zim, started that run, and b_2026-01.zim with another size;
    its bytes."""
    saved = json.dumps({"pending": [_c_record(), _other_record(size_bytes=2000)]}).encode()
    (data / "downloads.json.new").write_bytes(saved)
    return saved


def _a_list_saved_beside_with_a_bad_record(data):
    """downloads.json.new listing c_2026-01.zim and a record in a shape Zimi
    never saves: a copy of it keeps what downloads.json, once saved, does
    not. Its bytes."""
    saved = json.dumps({"pending": [_c_record(), _record(size_bytes="big")]}).encode()
    (data / "downloads.json.new").write_bytes(saved)
    return saved


@pytest.mark.parametrize(
    "listed",
    [[_other_record()], [_other_record(), _record(size_bytes="big")]],
    ids=["clean", "with a bad record"],
)
def test_a_list_saved_beside_a_file_readable_again_adds_the_downloads_only_it_lists(
    tmp_path, monkeypatch, caplog, listed
):
    # The run before could not read downloads.json, nor set it aside, and saved
    # to downloads.json.new. Now downloads.json can be read (a bad record in it
    # is dropped on its own): the downloads only the list beside it has resume
    # too, its record of a download both list wins (it was saved after the
    # file), and the list beside it, whose downloads downloads.json now
    # lists, is deleted (said in the log).
    import logging

    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, json.dumps({"pending": listed}).encode(), ["c_2026-01.zim.tmp"])
    then = time.time() - 3600  # saved before the list beside it, even where file times are coarse
    os.utime(data / "downloads.json", (then, then))
    beside = _a_list_saved_beside(data)
    monkeypatch.setenv("ZIMI_OFFLINE", "1")  # each waits, saved, for a run that may use the internet
    with caplog.at_level(logging.INFO, logger="zimi"):
        assert lib.resume_pending_downloads() == 0
    with open(data / "downloads.json", encoding="utf-8") as f:
        saved = json.load(f)["pending"]
    assert [(it["filename"], it["size_bytes"]) for it in saved] == [("b_2026-01.zim", 2000), ("c_2026-01.zim", 1000)]
    assert not (data / "downloads.json.new").exists()
    assert beside not in [(data / c).read_bytes() for c in _copies(data)], "a copy keeps nothing more"
    assert len([r for r in caplog.records if "downloads.json.new" in r.getMessage()]) == 1, caplog.text
    _restart(monkeypatch)
    protected, orphaned = lib.classify_partials()
    assert [p["filename"] for p in protected] == ["c_2026-01.zim.tmp"] and orphaned == []


def test_a_list_saved_beside_a_file_that_still_cannot_be_set_aside_keeps_its_downloads(
    tmp_path, monkeypatch
):
    # downloads.json lists a bad record and still cannot be moved: what only
    # the list beside it (saved by the run before) lists is saved beside the
    # file again, with what the file lists. It lists no download that list
    # does not, so no copy is made of it.
    import zimi.library as lib

    listed = json.dumps({"pending": [_other_record(), _record(size_bytes="big")]}).encode()
    data = _in_process(tmp_path, monkeypatch, listed, ["c_2026-01.zim.tmp"])
    _a_list_saved_beside(data)
    _refuse_setting_aside(monkeypatch)
    monkeypatch.setenv("ZIMI_OFFLINE", "1")
    assert lib.resume_pending_downloads() == 0
    assert _saved_filenames(data, "downloads.json.new") == ["b_2026-01.zim", "c_2026-01.zim"]
    assert (data / "downloads.json").read_bytes() == listed
    assert _copies(data) == []
    protected, orphaned = lib.classify_partials()
    assert [p["filename"] for p in protected] == ["c_2026-01.zim.tmp"] and orphaned == []


def test_the_list_saved_beside_counts_as_one_of_the_last_three_copies(tmp_path, monkeypatch):
    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, json.dumps({"pending": [_other_record()]}).encode())
    for days_ago in (3, 2, 1):
        (data / _copy_name(time.time() - days_ago * 86400)).write_bytes(b"not json %d" % days_ago)
    beside = _a_list_saved_beside_with_a_bad_record(data)
    monkeypatch.setenv("ZIMI_OFFLINE", "1")
    assert lib.resume_pending_downloads() == 0
    assert [(data / c).read_bytes() for c in _copies(data)] == [b"not json 2", b"not json 1", beside]


def test_a_download_only_a_list_beside_that_cannot_be_set_aside_named_does_not_come_back_once_cancelled(
    tmp_path, monkeypatch
):
    # downloads.json.new cannot be moved: once what only it lists is saved in
    # downloads.json, it is emptied, so a download cancelled (or finished)
    # this run does not come back from it at the next start.
    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, json.dumps({"pending": [_other_record()]}).encode())
    _a_list_saved_beside_with_a_bad_record(data)
    _refuse_setting_aside(monkeypatch, "downloads.json.new")
    _held_for_the_download_window(monkeypatch)
    lib.resume_pending_downloads()
    assert _saved_filenames(data) == ["b_2026-01.zim", "c_2026-01.zim"]
    (c_id,) = [q["id"] for q in lib._download_queue if q["filename"] == "c_2026-01.zim"]
    assert lib._cancel_download(c_id)[0] == "removed"
    _restart(monkeypatch)
    _held_for_the_download_window(monkeypatch)
    lib.resume_pending_downloads()
    assert [q["filename"] for q in lib._download_queue] == ["b_2026-01.zim"], "the cancelled download came back"
    assert _saved_filenames(data) == ["b_2026-01.zim"]
    assert not (data / "downloads.json.new").exists(), "the emptied list beside it was left at the next start"


def _disk_full_for_the_pending_downloads(monkeypatch, name="downloads.json"):
    """Saving downloads.json or downloads.json.new (or only the file called
    `name`, when it is downloads.json.new) fails, as on a full disk (no room
    for the temporary file the save writes first); returns a function that
    frees the disk again."""
    import tempfile

    real_mkstemp = tempfile.mkstemp

    def full(*args, prefix=None, **kwargs):
        if (prefix or "").startswith(name + "."):
            raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
        return real_mkstemp(*args, prefix=prefix, **kwargs)

    monkeypatch.setattr(tempfile, "mkstemp", full)
    return lambda: monkeypatch.setattr(tempfile, "mkstemp", real_mkstemp)


@pytest.mark.parametrize(
    "listed, movable",
    [
        ([_other_record()], True),
        ([_other_record(), _record(size_bytes="big")], True),
        ([_other_record(), _record(size_bytes="big")], False),
    ],
    ids=["clean", "with a bad record", "with a bad record, and it cannot be set aside"],
)
def test_a_list_beside_stays_until_what_only_it_lists_is_saved(tmp_path, monkeypatch, listed, movable):
    # The disk is full at the start that merges downloads.json.new in: the
    # merged list cannot be saved, so the list beside it stays, and the next
    # start still resumes what only it lists.
    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, json.dumps({"pending": listed}).encode())
    _a_list_saved_beside(data)
    if not movable:
        _refuse_setting_aside(monkeypatch)
    monkeypatch.setenv("ZIMI_OFFLINE", "1")  # each waits, saved, for a run that may use the internet
    free = _disk_full_for_the_pending_downloads(monkeypatch)
    assert lib.resume_pending_downloads() == 0
    free()
    _restart(monkeypatch)
    assert lib.resume_pending_downloads() == 0
    saved = _saved_filenames(data, "downloads.json" if movable else "downloads.json.new")
    assert sorted(saved) == ["b_2026-01.zim", "c_2026-01.zim"], "what only the list beside named was lost"


def test_a_list_beside_that_cannot_be_set_aside_nor_emptied_stays_for_the_next_start(tmp_path, monkeypatch, caplog):
    import logging

    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, json.dumps({"pending": [_other_record()]}).encode())
    beside = _a_list_saved_beside_with_a_bad_record(data)
    _refuse_setting_aside(monkeypatch, "downloads.json.new")
    _disk_full_for_the_pending_downloads(monkeypatch, "downloads.json.new")
    monkeypatch.setenv("ZIMI_OFFLINE", "1")
    with caplog.at_level(logging.WARNING, logger="zimi"):
        assert lib.resume_pending_downloads() == 0
    assert _saved_filenames(data) == ["b_2026-01.zim", "c_2026-01.zim"]
    assert (data / "downloads.json.new").read_bytes() == beside
    said = [r.getMessage() for r in caplog.records if r.getMessage().startswith("downloads.json.new")]
    assert len(said) == 1 and "the next start adds from it again" in said[0], said


def test_a_list_beside_that_downloads_json_now_holds_all_of_is_deleted_not_copied(tmp_path, monkeypatch):
    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, json.dumps({"pending": [_other_record()]}).encode())
    (data / "downloads.json.new").write_text(json.dumps({"pending": [_c_record()]}), encoding="utf-8")
    monkeypatch.setenv("ZIMI_OFFLINE", "1")
    assert lib.resume_pending_downloads() == 0
    assert _saved_filenames(data) == ["b_2026-01.zim", "c_2026-01.zim"]
    assert sorted(os.listdir(data)) == ["downloads.json"]


def test_starts_saving_beside_a_file_that_cannot_be_set_aside_make_no_copy_of_their_own_list(tmp_path, monkeypatch):
    # downloads.json lists a bad record and cannot be moved: each start saves
    # its list to downloads.json.new again, and a copy of the list it saved
    # itself would keep nothing more (and push real copies out of the last 3).
    import zimi.library as lib

    listed = json.dumps({"pending": [_other_record(), _record(size_bytes="big")]}).encode()
    data = _in_process(tmp_path, monkeypatch, listed)
    _refuse_setting_aside(monkeypatch)
    monkeypatch.setenv("ZIMI_OFFLINE", "1")
    for _ in range(3):
        assert lib.resume_pending_downloads() == 0
        _restart(monkeypatch)
    assert _saved_filenames(data, "downloads.json.new") == ["b_2026-01.zim"]
    assert _copies(data) == []


def test_a_directory_beside_a_file_that_cannot_be_set_aside_is_moved_aside_for_the_list(tmp_path, monkeypatch):
    # It cannot be copied: it is moved aside instead, so the list can be
    # saved where it was.
    import zimi.library as lib

    listed = json.dumps({"pending": [_other_record(), _record(size_bytes="big")]}).encode()
    data = _in_process(tmp_path, monkeypatch, listed)
    (data / "downloads.json.new").mkdir()
    _refuse_setting_aside(monkeypatch)
    monkeypatch.setenv("ZIMI_OFFLINE", "1")
    assert lib.resume_pending_downloads() == 0
    assert _saved_filenames(data, "downloads.json.new") == ["b_2026-01.zim"]
    assert (data / _the_copy(data)).is_dir()


def test_a_list_beside_saved_at_the_same_time_as_downloads_json_gives_way_to_its_record(tmp_path, monkeypatch):
    # Saved in the same tick (file times are coarse on some file systems):
    # for a download both list, downloads.json's record goes.
    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, json.dumps({"pending": [_other_record()]}).encode())
    _a_list_saved_beside(data)
    then = time.time() - 3600
    for name in ("downloads.json", "downloads.json.new"):
        os.utime(data / name, (then, then))
    monkeypatch.setenv("ZIMI_OFFLINE", "1")
    assert lib.resume_pending_downloads() == 0
    with open(data / "downloads.json", encoding="utf-8") as f:
        saved = json.load(f)["pending"]
    assert [(it["filename"], it["size_bytes"]) for it in saved] == [("b_2026-01.zim", 1000), ("c_2026-01.zim", 1000)]


def _refuse_deleting(monkeypatch, name):
    """Deleting the file called `name` fails (as when another program has it
    open on Windows); every other delete works."""
    real_remove = os.remove

    def refusing_remove(path, *args, **kwargs):
        if os.path.basename(os.fspath(path)) == name:
            raise PermissionError(13, "Permission denied", os.fspath(path))
        return real_remove(path, *args, **kwargs)

    monkeypatch.setattr(os, "remove", refusing_remove)


def _said_of_the_list_beside(caplog):
    return [r.getMessage() for r in caplog.records if r.getMessage().startswith("downloads.json.new")]


def test_a_list_beside_that_cannot_be_deleted_once_it_took_the_files_place_is_said(tmp_path, monkeypatch, caplog):
    # downloads.json is missing: the start goes by downloads.json.new and
    # saves its list to downloads.json; the list beside it cannot be deleted
    # then, and the log says so.
    import logging

    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, None)
    (data / "downloads.json.new").write_text(json.dumps({"pending": [_record()]}), encoding="utf-8")
    _refuse_deleting(monkeypatch, "downloads.json.new")
    monkeypatch.setenv("ZIMI_OFFLINE", "1")
    with caplog.at_level(logging.WARNING, logger="zimi"):
        assert lib.resume_pending_downloads() == 0
    assert _saved_filenames(data) == ["a_2026-01.zim"]
    said = _said_of_the_list_beside(caplog)
    assert len(said) == 1 and "could not be deleted" in said[0] and "PermissionError" in said[0], said


@pytest.mark.parametrize("found", ["not JSON", "no permission"])
def test_a_list_beside_zimi_cannot_read_is_kept_as_a_copy_that_keeps_every_partial_for_seven_days(
    tmp_path, monkeypatch, caplog, found
):
    import logging

    import zimi.library as lib

    _in_process(tmp_path, monkeypatch, json.dumps({"pending": [_other_record()]}).encode(), ["c_2026-01.zim.tmp"])
    data = tmp_path / "data"
    (data / "downloads.json.new").write_bytes(b"{not json")
    if found == "no permission":
        _refuse_opening(monkeypatch, _os_error(errno.EACCES), which=lambda path: str(path).endswith(".new"))
    now = _fake_clock(monkeypatch)
    start = now[0]
    with caplog.at_level(logging.WARNING, logger="zimi"):
        lib.classify_partials()  # the startup sweep
    assert _saved_filenames(data) == ["b_2026-01.zim"]
    assert (data / _the_copy(data)).read_bytes() == b"{not json"
    said = _said_of_the_list_beside(caplog)
    assert len(said) == 1 and "could not be read" in said[0] and "adds 0" not in said[0], said
    assert _the_copy(data) in said[0]
    now[0] = start + 7 * 86400 - 1
    protected, orphaned = lib.classify_partials()
    assert [p["filename"] for p in protected] == ["c_2026-01.zim.tmp"] and orphaned == []
    now[0] = start + 7 * 86400 + 1
    protected, orphaned = lib.classify_partials()
    assert protected == [] and [o["filename"] for o in orphaned] == ["c_2026-01.zim.tmp"]


def test_a_list_beside_that_cannot_be_set_aside_is_said_once_a_run(tmp_path, monkeypatch, caplog):
    # The startup sweep and the resume each read downloads.json at startup.
    import logging

    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, json.dumps({"pending": [_other_record()]}).encode())
    _a_list_saved_beside_with_a_bad_record(data)
    _refuse_setting_aside(monkeypatch, "downloads.json.new")
    monkeypatch.setenv("ZIMI_OFFLINE", "1")
    with caplog.at_level(logging.WARNING, logger="zimi"):
        lib.classify_partials()  # the startup sweep
        assert lib.resume_pending_downloads() == 0
    assert len(_said_of_the_list_beside(caplog)) == 1, caplog.text


def test_a_download_a_list_beside_names_twice_is_added_once(tmp_path, monkeypatch, caplog):
    import logging

    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, json.dumps({"pending": [_other_record()]}).encode())
    (data / "downloads.json.new").write_text(json.dumps({"pending": [_c_record(), _c_record()]}), encoding="utf-8")
    with caplog.at_level(logging.WARNING, logger="zimi"):
        lib.classify_partials()  # the startup sweep
    assert _saved_filenames(data) == ["b_2026-01.zim", "c_2026-01.zim"]
    (said,) = _said_of_the_list_beside(caplog)
    assert "adds 1 pending download(s)" in said, said


def test_a_bad_record_in_a_list_beside_is_said_as_one_in_downloads_json_is(tmp_path, monkeypatch, caplog):
    import logging

    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, json.dumps({"pending": [_other_record()]}).encode())
    (data / "downloads.json.new").write_text(
        json.dumps({"pending": [_c_record(), _record(size_bytes="big")]}), encoding="utf-8"
    )
    monkeypatch.setenv("ZIMI_OFFLINE", "1")
    with caplog.at_level(logging.WARNING, logger="zimi"):
        assert lib.resume_pending_downloads() == 0
    assert _saved_filenames(data) == ["b_2026-01.zim", "c_2026-01.zim"]
    (said,) = _said_of_the_list_beside(caplog)
    assert "1 pending download(s) in a shape Zimi never saves" in said, said
    assert _the_copy(data) in said, "the list with the bad record was not kept as a copy"


def test_the_startup_sweep_saves_what_the_list_beside_adds_before_any_resume(tmp_path, monkeypatch):
    # Zimi stops after its startup sweep, before the resume: the downloads
    # only the list beside the file named are in downloads.json for the next
    # start.
    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, json.dumps({"pending": [_other_record()]}).encode())
    _a_list_saved_beside(data)
    lib.classify_partials()  # the startup sweep
    assert _saved_filenames(data) == ["b_2026-01.zim", "c_2026-01.zim"]


def _disk_full_while_copying(monkeypatch):
    """Copying a file fails part-way, as on a full disk: half of it is
    written, then ENOSPC. Returns a function that frees the disk again."""
    import shutil

    real_copyfile = shutil.copyfile

    def half_then_full(src, dst, *args, **kwargs):
        with open(src, "rb") as f:
            body = f.read()
        with open(dst, "wb") as f:
            f.write(body[: len(body) // 2])
        raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), os.fspath(dst))

    monkeypatch.setattr(shutil, "copyfile", half_then_full)
    return lambda: monkeypatch.setattr(shutil, "copyfile", real_copyfile)


def test_a_full_disk_never_loses_what_only_a_list_beside_a_file_that_cannot_be_set_aside_lists(
    tmp_path, monkeypatch, caplog
):
    # downloads.json lists a bad record and cannot be moved, so the start
    # saves to downloads.json.new itself, after copying it aside. The disk is
    # full: the copy fails part-way and so does the save. downloads.json.new
    # stays where it is, as it was, and no half-written copy is left to count
    # as one of the last 3: the next start resumes what only it lists.
    import logging

    import zimi.library as lib

    listed = json.dumps({"pending": [_other_record(), _record(size_bytes="big")]}).encode()
    data = _in_process(tmp_path, monkeypatch, listed)
    beside = json.dumps({"pending": [_c_record(), _record(size_bytes="big")]}).encode()
    (data / "downloads.json.new").write_bytes(beside)
    _refuse_setting_aside(monkeypatch)
    monkeypatch.setenv("ZIMI_OFFLINE", "1")
    free_copies = _disk_full_while_copying(monkeypatch)
    free = _disk_full_for_the_pending_downloads(monkeypatch)
    with caplog.at_level(logging.WARNING, logger="zimi"):
        assert lib.resume_pending_downloads() == 0
    assert (data / "downloads.json.new").is_file(), "downloads.json.new was moved aside for a save that failed"
    assert (data / "downloads.json.new").read_bytes() == beside
    assert _copies(data) == [], "a half-written copy was left"
    said = _said_of_the_list_beside(caplog)
    assert len(said) == 1 and "could not be kept as a copy (OSError)" in said[0], said
    free()
    free_copies()
    _restart(monkeypatch)
    assert lib.resume_pending_downloads() == 0
    assert _saved_filenames(data, "downloads.json.new") == ["b_2026-01.zim", "c_2026-01.zim"]
    assert [(data / c).read_bytes() for c in _copies(data)] == [beside]


def test_a_copy_cut_short_by_a_crash_is_deleted_at_the_next_start(tmp_path, monkeypatch):
    # Zimi stopped while copying downloads.json.new aside: the part written
    # is no copy, and the next start deletes it (only that).
    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, b'{"pending": []}')
    part = _copy_name(time.time() - 86400) + ".part"
    (data / part).write_bytes(b'{"pending": [')
    (data / "downloads.json.corrupt-notes.part").write_bytes(b"not Zimi's")
    lib.classify_partials()
    assert sorted(os.listdir(data)) == ["downloads.json", "downloads.json.corrupt-notes.part"]


def test_a_directory_named_as_a_copy_cut_short_stays_and_the_sweep_goes_on(tmp_path, monkeypatch):
    # What is in a directory is not Zimi's to delete: it stays, the copy cut
    # short beside it goes, and the startup sweep still finds the orphan.
    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, b'{"pending": []}', ["orphan_2026-01.zim.tmp"])
    folder = data / (_copy_name(time.time() - 2 * 86400) + ".part")
    folder.mkdir()
    (folder / "notes.txt").write_bytes(b"someone's")
    part = _copy_name(time.time() - 86400) + ".part"
    (data / part).write_bytes(b'{"pending": [')
    try:
        protected, orphaned = lib.classify_partials()
    except OSError as e:
        pytest.fail("the sweep stopped at the directory: %r" % e)
    assert sorted(os.listdir(data)) == sorted(["downloads.json", folder.name])
    assert (folder / "notes.txt").read_bytes() == b"someone's"
    assert protected == [] and [o["filename"] for o in orphaned] == ["orphan_2026-01.zim.tmp"]


def _in_an_older_shape(record):
    """`record` as an older Zimi saved it: no piece checks, download mirror
    or probe results."""
    return {k: v for k, v in record.items() if k not in ("verified_bytes", "mirror", "mirror_locked", "dropped", "probed")}


def test_starts_beside_a_file_in_an_older_shape_that_cannot_be_set_aside_never_push_out_real_copies(
    tmp_path, monkeypatch
):
    # downloads.json, saved by an older Zimi, lists a bad record and cannot be
    # moved, nor can downloads.json.new: each start saves its list (in
    # today's shape) beside it again. The downloads it lists are all in the
    # list each start goes by, so no copy is made of it, and the last 3 real
    # copies stay.
    import zimi.library as lib

    listed = json.dumps({"pending": [_in_an_older_shape(_other_record()), _record(size_bytes="big")]}).encode()
    data = _in_process(tmp_path, monkeypatch, listed)
    (data / "downloads.json.new").write_text(
        json.dumps({"pending": [_other_record(), _c_record()]}), encoding="utf-8"
    )
    real = [_copy_name(time.time() - days * 86400) for days in (3, 2, 1)]
    for name in real:
        (data / name).write_bytes(b"not json")
    _refuse_setting_aside(monkeypatch)
    _refuse_setting_aside(monkeypatch, "downloads.json.new")
    monkeypatch.setenv("ZIMI_OFFLINE", "1")
    for _ in range(4):
        assert lib.resume_pending_downloads() == 0
        _restart(monkeypatch)
    assert _copies(data) == real
    assert sorted(_saved_filenames(data, "downloads.json.new")) == ["b_2026-01.zim", "c_2026-01.zim"]


def _resumed_beside_a_file_that_cannot_be_set_aside(mirrors, monkeypatch, **saved):
    """downloads.json lists the download of `mirrors` (`saved` adds to its
    record) and a bad record, and cannot be moved: the restart's resume,
    with the download held before it reads its .meta4. Returns the
    download. Its downloads are this test's own (_restart), so none is left
    for the next test."""
    import zimi.library as lib
    import zimi.server as srv

    _restart(monkeypatch)
    record = _record(url=mirrors.meta4_url, filename=mirrors.filename, size_bytes=len(mirrors.body), **saved)
    with open(os.path.join(srv.ZIMI_DATA_DIR, "downloads.json"), "w", encoding="utf-8") as f:
        json.dump({"pending": [record, _record(size_bytes="big")]}, f)
    _refuse_setting_aside(monkeypatch)
    assert lib.resume_pending_downloads() == 1
    return _the_download(mirrors)


def _the_download(mirrors):
    """The download of `mirrors` this run has."""
    import zimi.library as lib

    return next(d for d in lib._active_downloads.values() if d["filename"] == mirrors.filename)


def _let_go(gate, downloads):
    """Cancel `downloads` (held at their .meta4 by `gate`), then let them go."""
    for dl in downloads:
        dl["cancelled"] = True
    gate.set()


def test_starts_beside_a_file_that_cannot_be_set_aside_make_no_copy_for_what_changed_in_a_run(
    download_mirrors, monkeypatch
):
    # Each run pauses or resumes the download, so the list saved beside
    # downloads.json records it otherwise than the file does: it lists the
    # same download, so no copy is made of it.
    import zimi.library as lib
    import zimi.server as srv

    mirrors = download_mirrors(countries=("us",))
    gate = mirrors.origin.meta4_gate = threading.Event()
    held = [_resumed_beside_a_file_that_cannot_be_set_aside(mirrors, monkeypatch)]
    try:
        for _ in range(3):
            dl = held[-1]
            manage_post("/manage/resume" if dl.get("paused") else "/manage/pause", id=dl["id"])
            _restart(monkeypatch)
            assert lib.resume_pending_downloads() == 1
            held.append(_the_download(mirrors))
        assert _copies(srv.ZIMI_DATA_DIR) == []
    finally:
        _let_go(gate, held)


@pytest.mark.parametrize(
    "saved_days_before",
    [0, pytest.param(5, marks=pytest.mark.skipif(sys.platform == "win32", reason="a move changes no time on Windows"))],
    ids=["saved as it was set aside", "saved days before it was set aside"],
)
def test_a_copy_set_aside_before_a_start_with_the_clock_behind_keeps_its_name_and_its_partials(
    tmp_path, monkeypatch, saved_days_before
):
    # A device that starts before its clock is set (1970): a copy set aside
    # a day ago looks named for the future, but its file says it is not. It
    # keeps its name, and keeps every partial for 7 days from when it was
    # set aside, before and after the clock is set, and across a restart.
    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, b'{"pending": []}', ["other_2026-01.zim.tmp"])
    set_aside = int(time.time()) - 86400
    name = _copy_name(set_aside)
    (data / name).write_bytes(b"{not json")
    saved = set_aside - saved_days_before * 86400  # a move keeps the time the file was last saved
    os.utime(data / name, (saved, saved))
    now = _fake_clock(monkeypatch, at=0)
    for clock in (0, time.time(), "restart", set_aside + 7 * 86400 - 60):
        if clock == "restart":
            _restart(monkeypatch)
        else:
            now[0] = clock
        protected, orphaned = lib.classify_partials()
        assert _copies(data) == [name], "the copy was renamed with the clock at %s" % clock
        assert [p["filename"] for p in protected] == ["other_2026-01.zim.tmp"] and orphaned == [], clock
    now[0] = set_aside + 7 * 86400 + 1
    protected, orphaned = lib.classify_partials()
    assert protected == [] and [o["filename"] for o in orphaned] == ["other_2026-01.zim.tmp"]


@pytest.mark.parametrize("ahead, renamed", [(2 * 86400, True), (12 * 3600, False)], ids=["2 days", "12 hours"])
def test_only_a_copy_named_more_than_a_day_ahead_of_now_is_renamed(tmp_path, monkeypatch, ahead, renamed):
    # Set aside with the clock that far ahead (its file's times too). Either
    # way it keeps every partial no longer than 7 days from now.
    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, b'{"pending": []}', ["other_2026-01.zim.tmp"])
    now = _fake_clock(monkeypatch)
    start = now[0]
    name = _copy_name(start + ahead)
    (data / name).write_bytes(b"{not json")
    os.utime(data / name, (start + ahead, start + ahead))
    lib.classify_partials()
    assert _copies(data) == [_copy_name(start) if renamed else name]
    now[0] = start + 7 * 86400 + 1
    protected, orphaned = lib.classify_partials()
    assert protected == [] and [o["filename"] for o in orphaned] == ["other_2026-01.zim.tmp"]


def test_a_copy_set_aside_with_the_clock_ahead_is_renamed_once_the_clock_is_right(tmp_path, monkeypatch):
    # The clock was 30 days ahead when downloads.json was set aside: the copy's
    # name and its file's times are 30 days ahead. Once the clock is right, it
    # is renamed for now, and keeps every partial no longer than 7 days.
    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, b"{not json", ["other_2026-01.zim.tmp"])
    start = 1_800_000_000  # past _CLOCK_FLOOR, whatever the real clock says
    now = _fake_clock(monkeypatch, at=start + 30 * 86400)
    lib.classify_partials()  # the startup sweep sets it aside
    ahead = _the_copy(data)
    assert ahead == _copy_name(start + 30 * 86400)
    os.utime(data / ahead, (now[0], now[0]))  # as that clock left it
    now[0] = start
    _restart(monkeypatch)
    protected, orphaned = lib.classify_partials()
    assert _copies(data) == [_copy_name(start)], "the copy kept its name from the clock that was ahead"
    assert [p["filename"] for p in protected] == ["other_2026-01.zim.tmp"] and orphaned == []
    now[0] = start + 7 * 86400 + 1
    protected, orphaned = lib.classify_partials()
    assert protected == [] and [o["filename"] for o in orphaned] == ["other_2026-01.zim.tmp"]


def test_copies_set_aside_with_the_clock_ahead_never_push_out_a_copy_just_set_aside(tmp_path, monkeypatch):
    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, b"{not json")
    start = 1_800_000_000  # past _CLOCK_FLOOR, whatever the real clock says
    for days in (10, 20, 30):
        name = _copy_name(start + days * 86400)
        (data / name).write_bytes(b"not json %d" % days)
        os.utime(data / name, (start + days * 86400, start + days * 86400))
    _fake_clock(monkeypatch, at=start)
    lib.classify_partials()  # the startup sweep sets downloads.json aside
    assert b"{not json" in [(data / c).read_bytes() for c in _copies(data)], "the copy just set aside was deleted"
    assert len(_copies(data)) == 3


@pytest.mark.parametrize("found", ["not JSON", "no permission"])
def test_a_list_beside_zimi_cannot_read_nor_set_aside_stays_and_keeps_every_partial_while_it_does(
    tmp_path, monkeypatch, caplog, found
):
    # Not emptied: what it lists may still be recovered by hand, and as Zimi
    # cannot tell which partials it names, it keeps them all while it stays.
    import logging

    import zimi.library as lib

    _in_process(tmp_path, monkeypatch, json.dumps({"pending": [_other_record()]}).encode(), ["c_2026-01.zim.tmp"])
    data = tmp_path / "data"
    (data / "downloads.json.new").write_bytes(b"{not json")
    if found == "no permission":
        _refuse_opening(monkeypatch, _os_error(errno.EACCES), which=lambda path: str(path).endswith(".new"))
    _refuse_setting_aside(monkeypatch, "downloads.json.new")
    now = _fake_clock(monkeypatch)
    with caplog.at_level(logging.WARNING, logger="zimi"):
        lib.classify_partials()  # the startup sweep
    assert (data / "downloads.json.new").read_bytes() == b"{not json"
    assert _saved_filenames(data) == ["b_2026-01.zim"]
    said = _said_of_the_list_beside(caplog)
    assert len(said) == 1 and "could not be set aside (PermissionError), so it stays as it is" in said[0], said
    now[0] += 30 * 86400
    protected, orphaned = lib.classify_partials()
    assert [p["filename"] for p in protected] == ["c_2026-01.zim.tmp"] and orphaned == []


@pytest.mark.parametrize("found", ["clean, and it cannot be saved", "missing, and it cannot be set aside"])
def test_a_list_beside_zimi_cannot_read_left_in_place_keeps_every_partial_whatever_downloads_json_is(
    tmp_path, monkeypatch, caplog, found
):
    # downloads.json.new is not JSON. Whatever downloads.json is like, while
    # that list stays as it is Zimi cannot tell which partials it names, so
    # the startup sweep keeps them all, and the log says it stays, once.
    import logging

    import zimi.library as lib

    missing = found.startswith("missing")
    listed = None if missing else json.dumps({"pending": [_other_record()]}).encode()
    data = _in_process(tmp_path, monkeypatch, listed, ["c_2026-01.zim.tmp"])
    (data / "downloads.json.new").write_bytes(b"{not json")
    if missing:
        _refuse_setting_aside(monkeypatch, "downloads.json.new")
    else:
        _disk_full_for_the_pending_downloads(monkeypatch)
    with caplog.at_level(logging.WARNING, logger="zimi"):
        protected, orphaned = lib.classify_partials()  # the startup sweep
        lib.classify_partials()
    assert (data / "downloads.json.new").read_bytes() == b"{not json"
    assert [p["filename"] for p in protected] == ["c_2026-01.zim.tmp"] and orphaned == []
    said = _said_of_the_list_beside(caplog)
    assert len(said) == 1 and "could not be read" in said[0] and "stays" in said[0], said


@pytest.mark.parametrize("found", ["missing", "corrupt, and it can be set aside"])
def test_a_list_beside_zimi_cannot_read_is_set_aside_at_the_first_start_and_keeps_every_partial_for_7_days(
    tmp_path, monkeypatch, caplog, found
):
    # downloads.json lists nothing Zimi can read, and downloads.json.new is
    # not JSON: the first start sets it aside as a copy and says so. Like any
    # copy Zimi could not parse, it keeps every partial for 7 days from then,
    # across restarts, and no longer.
    import logging

    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, None if found == "missing" else b"{not json", ["c_2026-01.zim.tmp"])
    (data / "downloads.json.new").write_bytes(b"{not json either")
    now = _fake_clock(monkeypatch)
    start = now[0]
    with caplog.at_level(logging.WARNING, logger="zimi"):
        protected, orphaned = lib.classify_partials()  # the startup sweep
    assert [p["filename"] for p in protected] == ["c_2026-01.zim.tmp"] and orphaned == []
    assert not (data / "downloads.json.new").exists(), "it was left in place"
    kept = [c for c in _copies(data) if (data / c).read_bytes() == b"{not json either"]
    assert len(kept) == 1, sorted(os.listdir(data))
    said = _said_of_the_list_beside(caplog)
    assert len(said) == 1 and "could not be read" in said[0] and kept[0] in said[0], said
    for at, swept in ((start + 7 * 86400 - 60, False), (start + 7 * 86400 + 60, True)):
        _restart(monkeypatch)
        now[0] = at
        protected, orphaned = lib.classify_partials()  # the startup sweep
        if swept:
            assert protected == [] and [o["filename"] for o in orphaned] == ["c_2026-01.zim.tmp"]
        else:
            assert [p["filename"] for p in protected] == ["c_2026-01.zim.tmp"] and orphaned == []


@pytest.mark.parametrize(
    "found",
    [
        "missing, and the list beside cannot be set aside",
        "corrupt and movable, and the list beside cannot be set aside",
        "missing, and the list beside can be set aside",
    ],
)
def test_a_list_beside_zimi_cannot_read_is_said_once_at_a_start_whatever_downloads_json_is(
    tmp_path, monkeypatch, caplog, found
):
    # A start reads downloads.json twice at startup: the startup sweep, then
    # the resume. downloads.json.new is not JSON: it is set aside, or tried,
    # once, and said once, and every partial is kept.
    import logging

    import zimi.library as lib

    missing = found.startswith("missing")
    refused = "cannot be set aside" in found
    data = _in_process(tmp_path, monkeypatch, None if missing else b"{not json", ["c_2026-01.zim.tmp"])
    (data / "downloads.json.new").write_bytes(b"{not json either")
    if refused:
        _refuse_setting_aside(monkeypatch, "downloads.json.new")
    monkeypatch.setenv("ZIMI_OFFLINE", "1")
    with caplog.at_level(logging.WARNING, logger="zimi"):
        protected, orphaned = lib.classify_partials()  # the startup sweep
        assert lib.resume_pending_downloads() == 0
    assert [p["filename"] for p in protected] == ["c_2026-01.zim.tmp"] and orphaned == []
    said = _said_of_the_list_beside(caplog)
    assert len(said) == 1 and "could not be read" in said[0], said
    if refused:
        assert (data / "downloads.json.new").read_bytes() == b"{not json either"
        protected, orphaned = lib.classify_partials()
        assert [p["filename"] for p in protected] == ["c_2026-01.zim.tmp"] and orphaned == []
    else:
        assert not (data / "downloads.json.new").exists()


# ── downloads.json cannot be set aside: the list saved beside it is the newer ──


def test_a_download_finished_beside_a_file_that_cannot_be_set_aside_does_not_come_back(download_mirrors, monkeypatch):
    import zimi.library as lib
    import zimi.server as srv

    mirrors = download_mirrors(countries=("us",))
    dl = _resumed_beside_a_file_that_cannot_be_set_aside(mirrors, monkeypatch)
    assert wait_for(lambda: download_status(dl["id"])["done"], timeout=30), "never finished"
    assert download_status(dl["id"])["error"] is None
    data = srv.ZIMI_DATA_DIR
    assert wait_for(lambda: _saved_filenames(Path(data), "downloads.json.new") == []), "the finished download is saved"
    _restart(monkeypatch)
    assert lib.resume_pending_downloads() == 0, "the finished download came back"
    assert _saved_filenames(Path(data), "downloads.json.new") == []


def test_a_download_paused_beside_a_file_that_cannot_be_set_aside_stays_paused_after_a_restart(
    download_mirrors, monkeypatch
):
    import zimi.library as lib

    mirrors = download_mirrors(countries=("us",))
    gate = mirrors.origin.meta4_gate = threading.Event()
    held = [_resumed_beside_a_file_that_cannot_be_set_aside(mirrors, monkeypatch)]
    try:
        manage_post("/manage/pause", id=held[0]["id"])
        _restart(monkeypatch)
        assert lib.resume_pending_downloads() == 1
        held.append(_the_download(mirrors))
        assert download_status(held[-1]["id"])["paused"] is True, "it came back running, as downloads.json had it"
    finally:
        _let_go(gate, held)


def test_a_download_cancelled_beside_a_file_that_cannot_be_set_aside_does_not_come_back(tmp_path, monkeypatch):
    import zimi.library as lib

    listed = json.dumps({"pending": [_other_record(), _c_record(), _record(size_bytes="big")]}).encode()
    data = _in_process(tmp_path, monkeypatch, listed)
    _refuse_setting_aside(monkeypatch)
    _held_for_the_download_window(monkeypatch)
    lib.resume_pending_downloads()
    (c_id,) = [q["id"] for q in lib._download_queue if q["filename"] == "c_2026-01.zim"]
    assert lib._cancel_download(c_id)[0] == "removed"
    _restart(monkeypatch)
    _held_for_the_download_window(monkeypatch)
    lib.resume_pending_downloads()
    assert [q["filename"] for q in lib._download_queue] == ["b_2026-01.zim"], "the cancelled download came back"
    assert _saved_filenames(data, "downloads.json.new") == ["b_2026-01.zim"]
    assert (data / "downloads.json").read_bytes() == listed


def test_a_download_cancelled_beside_a_file_that_cannot_be_set_aside_does_not_come_back_after_a_remount(
    tmp_path, monkeypatch
):
    # downloads.json is the same file, byte for byte, at the next start, but
    # on another device or inode (the disk was mounted again, or the file
    # restored from a backup): the list saved beside it is still the newer.
    import shutil

    import zimi.library as lib

    listed = json.dumps({"pending": [_other_record(), _c_record(), _record(size_bytes="big")]}).encode()
    data = _in_process(tmp_path, monkeypatch, listed)
    _refuse_setting_aside(monkeypatch)
    _held_for_the_download_window(monkeypatch)
    lib.resume_pending_downloads()
    (c_id,) = [q["id"] for q in lib._download_queue if q["filename"] == "c_2026-01.zim"]
    assert lib._cancel_download(c_id)[0] == "removed"
    before = os.stat(data / "downloads.json")
    shutil.copy2(data / "downloads.json", data / "elsewhere")
    os.rename(data / "elsewhere", data / "downloads.json")  # os.replace refuses downloads.json here
    assert os.stat(data / "downloads.json").st_ino != before.st_ino
    _restart(monkeypatch)
    _held_for_the_download_window(monkeypatch)
    lib.resume_pending_downloads()
    assert [q["filename"] for q in lib._download_queue] == ["b_2026-01.zim"], "the cancelled download came back"


def test_a_download_cancelled_while_zimi_could_not_read_the_file_does_not_come_back_once_it_can(tmp_path, monkeypatch):
    # downloads.json lists b, c and a bad record, and cannot be set aside: a
    # start saves b and c beside it. The next start cannot read it, goes by
    # the list beside it, and c is cancelled. At the start after that it can
    # be read again, unchanged: the list beside it is still the newer, so c
    # does not come back.
    import zimi.library as lib

    listed = json.dumps({"pending": [_other_record(), _c_record(), _record(size_bytes="big")]}).encode()
    data = _in_process(tmp_path, monkeypatch, listed)
    _refuse_setting_aside(monkeypatch)
    _held_for_the_download_window(monkeypatch)
    lib.resume_pending_downloads()
    _restart(monkeypatch)
    _refuse_opening(monkeypatch, _os_error(errno.EACCES))
    _held_for_the_download_window(monkeypatch)
    lib.resume_pending_downloads()
    (c_id,) = [q["id"] for q in lib._download_queue if q["filename"] == "c_2026-01.zim"]
    assert lib._cancel_download(c_id)[0] == "removed"
    assert _saved_filenames(data, "downloads.json.new") == ["b_2026-01.zim"]
    monkeypatch.delattr(lib, "open")  # readable again
    _restart(monkeypatch)
    _held_for_the_download_window(monkeypatch)
    lib.resume_pending_downloads()
    assert [q["filename"] for q in lib._download_queue] == ["b_2026-01.zim"], "the cancelled download came back"
    assert (data / "downloads.json").read_bytes() == listed


def test_a_download_only_downloads_json_lists_is_not_lost_when_the_list_beside_it_could_not_be_saved_at_startup(
    tmp_path, monkeypatch
):
    # downloads.json lists a (and a bad record) and cannot be moved; the list
    # beside it lists b. The disk is full at the startup sweep, so the list
    # with both is not saved, and the resume goes by downloads.json.new (b).
    # A save later in the run, once there is room, has no a: it must not
    # stand in for downloads.json, so the next start still resumes a.
    import zimi.library as lib

    listed = json.dumps({"pending": [_record(), _record(filename="bad_2026-01.zim", url=[1])]}).encode()
    data = _in_process(tmp_path, monkeypatch, listed)
    (data / "downloads.json.new").write_text(json.dumps({"pending": [_other_record()]}), encoding="utf-8")
    _refuse_setting_aside(monkeypatch)
    _held_for_the_download_window(monkeypatch)
    free = _disk_full_for_the_pending_downloads(monkeypatch, "downloads.json.new")
    lib.classify_partials()  # the startup sweep
    lib.resume_pending_downloads()
    free()
    lib._save_pending_downloads()
    assert _saved_filenames(data, "downloads.json.new") == ["b_2026-01.zim"]
    _restart(monkeypatch)
    _held_for_the_download_window(monkeypatch)
    lib.resume_pending_downloads()
    assert sorted(q["filename"] for q in lib._download_queue) == ["a_2026-01.zim", "b_2026-01.zim"], "a was lost"


def test_a_download_cancelled_beside_a_file_that_cannot_be_set_aside_does_not_come_back_after_a_full_disk_at_startup(
    tmp_path, monkeypatch
):
    # downloads.json lists b, c and a bad record, and cannot be set aside: c is
    # cancelled, and the list beside it, saved over it, lists only b. The
    # next start goes by that list in downloads.json's place, but the disk is
    # full when it saves it; a later save, with room, is still saved over
    # downloads.json, so the start after that does not bring c back.
    import zimi.library as lib

    listed = json.dumps({"pending": [_other_record(), _c_record(), _record(size_bytes="big")]}).encode()
    data = _in_process(tmp_path, monkeypatch, listed)
    _refuse_setting_aside(monkeypatch)
    _held_for_the_download_window(monkeypatch)
    lib.resume_pending_downloads()
    (c_id,) = [q["id"] for q in lib._download_queue if q["filename"] == "c_2026-01.zim"]
    assert lib._cancel_download(c_id)[0] == "removed"
    _restart(monkeypatch)
    _held_for_the_download_window(monkeypatch)
    free = _disk_full_for_the_pending_downloads(monkeypatch, "downloads.json.new")
    lib.resume_pending_downloads()
    free()
    lib._save_pending_downloads()
    assert _saved_filenames(data, "downloads.json.new") == ["b_2026-01.zim"]
    _restart(monkeypatch)
    _held_for_the_download_window(monkeypatch)
    lib.resume_pending_downloads()
    assert [q["filename"] for q in lib._download_queue] == ["b_2026-01.zim"], "the cancelled download came back"


def test_a_start_going_by_the_list_saved_over_downloads_json_says_it_goes_by_it_in_its_place(
    tmp_path, monkeypatch, caplog
):
    # c was cancelled the run before: the log says the list beside
    # downloads.json is used in its place, not that it adds nothing to it.
    import logging

    import zimi.library as lib

    listed = json.dumps({"pending": [_other_record(), _c_record(), _record(size_bytes="big")]}).encode()
    data = _in_process(tmp_path, monkeypatch, listed)
    _refuse_setting_aside(monkeypatch)
    _held_for_the_download_window(monkeypatch)
    lib.resume_pending_downloads()
    (c_id,) = [q["id"] for q in lib._download_queue if q["filename"] == "c_2026-01.zim"]
    assert lib._cancel_download(c_id)[0] == "removed"
    _restart(monkeypatch)
    _held_for_the_download_window(monkeypatch)
    with caplog.at_level(logging.WARNING, logger="zimi"):
        lib.resume_pending_downloads()
    (said,) = _said_of_the_list_beside(caplog)
    assert said.startswith("downloads.json.new is used in place of downloads.json, the list it was saved over"), said
    assert _saved_filenames(data, "downloads.json.new") == ["b_2026-01.zim"]


def test_a_download_added_by_hand_to_downloads_json_saved_over_resumes(tmp_path, monkeypatch):
    # downloads.json cannot be set aside, and the list beside it is saved
    # over it. Someone then adds d to downloads.json by hand: it is no longer
    # the file that list was saved over, so the next start adds d.
    import zimi.library as lib

    bad = _record(size_bytes="big")
    data = _in_process(tmp_path, monkeypatch, json.dumps({"pending": [_other_record(), bad]}).encode())
    _refuse_setting_aside(monkeypatch)
    _held_for_the_download_window(monkeypatch)
    lib.resume_pending_downloads()
    d = _record(url="https://download.kiwix.org/zim/d_2026-01.zim.meta4", filename="d_2026-01.zim")
    with open(data / "downloads.json", "w", encoding="utf-8") as f:
        json.dump({"pending": [_other_record(), d, bad]}, f)
    _restart(monkeypatch)
    _held_for_the_download_window(monkeypatch)
    lib.resume_pending_downloads()
    assert sorted(q["filename"] for q in lib._download_queue) == ["b_2026-01.zim", "d_2026-01.zim"], "d was lost"


def test_a_download_added_by_hand_to_downloads_json_during_a_run_is_not_lost_at_the_next_start(tmp_path, monkeypatch):
    # downloads.json cannot be set aside. During a run someone adds a to it by
    # hand, with a bad record: a later read saves a to downloads.json.new, but
    # a never enters the queue, so a later save has only b. That list was not
    # saved over downloads.json at a start: the next start still adds a.
    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, b'{"pending": []}')
    _refuse_setting_aside(monkeypatch)
    _held_for_the_download_window(monkeypatch)
    lib.resume_pending_downloads()
    (data / "downloads.json").write_text(json.dumps({"pending": [_record(), _c_record(url=[1])]}), encoding="utf-8")
    lib.classify_partials()
    _start_b()
    assert _saved_filenames(data, "downloads.json.new") == ["b_2026-01.zim"]
    _restart(monkeypatch)
    _held_for_the_download_window(monkeypatch)
    lib.resume_pending_downloads()
    assert sorted(q["filename"] for q in lib._download_queue) == ["a_2026-01.zim", "b_2026-01.zim"], "a was lost"


def test_a_download_changed_by_hand_in_downloads_json_saved_over_keeps_the_change(tmp_path, monkeypatch):
    # As above, but the edit keeps the file's size (b's size 1000 made 2000):
    # its bytes differ, so it is not the file that list was saved over, and
    # its record, saved later, wins.
    import zimi.library as lib

    bad = _record(size_bytes="big")
    listed = json.dumps({"pending": [_other_record(), bad]}).encode()
    data = _in_process(tmp_path, monkeypatch, listed)
    _refuse_setting_aside(monkeypatch)
    _held_for_the_download_window(monkeypatch)
    lib.resume_pending_downloads()
    edited = json.dumps({"pending": [_other_record(size_bytes=2000), bad]}).encode()
    assert len(edited) == len(listed)
    (data / "downloads.json").write_bytes(edited)
    then = time.time() + 60  # saved after the list beside it
    os.utime(data / "downloads.json", (then, then))
    _restart(monkeypatch)
    _held_for_the_download_window(monkeypatch)
    lib.resume_pending_downloads()
    assert [(q["filename"], q["size_bytes"]) for q in lib._download_queue] == [("b_2026-01.zim", 2000)]


def test_a_list_beside_older_than_downloads_json_gives_way_to_its_record_and_is_deleted(tmp_path, monkeypatch):
    # Left from an earlier run, it was saved before downloads.json: for a
    # download both list, downloads.json's record is the newer.
    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, json.dumps({"pending": [_other_record()]}).encode())
    (data / "downloads.json.new").write_text(json.dumps({"pending": [_other_record(size_bytes=2000)]}), encoding="utf-8")
    then = time.time() - 3600
    os.utime(data / "downloads.json.new", (then, then))
    monkeypatch.setenv("ZIMI_OFFLINE", "1")
    assert lib.resume_pending_downloads() == 0
    with open(data / "downloads.json", encoding="utf-8") as f:
        assert [(it["filename"], it["size_bytes"]) for it in json.load(f)["pending"]] == [("b_2026-01.zim", 1000)]
    assert sorted(os.listdir(data)) == ["downloads.json"]


def test_a_list_beside_downloads_json_now_holds_all_of_that_cannot_be_deleted_is_emptied(
    tmp_path, monkeypatch, caplog
):
    import logging

    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, json.dumps({"pending": [_other_record()]}).encode())
    (data / "downloads.json.new").write_text(json.dumps({"pending": [_c_record()]}), encoding="utf-8")
    _refuse_deleting(monkeypatch, "downloads.json.new")
    monkeypatch.setenv("ZIMI_OFFLINE", "1")
    with caplog.at_level(logging.WARNING, logger="zimi"):
        assert lib.resume_pending_downloads() == 0
    assert _saved_filenames(data) == ["b_2026-01.zim", "c_2026-01.zim"]
    assert _saved_filenames(data, "downloads.json.new") == []
    said = _said_of_the_list_beside(caplog)
    assert len(said) == 1 and "could not be set aside (PermissionError), so Zimi empties it" in said[0], said


def test_a_list_beside_zimi_cannot_parse_nor_move_is_copied_before_it_is_saved_over(tmp_path, monkeypatch, caplog):
    # downloads.json lists a bad record and cannot be moved, so the list is
    # saved to downloads.json.new itself, which Zimi cannot parse nor move:
    # its bytes are copied aside first, so what it lists can still be
    # recovered by hand, and the copy keeps every partial for 7 days.
    import logging

    import zimi.library as lib

    listed = json.dumps({"pending": [_other_record(), _record(size_bytes="big")]}).encode()
    data = _in_process(tmp_path, monkeypatch, listed, ["c_2026-01.zim.tmp"])
    (data / "downloads.json.new").write_bytes(b"{not json")
    _refuse_setting_aside(monkeypatch)
    _refuse_setting_aside(monkeypatch, "downloads.json.new")
    monkeypatch.setenv("ZIMI_OFFLINE", "1")
    with caplog.at_level(logging.WARNING, logger="zimi"):
        assert lib.resume_pending_downloads() == 0
    assert [(data / c).read_bytes() for c in _copies(data)] == [b"{not json"], "its bytes were lost"
    said = _said_of_the_list_beside(caplog)
    assert len(said) == 1 and "kept as %s" % _the_copy(data) in said[0], said
    assert _saved_filenames(data, "downloads.json.new") == ["b_2026-01.zim"]
    protected, orphaned = lib.classify_partials()
    assert [p["filename"] for p in protected] == ["c_2026-01.zim.tmp"] and orphaned == []


@pytest.mark.skipif(sys.platform == "win32" or os.geteuid() == 0, reason="needs POSIX permissions, not as root")
def test_a_list_beside_zimi_may_not_read_is_moved_aside_before_it_is_saved_over(tmp_path, monkeypatch):
    # It cannot be copied, so it is moved aside whole for the list.
    import zimi.library as lib

    listed = json.dumps({"pending": [_other_record(), _record(size_bytes="big")]}).encode()
    data = _in_process(tmp_path, monkeypatch, listed)
    (data / "downloads.json.new").write_bytes(b"{not json")
    os.chmod(data / "downloads.json.new", 0)
    _refuse_setting_aside(monkeypatch)
    monkeypatch.setenv("ZIMI_OFFLINE", "1")
    try:
        assert lib.resume_pending_downloads() == 0
        copy = data / _the_copy(data)
        os.chmod(copy, 0o600)
        assert copy.read_bytes() == b"{not json"
    finally:
        for name in os.listdir(data):
            os.chmod(data / name, 0o600)
    assert _saved_filenames(data, "downloads.json.new") == ["b_2026-01.zim"]


def test_a_list_beside_zimi_can_neither_copy_nor_move_before_saving_over_it_is_said(tmp_path, monkeypatch, caplog):
    # downloads.json lists a bad record and cannot be moved, so the list is
    # saved to downloads.json.new itself, which Zimi can neither copy (a
    # directory) nor move aside first.
    import logging

    import zimi.library as lib

    listed = json.dumps({"pending": [_other_record(), _record(size_bytes="big")]}).encode()
    data = _in_process(tmp_path, monkeypatch, listed)
    (data / "downloads.json.new").mkdir()
    _refuse_setting_aside(monkeypatch)
    _refuse_setting_aside(monkeypatch, "downloads.json.new")
    monkeypatch.setenv("ZIMI_OFFLINE", "1")
    with caplog.at_level(logging.WARNING, logger="zimi"):
        assert lib.resume_pending_downloads() == 0
    said = _said_of_the_list_beside(caplog)
    assert len(said) == 1 and "could not be kept as a copy (PermissionError)" in said[0], said
    assert _copies(data) == []


def test_a_list_beside_that_cannot_be_deleted_once_it_took_the_files_place_is_said_once_a_run(
    tmp_path, monkeypatch, caplog
):
    # The startup sweep and the resume each read downloads.json at startup.
    import logging

    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, None)
    (data / "downloads.json.new").write_text(json.dumps({"pending": [_record()]}), encoding="utf-8")
    _refuse_deleting(monkeypatch, "downloads.json.new")
    monkeypatch.setenv("ZIMI_OFFLINE", "1")
    with caplog.at_level(logging.WARNING, logger="zimi"):
        lib.classify_partials()  # the startup sweep
        assert lib.resume_pending_downloads() == 0
    said = _said_of_the_list_beside(caplog)
    assert len(said) == 1 and "could not be deleted" in said[0], said


def test_what_a_list_beside_adds_that_cannot_be_saved_is_said_once_a_run(tmp_path, monkeypatch, caplog):
    import logging

    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, json.dumps({"pending": [_other_record()]}).encode())
    _a_list_saved_beside(data)
    _disk_full_for_the_pending_downloads(monkeypatch)
    monkeypatch.setenv("ZIMI_OFFLINE", "1")
    with caplog.at_level(logging.WARNING, logger="zimi"):
        lib.classify_partials()  # the startup sweep
        assert lib.resume_pending_downloads() == 0
    said = _said_of_the_list_beside(caplog)
    assert len(said) == 1 and "could not be saved" in said[0], said


def test_a_list_beside_with_a_bad_record_is_kept_as_a_copy_though_downloads_json_lists_all_else_it_does(
    tmp_path, monkeypatch
):
    # The bad record can still be recovered by hand from the copy.
    import zimi.library as lib

    data = _in_process(tmp_path, monkeypatch, json.dumps({"pending": [_other_record()]}).encode())
    beside = ('{"pending": [' + json.dumps(_c_record()) + ', "1"]}').encode()
    (data / "downloads.json.new").write_bytes(beside)
    monkeypatch.setenv("ZIMI_OFFLINE", "1")
    assert lib.resume_pending_downloads() == 0
    assert _saved_filenames(data) == ["b_2026-01.zim", "c_2026-01.zim"]
    assert [(data / c).read_bytes() for c in _copies(data)] == [beside]
