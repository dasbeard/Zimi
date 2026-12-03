"""The pending downloads file (downloads.json): Zimi starts whatever it holds.

A file that cannot be read (nested too deep for json, the wrong shape, a
number past what Python reads) is corrupt: Zimi starts and serves anyway,
says so once in its log, and keeps a copy beside it before anything writes
over it, so the pending downloads in it can still be recovered by hand.
Driven against a real `zimi serve` started with that file in its data
directory.
"""

import os
import re
import subprocess
import sys
import time
import urllib.request

import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
READY = re.compile(rb"^READY (\d+)\s*$", re.MULTILINE)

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


def _serve(tmp_path, downloads_json):
    """Start `zimi serve` with `downloads_json` as its pending downloads
    file; (process, its port, its data directory, its log path)."""
    zims, data = tmp_path / "zims", tmp_path / "data"
    zims.mkdir()
    data.mkdir()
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
    }
    with open(log, "wb") as out:
        proc = subprocess.Popen(
            [sys.executable, "-m", "zimi", "serve", "--port", "0"],
            cwd=REPO_ROOT, env=env, stdout=out, stderr=subprocess.STDOUT,
        )
    deadline = time.time() + 30
    while time.time() < deadline:
        found = READY.search(log.read_bytes())
        if found:
            return proc, int(found.group(1)), data, log
        if proc.poll() is not None:
            break
        time.sleep(0.1)
    proc.kill()
    proc.wait(5)
    pytest.fail(f"zimi serve never started (exit {proc.returncode}):\n{log.read_text(encoding='utf-8', errors='replace')[-3000:]}")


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
    [b'{"pending": []}', b"{}", b'{"pending": [{"url": "https://download.kiwix.org/zim/a_2026-01.zim"}]}'],
    ids=["nothing pending", "no list", "a record with no filename"],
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
