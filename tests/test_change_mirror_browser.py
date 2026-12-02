"""Change mirror in Manage → Downloads, at phone width: the download mirror
chip opens a menu of this download's download mirrors, and picking one or
ticking Lock moves or locks the running download.

A real server, a real download against fake download mirrors, and Chromium at
390 px.

Run: pytest tests/test_change_mirror_browser.py -v
"""

import os
import sys
import threading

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
    wait_for,
)

PHONE = {"width": 390, "height": 844}
SLOW = 0.05


@pytest.fixture
def served(download_mirrors, monkeypatch):
    import zimi.renderer as renderer

    if not renderer.browser_available():
        pytest.skip("playwright + chromium are not usable here")
    from http.server import ThreadingHTTPServer

    import zimi.server as srv
    from zimi.http import ZimHandler

    monkeypatch.setattr(srv, "ZIMI_MANAGE", True, raising=False)
    monkeypatch.setattr(lib, "MIRROR_RETRY_WAIT_SECONDS", 0.0)
    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 0)  # probe the tiny fake ZIM
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), ZimHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d" % httpd.server_address[1], download_mirrors
    httpd.shutdown()
    httpd.server_close()


def _active(dl_id):
    return active_hosts(download_status(dl_id))


def test_the_mirror_chip_opens_change_mirror_and_picks_and_locks(served):
    from playwright.sync_api import sync_playwright

    base, download_mirrors = served
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    us.corrupt_piece = 1  # fastest in the probe, then dropped for a bad piece
    nl.chunk_delay = SLOW
    fr.chunk_delay = 0.3  # about 50 KB/s: under 0.1 MB/s, shown in KB/s
    dl_id, err = lib._start_download(mirrors.meta4_url, size_bytes=len(mirrors.body))
    assert err is None, err
    assert wait_for(lambda: _active(dl_id) and _active(dl_id) != [us.host]), "never left us"
    on = next(m for m in (nl, fr) if [m.host] == _active(dl_id))
    other = fr if on is nl else nl
    manage_post("/manage/pause", id=dl_id)  # the row holds still

    with sync_playwright() as pw:
        br = pw.chromium.launch()
        try:
            pg = br.new_context(viewport=PHONE, service_workers="block").new_page()
            errors = []
            pg.on("pageerror", lambda e: errors.append(str(e)))
            sent = []
            pg.on(
                "request",
                lambda r: sent.append(r.post_data_json) if r.url.endswith("/manage/change-mirror") else None,
            )
            pg.goto(base + "/?manage&lang=en")
            pg.locator('.manage-tab[data-tab="downloads"]').click()
            chip = pg.locator("#manage-downloads .dl-item button.dl-mirror").first
            chip.wait_for(timeout=20000)

            menu = pg.locator("#zim-ctx-menu")

            def open_menu():
                chip.click()
                menu.locator(".ctx-item").first.wait_for(timeout=5000)

            open_menu()
            text = menu.inner_text()
            assert "Fastest (test again)" in text
            for m in (us, nl, fr):
                item = menu.locator(f'.ctx-item[data-url="{m.url}"]')
                assert m.host in item.inner_text() and m.country.upper() in item.inner_text()
            # Each was timed by this download's probe: a speed and how long ago.
            # In MB/s as the download row counts them (MiB), to one decimal;
            # under 0.1 MB/s in whole KB/s rather than "0.0 MB/s".
            speeds = {r["url"]: r["speed_bps"] for r in download_status(dl_id)["mirrors"]}
            assert speeds[fr.url] < 0.1 * 1048576, speeds
            for m in (us, nl, fr):  # us, fast on loopback, tells MB from MiB
                shown = menu.locator(f'.ctx-item[data-url="{m.url}"]').inner_text()
                bps = speeds[m.url]
                want = f"{bps / 1048576:.1f} MB/s" if bps >= 0.1 * 1048576 else f"{int(bps / 1024 + 0.5)} KB/s"
                assert want in shown, (shown, bps)
            dropped = menu.locator(f'.ctx-item[data-url="{us.url}"]')
            assert "disabled" in dropped.get_attribute("class")
            assert dropped.get_attribute("aria-disabled") == "true"
            assert "bad piece" in dropped.inner_text()
            dropped.click(force=True)  # does nothing, and the menu stays
            lock = menu.locator('[role="menuitemcheckbox"]')
            assert lock.get_attribute("aria-checked") == "false"
            box = menu.bounding_box()
            assert box["x"] >= 0 and box["x"] + box["width"] <= PHONE["width"], f"the menu runs off screen: {box}"
            wide = pg.evaluate("() => document.documentElement.scrollWidth - document.documentElement.clientWidth")
            assert wide <= 0, f"the page scrolls sideways by {wide}px at 390px"

            lock.click()
            assert wait_for(lambda: download_status(dl_id)["mirror_locked"], timeout=5), "Lock sent nothing"
            # Lock alone: the server locks whichever is in use by then.
            assert sent[-1] == {"id": dl_id, "locked": True}, sent

            # The row says it is locked once it has read the download again.
            pg.wait_for_function(
                "() => /Locked/.test((document.querySelector('#manage-downloads .dl-item button.dl-mirror') || {}).textContent)",
                timeout=10000,
            )
            open_menu()
            assert menu.locator('[role="menuitemcheckbox"]').get_attribute("aria-checked") == "true"
            menu.locator(f'.ctx-item[data-url="{other.url}"]').click()
            assert wait_for(lambda: _active(dl_id) == [other.host], timeout=5), "the pick was not sent"
            assert sent[-1] == {"id": dl_id, "mirror": other.url}, sent
            assert [p for p in sent if p.get("mirror") == us.url] == [], "a dropped one was picked"

            # Unticking Lock sends it off, for the hand pick now in use.
            # (once the row has read the move: the menu ticks the one in use)
            def ticks_other():
                open_menu()
                if menu.locator(f'.ctx-item[data-url="{other.url}"]').inner_text().startswith("✓"):
                    return True
                pg.keyboard.press("Escape")
                pg.wait_for_timeout(300)
                return False

            assert wait_for(ticks_other, timeout=10, interval=0), "the menu never showed the move"
            menu.locator('[role="menuitemcheckbox"]').click()
            assert wait_for(lambda: not download_status(dl_id)["mirror_locked"], timeout=5), "Lock stayed on"
            assert sent[-1] == {"id": dl_id, "locked": False}, sent

            open_menu()
            menu.locator('[data-action="fastest"]').click()
            assert wait_for(lambda: len(sent) == 4, timeout=5)
            assert sent[-1] == {"id": dl_id, "mirror": "fastest"}, sent
            assert not errors, errors
        finally:
            br.close()
    manage_post("/manage/resume", id=dl_id)
    nl.chunk_delay = fr.chunk_delay = 0
    assert wait_for(lambda: download_status(dl_id)["done"], timeout=30)
    assert download_status(dl_id)["error"] is None


def test_a_restored_hand_pick_can_be_unlocked_before_the_download_connects(served):
    # After a restart the saved hand pick, locked, is shown in use and Lock
    # is in the menu while the download checks its partial, before any
    # download mirror has been asked for a byte.
    from playwright.sync_api import sync_playwright

    from download_mirrors_fixture import restart_paused_in_its_check

    base, download_mirrors = served
    mirrors = download_mirrors(countries=("us", "nl", "fr"))
    us, nl, fr = mirrors.mirrors
    dl_id = restart_paused_in_its_check(mirrors, mirrors.body[: 4 * PIECE], mirror=nl.url, mirror_locked=True)

    with sync_playwright() as pw:
        br = pw.chromium.launch()
        try:
            pg = br.new_context(viewport=PHONE, service_workers="block").new_page()
            sent = []
            pg.on(
                "request",
                lambda r: sent.append(r.post_data_json) if r.url.endswith("/manage/change-mirror") else None,
            )
            pg.goto(base + "/?manage&lang=en")
            pg.locator('.manage-tab[data-tab="downloads"]').click()
            chip = pg.locator("#manage-downloads .dl-item button.dl-mirror").first
            chip.wait_for(timeout=20000)
            chip.click()
            menu = pg.locator("#zim-ctx-menu")
            menu.locator(".ctx-item").first.wait_for(timeout=5000)
            assert menu.locator(f'.ctx-item[data-url="{nl.url}"]').inner_text().startswith("✓")
            lock = menu.locator('[role="menuitemcheckbox"]')
            assert lock.get_attribute("aria-checked") == "true"
            lock.click()
            assert wait_for(lambda: not download_status(dl_id)["mirror_locked"], timeout=5), "Lock stayed on"
            assert sent[-1] == {"id": dl_id, "locked": False}, sent
        finally:
            br.close()
    assert us.requests == [] and nl.requests == [] and fr.requests == [], "fetched before it connected"
    manage_post("/manage/resume", id=dl_id)
    assert wait_for(lambda: download_status(dl_id)["done"], timeout=30)
    assert active_hosts(download_status(dl_id)) == [nl.host]
