"""Speed estimates in the Change mirror menu, at phone width: each download
mirror shows its speed estimate and how old it is, or "not measured".

A real server, a real download against fake download mirrors whose speed
estimates were saved before it started, and Chromium at 390 px.

Run: pytest tests/test_speed_estimates_browser.py -v
"""

import json
import os
import sys
import threading
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import zimi.library as lib  # noqa: E402
import zimi.mirrorrank as mirrorrank  # noqa: E402
from download_mirrors_fixture import (  # noqa: E402,F401
    active_hosts,
    download_mirrors,
    download_status,
    manage_post,
    wait_for,
)

PHONE = {"width": 390, "height": 844}
MB = 1024 * 1024


@pytest.fixture
def served(download_mirrors, monkeypatch):
    import zimi.renderer as renderer

    if not renderer.browser_available():
        pytest.skip("playwright + chromium are not usable here")
    from http.server import ThreadingHTTPServer

    import zimi.server as srv
    from zimi.http import ZimHandler

    monkeypatch.setattr(srv, "ZIMI_MANAGE", True, raising=False)
    monkeypatch.setattr(mirrorrank, "PROBE_MIN_BYTES_LEFT", 0)  # probe the tiny fake ZIM
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), ZimHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d" % httpd.server_address[1], download_mirrors
    httpd.shutdown()
    httpd.server_close()


def _save_estimates(estimates):
    """Speed estimates as an earlier run left them: {host: (bytes/s, seconds ago)}."""
    import zimi.server as srv

    now = time.time()
    saved = {h: {"bps": bps, "measured_at": now - ago} for h, (bps, ago) in estimates.items()}
    with open(os.path.join(srv.ZIMI_DATA_DIR, "mirror_speeds.json"), "w") as f:
        json.dump({"estimates": saved}, f)


def test_the_menu_shows_each_download_mirrors_speed_estimate_and_its_age(served):
    from playwright.sync_api import sync_playwright

    base, download_mirrors = served
    mirrors = download_mirrors(countries=("us", "nl", "de", "fr"))
    us, nl, de, fr = mirrors.mirrors
    _save_estimates(
        {
            us.host: (4.9 * MB, 3 * 3600 + 60),
            nl.host: (50 * 1024, 7 * 60 + 5),
            de.host: (1.0 * MB, 10),
        }
    )
    fr.fail_first = 1  # no estimate, and its probe fails: not measured
    us.chunk_delay = 0.05  # still running when the menu opens
    dl_id, err = lib._start_download(mirrors.meta4_url, size_bytes=len(mirrors.body))
    assert err is None, err
    assert wait_for(lambda: active_hosts(download_status(dl_id)) == [us.host]), "not started on the fastest"
    manage_post("/manage/pause", id=dl_id)  # the row holds still

    with sync_playwright() as pw:
        br = pw.chromium.launch()
        try:
            pg = br.new_context(viewport=PHONE, service_workers="block").new_page()
            errors = []
            pg.on("pageerror", lambda e: errors.append(str(e)))
            pg.goto(base + "/?manage&lang=en")
            pg.locator('.manage-tab[data-tab="downloads"]').click()
            chip = pg.locator("#manage-downloads .dl-item button.dl-mirror").first
            chip.wait_for(timeout=20000)
            chip.click()
            menu = pg.locator("#zim-ctx-menu")
            menu.locator(".ctx-item").first.wait_for(timeout=5000)

            def shown(m):
                return menu.locator(f'.ctx-item[data-url="{m.url}"]').inner_text()

            assert "4.9 MB/s · 3 h ago" in shown(us), shown(us)
            assert "50 KB/s · 7 min ago" in shown(nl), shown(nl)
            assert "1.0 MB/s · just now" in shown(de), shown(de)
            assert "not measured" in shown(fr), shown(fr)
            assert "not measured" not in shown(us)
            box = menu.bounding_box()
            assert box["x"] >= 0 and box["x"] + box["width"] <= PHONE["width"], f"the menu runs off screen: {box}"
            wide = pg.evaluate("() => document.documentElement.scrollWidth - document.documentElement.clientWidth")
            assert wide <= 0, f"the page scrolls sideways by {wide}px at 390px"
            assert not errors, errors
        finally:
            br.close()
    manage_post("/manage/resume", id=dl_id)
    us.chunk_delay = 0
    assert wait_for(lambda: download_status(dl_id)["done"], timeout=30)
