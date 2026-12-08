"""The download row's speed, in the language's own unit, at phone width: the
same unit the Change mirror menu uses (Arabic م.ب/ث, French Mo/s), not
"MB/s" in every language.

A real server, a real download against fake download mirrors, and Chromium
at 390 px.

Run: pytest tests/test_download_row_speed_browser.py -v
"""

import os
import sys
import threading

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import zimi.library as lib  # noqa: E402
from download_mirrors_fixture import (  # noqa: E402,F401
    download_mirrors,
    download_status,
    manage_post,
    wait_for,
)

PHONE = {"width": 390, "height": 844}


@pytest.fixture
def served(download_mirrors, monkeypatch):
    import zimi.renderer as renderer

    if not renderer.browser_available():
        pytest.skip("playwright + chromium are not usable here")
    from http.server import ThreadingHTTPServer

    import zimi.server as srv
    from zimi.http import ZimHandler

    monkeypatch.setattr(srv, "ZIMI_MANAGE", True, raising=False)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), ZimHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d" % httpd.server_address[1], download_mirrors
    httpd.shutdown()
    httpd.server_close()


@pytest.mark.parametrize("lang, unit", [("ar", "م.ب/ث"), ("fr", "Mo/s")])
def test_the_download_row_shows_its_speed_in_the_languages_unit(served, lang, unit):
    from playwright.sync_api import sync_playwright

    base, download_mirrors = served
    mirrors = download_mirrors(countries=("us",))
    us = mirrors.mirrors[0]
    us.chunk_delay = 0.05
    dl_id, err = lib._start_download(mirrors.meta4_url, size_bytes=len(mirrors.body))
    assert err is None, err
    assert wait_for(lambda: download_status(dl_id)["downloaded_bytes"] > 0)
    manage_post("/manage/pause", id=dl_id)  # the row holds still
    try:
        with sync_playwright() as pw:
            br = pw.chromium.launch()
            try:
                pg = br.new_context(viewport=PHONE, locale=lang, service_workers="block").new_page()
                errors = []
                pg.on("pageerror", lambda e: errors.append(str(e)))
                pg.goto(base + "/?manage")  # in the browser's language
                pg.locator('.manage-tab[data-tab="downloads"]').click()
                size = pg.locator("#manage-downloads .dl-item .dl-size").first
                size.wait_for(timeout=20000)
                shown = size.inner_text()
                assert unit in shown, shown
                assert "MB/s" not in shown, shown
                wide = pg.evaluate("() => document.documentElement.scrollWidth - document.documentElement.clientWidth")
                assert wide <= 0, f"the page scrolls sideways by {wide}px at 390px"
                assert not errors, errors
            finally:
                br.close()
    finally:
        manage_post("/manage/resume", id=dl_id)
        us.chunk_delay = 0
        assert wait_for(lambda: download_status(dl_id)["done"], timeout=30)


@pytest.mark.parametrize("lang, unit", [("ar", "ك.بايت/ث"), ("en", "KB/s")])
def test_a_download_under_a_tenth_of_a_megabyte_a_second_shows_its_speed_in_kilobytes(served, lang, unit):
    # About 32 KB/s (16 KiB every half second): in whole kilobytes a second,
    # in the language's unit, not "0.0 MB/s".
    from download_mirrors_fixture import fake_zim
    from playwright.sync_api import TimeoutError as PlaywrightTimeout
    from playwright.sync_api import sync_playwright

    base, download_mirrors = served
    mirrors = download_mirrors(countries=("us",), body=fake_zim(n_pieces=40))
    us = mirrors.mirrors[0]
    us.chunk_delay = 0.5
    dl_id, err = lib._start_download(mirrors.meta4_url, size_bytes=len(mirrors.body))
    assert err is None, err
    assert wait_for(lambda: download_status(dl_id)["downloaded_bytes"] > 0)
    try:
        with sync_playwright() as pw:
            br = pw.chromium.launch()
            try:
                pg = br.new_context(viewport=PHONE, locale=lang, service_workers="block").new_page()
                errors = []
                pg.on("pageerror", lambda e: errors.append(str(e)))
                pg.goto(base + "/?manage")
                pg.locator('.manage-tab[data-tab="downloads"]').click()
                size = pg.locator("#manage-downloads .dl-item .dl-size").first
                size.wait_for(timeout=20000)
                # The rate is taken between two polls that saw the download move.
                try:
                    shown = pg.wait_for_function(
                        """u => {
                            const t = (document.querySelector('#manage-downloads .dl-item .dl-size') || {}).innerText || '';
                            return t.includes(u) && t;
                        }""",
                        arg=unit,
                        timeout=30000,
                    ).json_value()
                except PlaywrightTimeout:
                    shown = size.inner_text()  # never in kilobytes a second
                assert unit in shown and "MB/s" not in shown and "م.ب/ث" not in shown, shown
                assert not errors, errors
            finally:
                br.close()
    finally:
        us.chunk_delay = 0
        assert wait_for(lambda: download_status(dl_id)["done"], timeout=30)
