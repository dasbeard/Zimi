"""Slow-mirror moves in Manage, at phone width: after Zimi moves a download
to another download mirror on its own, the row says "Moved from <host>:
<reason>" and the activity log says so too; the setting that turns moving
off slow download mirrors is a switch beside the speed cap, and it saves.

A real server, real downloads against fake download mirrors, and Chromium at
390 px.

Run: pytest tests/test_slow_mirror_moves_browser.py -v
"""

import os
import sys
import threading
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import zimi.library as lib  # noqa: E402
from download_mirrors_fixture import (  # noqa: E402,F401
    download_mirrors,
    download_status,
    fake_zim,
    manage_post,
    speed_estimates_file,
    wait_for,
)

PHONE = {"width": 390, "height": 844}
MB = 1024 * 1024


@pytest.fixture
def served(download_mirrors, monkeypatch, tmp_path):
    import zimi.renderer as renderer

    if not renderer.browser_available():
        pytest.skip("playwright + chromium are not usable here")
    from http.server import ThreadingHTTPServer

    import zimi.server as srv
    from zimi import manage, p2p
    from zimi.http import ZimHandler

    monkeypatch.setattr(srv, "ZIMI_MANAGE", True, raising=False)
    monkeypatch.setattr(lib, "SLOW_WINDOW_SECONDS", 1.0, raising=False)  # 2 minutes, made 1 s
    monkeypatch.setattr(lib, "DOWNLOAD_READ_BYTES", 16 * 1024)
    monkeypatch.setattr(manage, "_activity", None)
    monkeypatch.setattr(p2p, "_prefs_path", str(tmp_path / "bt_prefs.json"))
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), ZimHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d" % httpd.server_address[1], download_mirrors
    httpd.shutdown()
    httpd.server_close()


def _page(pw):
    br = pw.chromium.launch()
    pg = br.new_context(viewport=PHONE, service_workers="block").new_page()
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    return br, pg, errors


def _shows(locator, timeout, state="visible"):
    """Whether `locator` turns up (in `state`) within `timeout` ms."""
    from playwright.sync_api import TimeoutError as PlaywrightTimeout

    try:
        locator.first.wait_for(state=state, timeout=timeout)
    except PlaywrightTimeout:
        return False
    return True


def _no_sideways_scroll(pg):
    wide = pg.evaluate("() => document.documentElement.scrollWidth - document.documentElement.clientWidth")
    assert wide <= 0, f"the page scrolls sideways by {wide}px at 390px"


def test_the_row_and_the_activity_log_say_when_zimi_moved_a_download(served):
    from playwright.sync_api import sync_playwright

    import zimi.server as srv

    base, download_mirrors = served
    mirrors = download_mirrors(countries=("us", "nl"), body=fake_zim(48))
    us, nl = mirrors.mirrors
    now = time.time()
    with open(os.path.join(srv.ZIMI_DATA_DIR, "mirror_speeds.json"), "wb") as f:
        f.write(speed_estimates_file({us.host: (10 * MB, now), nl.host: (600 * 1024, now)}))
    us.chunk_delay = 0.2  # 80 KB/s: far under its 10 MB/s
    nl.chunk_delay = 0.05
    dl_id, err = lib._start_download(mirrors.meta4_url, size_bytes=len(mirrors.body))
    assert err is None, err
    assert wait_for(lambda: download_status(dl_id)["last_move"], timeout=30), "never moved"
    manage_post("/manage/pause", id=dl_id)  # the row holds still

    with sync_playwright() as pw:
        br, pg, errors = _page(pw)
        try:
            pg.goto(base + "/?manage&lang=en")
            pg.locator('.manage-tab[data-tab="downloads"]').click()
            chip = pg.locator("#manage-downloads .dl-item .dl-meta .dl-source-moved")
            assert _shows(chip, 20000), "the row has no Moved from notice"
            assert chip.inner_text() == f"Moved from {us.host}: slow", chip.inner_text()
            assert chip.get_attribute("title") == f"Moved from {us.host}: slow"
            box = chip.bounding_box()
            assert box["x"] >= 0 and box["x"] + box["width"] <= PHONE["width"], box
            _no_sideways_scroll(pg)
            # A long host name shortens rather than widen the row (as a
            # status fixture: the fake download mirrors are all 127.0.0.1).
            long_host = "ftpmirror.a-very-long-download-mirror-name.example.org:8443"
            lib._active_downloads[dl_id]["last_move"] = {**download_status(dl_id)["last_move"], "from_host": long_host}
            pg.wait_for_function(
                "h => ((document.querySelector('#manage-downloads .dl-source-moved') || {}).title || '').includes(h)",
                arg=long_host,
                timeout=10000,
            )
            box = chip.bounding_box()
            assert box["x"] >= 0 and box["x"] + box["width"] <= PHONE["width"], box
            _no_sideways_scroll(pg)

            # The person moves it back by hand: the notice goes.
            manage_post("/manage/change-mirror", id=dl_id, mirror=us.url)
            pg.wait_for_function(
                "() => !document.querySelector('#manage-downloads .dl-source-moved')", timeout=10000
            )

            pg.locator('.manage-tab[data-tab="history"]').click()
            verb = pg.locator("#manage-history .act-verb", has_text="Moved to another download mirror")
            assert _shows(verb, 10000), "the activity log does not say it moved"
            assert verb.inner_text() == "Download · Moved to another download mirror", verb.inner_text()
            assert "bad" not in (verb.get_attribute("class") or ""), "a move shown as a failure"
            assert pg.locator("#manage-history .act-detail", has_text=f"From {us.host} to {nl.host} (slow)").count() == 1
            _no_sideways_scroll(pg)
            assert not errors, errors
        finally:
            br.close()


def test_the_setting_is_a_switch_beside_the_speed_cap_and_saves(served):
    from playwright.sync_api import sync_playwright

    base, _ = served
    with sync_playwright() as pw:
        br, pg, errors = _page(pw)
        try:
            sent = []
            pg.on(
                "request",
                lambda r: sent.append(r.post_data_json)
                if r.url.endswith("/manage/download-schedule") and r.method == "POST"
                else None,
            )
            pg.goto(base + "/?manage=server&lang=en")
            switch = pg.locator("#ms-dl-schedule #ms-dl-move-slow")
            assert _shows(switch, 15000, "attached"), "no switch for moving off slow download mirrors"
            row = pg.locator("#ms-dl-schedule .set-row", has=pg.locator("#ms-dl-move-slow"))
            assert "Move off slow download mirrors" in row.inner_text()
            assert switch.is_checked(), "on by default"
            # Right after the speed cap.
            assert pg.evaluate(
                """() => { const speed = document.querySelector('#ms-dl-schedule .ms-dl-speed #ms-dl-speed').closest('.share-field');
                  let el = speed.nextElementSibling;
                  while (el && !el.querySelector('#ms-dl-move-slow')) {
                    if (!el.classList.contains('ms-hint')) return false;
                    el = el.nextElementSibling; }
                  return !!el; }"""
            ), "the switch is not beside the speed cap"
            row.scroll_into_view_if_needed()
            box = row.bounding_box()
            assert box["x"] >= 0 and box["x"] + box["width"] <= PHONE["width"], box
            _no_sideways_scroll(pg)

            row.locator(".switch").click()
            assert wait_for(lambda: sent, timeout=5), "nothing was sent"
            assert sent[-1] == {"move_off_slow_mirrors": False}, sent
            assert wait_for(lambda: manage_post("/manage/download-schedule").get("move_off_slow_mirrors") is False, timeout=5)
            # Drawn again from what the server now says.
            pg.wait_for_function("() => !document.getElementById('ms-dl-move-slow').checked", timeout=5000)
            pg.reload()
            pg.locator("#ms-dl-schedule #ms-dl-move-slow").wait_for(state="attached", timeout=15000)
            assert not pg.locator("#ms-dl-move-slow").is_checked(), "the setting did not stay off"
            assert not errors, errors
        finally:
            br.close()


@pytest.mark.parametrize(
    "lang, said",
    [
        ("en", "From {a} to {b} (slow)"),
        ("he", "מ־{a} אל {b} (איטית)"),
    ],
)
def test_the_activity_log_says_where_a_move_went_in_the_readers_language_and_shows_no_size(served, lang, said):
    from playwright.sync_api import sync_playwright

    from zimi import manage

    base, _ = served
    a, b = "mirror.example.org", "ftp.example.net:8443"
    # One move as Zimi now logs it (the reason and the hosts as data), and
    # one as it did before (only its detail): neither moved a file, so
    # neither shows a size.
    manage.record_activity("download", "Older", outcome="mirror_moved", detail=f"error: {b} -> {a}", size_bytes=7 * MB)
    manage.record_activity(
        "download",
        "Newer",
        outcome="mirror_moved",
        detail=f"slow: {a} -> {b}",
        size_bytes=7 * MB,
        move={"reason": "slow", "from_host": a, "to_host": b},
    )
    # A host is shown as text, never read as markup.
    odd = "<i>odd</i>.example"
    manage.record_activity("download", "Odd", outcome="mirror_moved", move={"reason": "error", "from_host": odd, "to_host": a})
    with sync_playwright() as pw:
        br = pw.chromium.launch()
        try:
            pg = br.new_context(viewport=PHONE, locale=lang, service_workers="block").new_page()
            errors = []
            pg.on("pageerror", lambda e: errors.append(str(e)))
            pg.goto(base + "/?manage")  # in the browser's language
            pg.locator('.manage-tab[data-tab="history"]').click()
            newer = pg.locator("#manage-history .act-row", has_text="Newer")
            assert _shows(newer, 15000), "the move is not in the activity log"
            detail = newer.locator(".act-detail")
            assert detail.inner_text() == said.format(a=a, b=b), detail.inner_text()
            assert [h.inner_text() for h in detail.locator("bdi").all()] == [a, b], detail.inner_html()
            # The verb and the detail: no size.
            assert newer.locator(".ci-meta > span").count() == 2, newer.locator(".ci-meta").inner_html()
            older = pg.locator("#manage-history .act-row", has_text="Older")
            assert older.locator(".act-detail").inner_text() == f"error: {b} -> {a}"
            assert older.locator(".ci-meta > span").count() == 2, older.locator(".ci-meta").inner_html()
            shown = pg.locator("#manage-history .act-row", has_text="Odd").locator(".act-detail bdi").first
            assert shown.inner_text() == odd, shown.inner_html()
            for row in (newer, older):
                box = row.bounding_box()
                assert box["x"] >= 0 and box["x"] + box["width"] <= PHONE["width"], box
            _no_sideways_scroll(pg)
            assert not errors, errors
        finally:
            br.close()


_REASON_SLOW = {"en": "slow", "ar": "بطيئة", "he": "איטית"}


def _boxes_meet(a, b):
    return a["left"] < b["right"] and b["left"] < a["right"] and a["top"] < b["bottom"] and b["top"] < a["bottom"]


@pytest.mark.parametrize("lang", ["en", "ar", "he"])
def test_a_move_between_long_hosts_wraps_inside_its_activity_row_and_the_verb_keeps_clear_of_the_time(
    served, lang
):
    from playwright.sync_api import sync_playwright

    from zimi import manage

    base, _ = served
    a = "ftpmirror.a-very-long-download-mirror-name.example.org:8443"
    b = "another-download-mirror-with-a-long-hostname.example.net"
    manage.record_activity(
        "download", "LongHosts", outcome="mirror_moved", move={"reason": "slow", "from_host": a, "to_host": b}
    )
    with sync_playwright() as pw:
        br = pw.chromium.launch()
        try:
            pg = br.new_context(viewport=PHONE, locale=lang, service_workers="block").new_page()
            errors = []
            pg.on("pageerror", lambda e: errors.append(str(e)))
            pg.goto(base + "/?manage")
            pg.locator('.manage-tab[data-tab="history"]').click()
            row = pg.locator("#manage-history .act-row", has_text="LongHosts")
            assert _shows(row, 15000), "the move is not in the activity log"
            got = row.evaluate(
                """row => {
                  const box = el => { const r = el.getBoundingClientRect();
                    return {left: r.left, right: r.right, top: r.top, bottom: r.bottom}; };
                  const detail = row.querySelector('.act-detail');
                  return {
                    row: box(row),
                    detail: box(detail),
                    text: detail.innerText,
                    verbLines: Array.from(row.querySelector('.act-verb').getClientRects()).map(r =>
                      ({left: r.left, right: r.right, top: r.top, bottom: r.bottom})),
                    time: box(row.querySelector('.act-time')),
                  };
                }"""
            )
            card, detail = got["row"], got["detail"]
            # The whole line, the reason at its end too, is inside the card.
            assert card["left"] - 0.5 <= detail["left"] and detail["right"] <= card["right"] + 0.5, got
            assert detail["bottom"] <= card["bottom"] + 0.5, got
            assert got["text"].rstrip().endswith("(" + _REASON_SLOW[lang] + ")"), got["text"]
            assert a in got["text"] and b in got["text"], got["text"]
            for line in got["verbLines"]:
                assert not _boxes_meet(line, got["time"]), ("the verb runs over the time", got)
            _no_sideways_scroll(pg)
            assert not errors, errors
        finally:
            br.close()


def test_a_journal_move_with_a_reason_zimi_does_not_know_still_shows_the_activity_log(served):
    import json

    from playwright.sync_api import sync_playwright

    from zimi import manage

    base, _ = served
    now = time.time()
    # As a journal from elsewhere could hold them: reasons that name what
    # every JavaScript object has.
    records = [
        {"ts": now - 30, "type": "download", "actor": {"kind": "server", "name": None}, "subject": "Known",
         "outcome": "mirror_moved", "detail": "slow: a -> b",
         "move": {"reason": "slow", "from_host": "a.example", "to_host": "b.example"}},
    ] + [
        {"ts": now - 20 + i, "type": "download", "actor": {"kind": "server", "name": None}, "subject": "Odd " + reason,
         "outcome": "mirror_moved", "detail": reason + ": c -> d",
         "move": {"reason": reason, "from_host": "c.example", "to_host": "d.example"}}
        for i, reason in enumerate(("constructor", "toString", "__proto__"))
    ]
    with open(manage._activity_path(), "w", encoding="utf-8") as f:
        json.dump(records, f)
    with sync_playwright() as pw:
        br, pg, errors = _page(pw)
        try:
            pg.goto(base + "/?manage&lang=en")
            pg.locator('.manage-tab[data-tab="history"]').click()
            assert _shows(pg.locator("#manage-history .act-row", has_text="Known"), 15000), (
                "the activity log did not show", errors
            )
            for reason in ("constructor", "toString", "__proto__"):
                odd = pg.locator("#manage-history .act-row", has_text="Odd " + reason)
                assert odd.count() == 1, reason
                # Shown by its detail, as a record from before the move data.
                assert odd.locator(".act-detail").inner_text() == reason + ": c -> d"
            assert not errors, errors
        finally:
            br.close()


def test_a_setting_the_config_directory_will_not_take_says_so_and_the_switch_shows_what_is_saved(
    served, monkeypatch, tmp_path
):
    from playwright.sync_api import sync_playwright

    from zimi import p2p

    base, _ = served
    # A config directory Zimi may read but not write.
    config = tmp_path / "readonly-config"
    config.mkdir()
    monkeypatch.setattr(p2p, "_prefs_path", str(config / "bt_prefs.json"))
    config.chmod(0o555)
    try:
        with sync_playwright() as pw:
            br, pg, errors = _page(pw)
            try:
                pg.goto(base + "/?manage=server&lang=en")
                switch = pg.locator("#ms-dl-schedule #ms-dl-move-slow")
                assert _shows(switch, 15000, "attached"), "no switch for moving off slow download mirrors"
                assert switch.is_checked()
                row = pg.locator("#ms-dl-schedule .set-row", has=pg.locator("#ms-dl-move-slow"))
                row.scroll_into_view_if_needed()
                with pg.expect_response(
                    lambda r: r.url.endswith("/manage/download-schedule") and r.request.method == "POST"
                ) as answer:
                    row.locator(".switch").click()
                assert answer.value.status == 500, answer.value.status
                # The person is told, in the server's words, and the switch
                # is drawn from what is saved: still on.
                said = pg.get_by_text("Couldn't save: could not save setting (config dir not writable)")
                assert _shows(said, 5000), "nothing said the setting was not saved"
                assert wait_for(lambda: pg.locator("#ms-dl-move-slow").is_checked(), timeout=5), (
                    "the switch does not show the saved setting"
                )
                assert p2p.get_move_off_slow_mirrors() is True
                _no_sideways_scroll(pg)
                assert not errors, errors
            finally:
                br.close()
    finally:
        config.chmod(0o755)
