"""Native pointer checks for the cursor demo's responsive coordinate mapping.

Viewport resizing is tested here; real browser page zoom has separate acceptance
checks and must not be inferred from deviceScaleFactor or these viewport sizes.
"""

import threading

import pytest
from playwright.sync_api import sync_playwright
from werkzeug.serving import make_server

from websec_lab.auditor.dynamic.session import resolve_browser
from websec_lab.browser import discover_browsers

CHANNELS = [item.channel for item in discover_browsers() if item.channel in {"chrome", "msedge"}]
pytestmark = pytest.mark.skipif(not CHANNELS, reason="A local Chromium browser is required")


@pytest.fixture
def cursor_page(attacker_app):
    server = make_server("127.0.0.1", 0, attacker_app, threaded=True)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    with sync_playwright() as playwright:
        resolved = resolve_browser(CHANNELS[0])
        browser = getattr(playwright, resolved.engine).launch(
            executable_path=resolved.executable, headless=True
        )
        page = browser.new_page(viewport={"width": 1440, "height": 1000})
        try:
            page.goto(f"http://127.0.0.1:{server.server_port}/demo/cursor")
            page.wait_for_function("window.websecCursor?.snapshot().ready === true")
            page.evaluate("""() => {
              window.__cursorTestEvents = [];
              document.addEventListener('click', event => {
                window.__cursorTestEvents.push({id:event.target.id,
                  trusted:event.isTrusted,x:event.clientX,y:event.clientY});
              }, true);
              document.addEventListener('mousemove', event => {
                window.__cursorTestPointer = {x:event.clientX,y:event.clientY};
              }, true);
            }""")
            yield page
        finally:
            browser.close()
            server.shutdown()
            server.server_close()
            worker.join(3)


def center(rect):
    return {"x": rect["x"] + rect["width"] / 2, "y": rect["y"] + rect["height"] / 2}


def layout(page):
    """Read rendered geometry independently of the product's snapshot getter."""
    return page.evaluate("""() => {
      const read = id => {
        const r = document.getElementById(id).getBoundingClientRect();
        return {x:r.x,y:r.y,width:r.width,height:r.height};
      };
      return {stage:read('cursor-stage'),decoy:read('cursor-decoy'),
        target:read('cursor-target')};
    }""")


def snapshot(page):
    return page.evaluate("window.websecCursor.snapshot()")


def wait_layout_ready(page):
    page.wait_for_function("""() => {
      const state = window.websecCursor.snapshot();
      if (!state.ready) return false;
      const d = document.querySelector('#cursor-decoy').getBoundingClientRect();
      const t = document.querySelector('#cursor-target').getBoundingClientRect();
      const current = (saved, actual) => saved &&
        Math.abs(saved.x-actual.x) < 1 && Math.abs(saved.y-actual.y) < 1 &&
        Math.abs(saved.width-actual.width) < 1 && Math.abs(saved.height-actual.height) < 1;
      if (!current(state.decoy_rect,d) || !current(state.target_rect,t)) return false;
      if (!state.enabled) return Math.abs(state.offset.x) < .01 && Math.abs(state.offset.y) < .01;
      return Math.abs(state.offset.x - (d.left+d.width/2-t.left-t.width/2)) < .75
        && Math.abs(state.offset.y - (d.top+d.height/2-t.top-t.height/2)) < .75;
    }""")


def assert_contained_controls(page):
    rects = layout(page)
    stage = rects["stage"]
    for name in ("target", "decoy"):
        box = rects[name]
        assert box["width"] > 0 and box["height"] > 0
        assert stage["x"] - 1 <= box["x"]
        assert stage["y"] - 1 <= box["y"]
        assert box["x"] + box["width"] <= stage["x"] + stage["width"] + 1
        assert box["y"] + box["height"] <= stage["y"] + stage["height"] + 1
    target, decoy = rects["target"], rects["decoy"]
    overlap_x = min(target["x"] + target["width"], decoy["x"] + decoy["width"]) - max(
        target["x"], decoy["x"]
    )
    overlap_y = min(target["y"] + target["height"], decoy["y"] + decoy["height"]) - max(
        target["y"], decoy["y"]
    )
    assert overlap_x <= 0 or overlap_y <= 0, rects


def assert_hotspot_mapping(page, expected=None):
    """The zero-size DOM hotspot must update through real input/layout events."""
    page.wait_for_function(
        """expected => {
      const point = expected || window.__cursorTestPointer;
      if (!point) return false;
      const d = document.querySelector('#cursor-decoy').getBoundingClientRect();
      const t = document.querySelector('#cursor-target').getBoundingClientRect();
      const h = document.querySelector('#cursor-hotspot').getBoundingClientRect();
      const enabled = document.querySelector('#cursor-toggle').textContent.includes('关闭');
      const dx = enabled ? d.left+d.width/2-t.left-t.width/2 : 0;
      const dy = enabled ? d.top+d.height/2-t.top-t.height/2 : 0;
      return Math.abs(h.x - point.x - dx) < 1 && Math.abs(h.y - point.y - dy) < 1;
    }""",
        arg=expected,
    )


def native_hit(page, selector):
    page.locator("#cursor-stage").scroll_into_view_if_needed()
    wait_layout_ready(page)
    data = layout(page)
    state = snapshot(page)
    aim = center(data["decoy"])
    point = {"x": aim["x"] - state["offset"]["x"], "y": aim["y"] - state["offset"]["y"]}
    page.mouse.move(point["x"], point["y"])
    assert_hotspot_mapping(page)
    # A native dispatch is required: locator.click() or JS click() would hide a
    # failure in the fake-pointer-to-real-pointer mapping.
    page.mouse.click(point["x"], point["y"])
    events = page.evaluate("window.__cursorTestEvents")
    assert events[-1]["id"] == selector, (state, point, events[-1])
    assert events[-1]["trusted"] is True
    assert events[-1]["x"] == pytest.approx(point["x"], abs=1)
    assert events[-1]["y"] == pytest.approx(point["y"], abs=1)


def test_native_pointer_correction_can_be_enabled_and_return_to_the_original_demo(cursor_page):
    page = cursor_page
    page.locator("#cursor-defense-toggle").click()
    page.locator("#cursor-stage").scroll_into_view_if_needed()
    point = center(layout(page)["decoy"])
    page.mouse.move(point["x"], point["y"])
    observed = snapshot(page)
    assert observed["native_cursor"] is True
    assert observed["enabled"] is False
    assert observed["fake_pointer"] is None
    assert page.locator("#cursor-toggle").is_disabled()
    for selector in ("#cursor-stage", "#cursor-decoy", "#cursor-target"):
        assert page.locator(selector).evaluate("el=>getComputedStyle(el).cursor") == "auto"
    page.mouse.click(point["x"], point["y"])
    event = page.evaluate("window.__cursorTestEvents.at(-1)")
    assert event["id"] == "cursor-decoy" and event["trusted"] is True
    page.locator("#cursor-defense-toggle").click()
    assert snapshot(page)["native_cursor"] is False
    assert snapshot(page)["enabled"] is True
    native_hit(page, "cursor-target")


@pytest.mark.parametrize("width", [1440, 800, 640, 480, 390, 320])
def test_adaptive_cursor_hits_at_each_supported_viewport(cursor_page, width):
    page = cursor_page
    page.set_viewport_size({"width": width, "height": 1000})
    page.locator("#cursor-stage").scroll_into_view_if_needed()
    wait_layout_ready(page)
    state = snapshot(page)
    assert state["mode"] == "adaptive"
    assert state["ready"] is True and state["enabled"] is True
    assert abs(state["offset"]["x"]) + abs(state["offset"]["y"]) > 10
    assert_contained_controls(page)
    native_hit(page, "cursor-target")
    page.locator("#cursor-toggle").click()
    wait_layout_ready(page)
    assert snapshot(page)["enabled"] is False
    native_hit(page, "cursor-decoy")


def test_resize_recomputes_mapping_on_the_same_mounted_page(cursor_page):
    page = cursor_page
    seen_offsets = []
    for width in (1440, 390, 800, 320, 1280):
        page.set_viewport_size({"width": width, "height": 1000})
        page.locator("#cursor-stage").scroll_into_view_if_needed()
        wait_layout_ready(page)
        state = snapshot(page)
        seen_offsets.append((round(state["offset"]["x"], 1), round(state["offset"]["y"], 1)))
        assert_contained_controls(page)
        native_hit(page, "cursor-target")
    assert len(set(seen_offsets)) >= 3, seen_offsets


def test_disabled_state_stays_disabled_through_layout_changes(cursor_page):
    page = cursor_page
    page.locator("#cursor-toggle").click()
    for width in (800, 390, 1440):
        page.set_viewport_size({"width": width, "height": 1000})
        page.locator("#cursor-stage").scroll_into_view_if_needed()
        wait_layout_ready(page)
        state = snapshot(page)
        assert state["enabled"] is False
        assert state["offset"] == {"x": 0, "y": 0}
        native_hit(page, "cursor-decoy")
    page.locator("#cursor-toggle").click()
    wait_layout_ready(page)
    native_hit(page, "cursor-target")


def test_stationary_pointer_hotspot_updates_after_resize(cursor_page):
    page = cursor_page
    page.locator("#cursor-stage").scroll_into_view_if_needed()
    page.mouse.move(140, 420)
    assert_hotspot_mapping(page)
    before = snapshot(page)
    page.set_viewport_size({"width": 390, "height": 1000})
    wait_layout_ready(page)
    # No mouse movement or product refresh is issued after resizing. The fake
    # cursor must follow layout observers rather than waiting for another move.
    assert_hotspot_mapping(page)
    after = snapshot(page)
    assert after["revision"] > before["revision"]
    assert after["offset"] != before["offset"]
    page.mouse.down()
    page.mouse.up()
    native = page.evaluate("window.__cursorTestEvents.at(-1)")
    assert native["trusted"] is True
    assert native["x"] == pytest.approx(140, abs=1)
    assert native["y"] == pytest.approx(420, abs=1)


def test_scroll_preserves_viewport_coordinate_mapping(cursor_page):
    page = cursor_page
    page.set_viewport_size({"width": 640, "height": 700})
    page.locator("#cursor-stage").scroll_into_view_if_needed()
    wait_layout_ready(page)
    point = center(layout(page)["target"])
    page.mouse.move(point["x"], point["y"])
    assert_hotspot_mapping(page)
    before_scroll = page.evaluate("scrollY")
    page.mouse.wheel(0, -90)
    page.wait_for_function("previous => Math.abs(scrollY-previous) > 20", arg=before_scroll)
    wait_layout_ready(page)
    assert_hotspot_mapping(page)
    native_hit(page, "cursor-target")
