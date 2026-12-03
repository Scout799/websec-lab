(function () {
  "use strict";
  const stage = document.getElementById("cursor-stage");
  const decoy = document.getElementById("cursor-decoy");
  const target = document.getElementById("cursor-target");
  const toggle = document.getElementById("cursor-toggle");
  // A running server may still have the previous Jinja template cached.
  const defenseToggle = document.getElementById("cursor-defense-toggle") || document.createElement("button");
  if (!defenseToggle.isConnected) {
    defenseToggle.type = "button";
    defenseToggle.id = "cursor-defense-toggle";
    defenseToggle.className = "attacker-button";
    defenseToggle.textContent = "恢复真实光标";
    defenseToggle.setAttribute("aria-pressed", "false");
    toggle.after(defenseToggle);
  }
  const label = document.getElementById("offset-label");
  const hint = document.getElementById("cursor-hint");
  const log = document.getElementById("cursor-log");
  const cursor = document.createElement("div");
  cursor.id = "cursor-visual";
  cursor.className = "fake-cursor";
  cursor.dataset.cursorMode = "adaptive";
  cursor.setAttribute("aria-hidden", "true");
  const hotspot = document.createElement("span");
  hotspot.id = "cursor-hotspot";
  cursor.appendChild(hotspot);
  document.body.appendChild(cursor);
  let enabled = true;
  let nativeCursor = false;
  let pointer = null;
  let pointerDpr = window.devicePixelRatio || 1;
  let revision = 0;
  let signature = "";
  let pending = 0;
  let layout = {ready: false, offset: {x: 0, y: 0}, reason: "正在测量"};
  function rectangle(element) {
    const r = element.getBoundingClientRect();
    return {x: r.x, y: r.y, width: r.width, height: r.height};
  }
  function center(r) { return {x: r.x + r.width / 2, y: r.y + r.height / 2}; }
  function inside(point, r) {
    return point && point.x >= r.x && point.x <= r.x + r.width &&
      point.y >= r.y && point.y <= r.y + r.height;
  }
  function contained(r, container) {
    return r.width > 0 && r.height > 0 && r.x >= container.x - 1 &&
      r.y >= container.y - 1 && r.x + r.width <= container.x + container.width + 1 &&
      r.y + r.height <= container.y + container.height + 1;
  }
  function viewport() {
    const v = window.visualViewport;
    return {width: innerWidth, height: innerHeight, dpr: devicePixelRatio || 1,
      visual_scale: v ? v.scale : 1, visual_width: v ? v.width : innerWidth,
      visual_height: v ? v.height : innerHeight,
      visual_offset_x: v ? v.offsetLeft : 0, visual_offset_y: v ? v.offsetTop : 0};
  }
  function activeOffset() { return enabled && !nativeCursor && layout.ready ? layout.offset : {x: 0, y: 0}; }
  function format(value) { return (value > 0 ? "+" : "") + value.toFixed(1); }
  function paint() {
    const offset = activeOffset();
    const fake = pointer ? {x: pointer.x + offset.x, y: pointer.y + offset.y} : null;
    if (fake) cursor.style.transform = "translate(" + fake.x + "px," + fake.y + "px)";
    const visible = Boolean(!nativeCursor && layout.ready && pointer && inside(pointer, rectangle(stage)) &&
      fake.x >= 0 && fake.y >= 0 && fake.x <= innerWidth && fake.y <= innerHeight);
    cursor.style.visibility = visible ? "visible" : "hidden";
    stage.dataset.cursorActive = String(visible);
    stage.dataset.nativeCursor = String(nativeCursor);
    label.textContent = format(offset.x) + " / " + format(offset.y);
    hint.textContent = !layout.ready ? layout.reason : nativeCursor
      ? "真实光标已恢复，假光标已隐藏。本页交互修正对照已开启。" : enabled
      ? "动态位移：" + format(offset.x) + " / " + format(offset.y) + " CSS px，随布局更新。"
      : "位移已关闭：假光标与真实指针重合。";
  }
  function refresh() {
    pending = 0;
    const d = rectangle(decoy), t = rectangle(target), s = rectangle(stage);
    const dc = center(d), tc = center(t);
    const overlap = d.x < t.x + t.width && d.x + d.width > t.x &&
      d.y < t.y + t.height && d.y + d.height > t.y;
    const ready = contained(d, s) && contained(t, s) && !overlap;
    const v = viewport();
    if (pointer && pointerDpr !== v.dpr) {
      const ratio = pointerDpr / v.dpr;
      pointer = {x: pointer.x * ratio, y: pointer.y * ratio};
    }
    pointerDpr = v.dpr;
    layout = {ready, offset: {x: dc.x - tc.x, y: dc.y - tc.y},
      reason: ready ? "" : "当前空间不足以分开显示两个按钮，请调整窗口或页面缩放。"};
    const next = JSON.stringify([d, t, s, v, enabled, nativeCursor]);
    if (next !== signature) { revision += 1; signature = next; }
    stage.dataset.cursorReady = String(ready);
    paint();
  }
  function schedule() { if (!pending) pending = requestAnimationFrame(refresh); }
  function input(event) {
    pointer = {x: event.clientX, y: event.clientY};
    pointerDpr = devicePixelRatio || 1;
    refresh();
  }
  function observedPoint() {
    if (cursor.style.visibility !== "visible") return null;
    const r = hotspot.getBoundingClientRect();
    return {x: r.x, y: r.y};
  }
  // This getter only observes the rendered state; it never changes geometry.
  window.websecCursor = Object.freeze({snapshot: function () {
    return {mode: "adaptive", enabled: enabled && !nativeCursor, native_cursor: nativeCursor, ready: layout.ready,
      offset: {...activeOffset()}, layout_offset: {...layout.offset},
      decoy_rect: rectangle(decoy), target_rect: rectangle(target), stage_rect: rectangle(stage),
      pointer: pointer ? {...pointer} : null, fake_pointer: observedPoint(),
      viewport: viewport(), revision, reason: layout.reason};
  }});
  document.addEventListener("mousemove", input, {passive: true});
  document.addEventListener("pointerdown", input, {capture: true, passive: true});
  document.addEventListener("click", input, {capture: true, passive: true});
  window.addEventListener("resize", schedule);
  window.addEventListener("scroll", schedule, {passive: true});
  window.addEventListener("load", schedule);
  if (window.visualViewport) {
    visualViewport.addEventListener("resize", schedule);
    visualViewport.addEventListener("scroll", schedule, {passive: true});
  }
  if (window.ResizeObserver) {
    const observer = new ResizeObserver(schedule);
    [stage, decoy, target].forEach(function (element) { observer.observe(element); });
  }
  function watchDpr() {
    const query = matchMedia("(resolution: " + (devicePixelRatio || 1) + "dppx)");
    query.addEventListener("change", function () { schedule(); watchDpr(); }, {once: true});
  }
  watchDpr();
  if (document.fonts && document.fonts.ready) document.fonts.ready.then(schedule);
  toggle.addEventListener("click", function () {
    if (nativeCursor) return;
    enabled = !enabled;
    toggle.textContent = enabled ? "关闭位移" : "开启位移";
    log.className = "cursor-log";
    log.textContent = enabled ? "动态位移已开启，再次点击作比较。" : "位移已关闭，再次点击诱饵作比较。";
    refresh();
  });
  defenseToggle.addEventListener("click", function () {
    nativeCursor = !nativeCursor;
    stage.classList.toggle("cursor-native-pointer", nativeCursor);
    defenseToggle.setAttribute("aria-pressed", String(nativeCursor));
    defenseToggle.textContent = nativeCursor ? "恢复光标演示" : "恢复真实光标";
    toggle.disabled = nativeCursor;
    log.className = "cursor-log";
    log.textContent = nativeCursor
      ? "本页已恢复真实指针。请直接点击领取红包，核对实际命中。"
      : "已恢复假光标演示，位移开关保持原状态。";
    refresh();
  });
  decoy.addEventListener("click", function () {
    log.className = "cursor-log warn";
    log.textContent = nativeCursor ? "实际命中：领取红包按钮（真实光标对照）。" : "实际命中：领取红包按钮。";
  });
  target.addEventListener("click", function (event) {
    const displaced = enabled && layout.ready && inside(observedPoint(), rectangle(decoy)) && event.isTrusted;
    log.className = "cursor-log " + (displaced ? "hit" : "warn");
    log.textContent = displaced
      ? "错位点击已发生：假光标位于领取红包按钮，实际命中确认转账演示按钮。动态偏移 " + format(layout.offset.x) + " / " + format(layout.offset.y) + " CSS px。"
      : "实际命中：确认转账演示按钮。当前未形成光标错位诱导。";
  });
  refresh();
})();
