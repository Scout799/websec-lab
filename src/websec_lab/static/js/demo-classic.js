(function () {
  "use strict";
  const configNode = document.getElementById("classic-demo-config");
  if (!configNode) return;
  const config = JSON.parse(configNode.textContent);
  const frame = document.getElementById("victim-frame");
  const stage = document.getElementById("stage");
  const decoy = document.getElementById("decoy-button");
  const banner = document.getElementById("attack-banner");
  const narration = document.getElementById("narration");
  const roundStatus = document.getElementById("round-status");
  const defenseSelect = document.getElementById("defense-select");
  const resetButton = document.getElementById("reset-button");
  const newRoundButton = document.getElementById("new-round-button");
  const xrayButton = document.getElementById("xray-toggle");
  let round = null;
  let generation = 0;
  let pollingGeneration = null;
  let pollTimer = null;
  let busy = false;
  let activeProfile = null;
  let prediction = null;
  let predictionReason = "";
  let xray = Boolean(config.debug);
  try {
    const stored = sessionStorage.getItem("demo_xray");
    if (stored !== null) xray = stored === "1";
  } catch (_) { /* The demo also works when browser storage is unavailable. */ }

  function element(tag, text, className) {
    const node = document.createElement(tag);
    node.textContent = String(text);
    if (className) node.className = className;
    return node;
  }

  function narrate(text, kind) {
    if (narration.children.length === 1 && narration.firstElementChild.textContent === "等待演示…") {
      narration.replaceChildren();
    }
    const item = element("li", "", "narration-item " + (kind || "info"));
    item.append(
      element("span", new Date().toLocaleTimeString("zh-CN", {hour12:false}), "n-time"),
      element("span", text)
    );
    narration.prepend(item);
    while (narration.children.length > 80) narration.lastElementChild.remove();
  }

  function yuan(cents) { return "¥" + (Number(cents) / 100).toFixed(2); }

  async function jsonRequest(url, options) {
    const response = await fetch(url, {cache:"no-store", ...options});
    const payload = await response.json();
    if (!response.ok || payload.error) throw new Error(payload.detail || payload.error || "HTTP " + response.status);
    return payload;
  }

  async function readState() {
    const state = await jsonRequest(config.state_url);
    if (state.user?.username !== "alice" || !Number.isSafeInteger(state.account?.balance_cents) ||
        !Array.isArray(state.transfers) || !Array.isArray(state.grants)) {
      throw new Error("账户快照不完整");
    }
    return state;
  }

  function freshMarker() {
    const bytes = crypto.getRandomValues(new Uint8Array(16));
    return Array.from(bytes, value => value.toString(16).padStart(2, "0")).join("");
  }

  function setBusy(value) {
    busy = value;
    defenseSelect.disabled = value;
    resetButton.disabled = value;
    newRoundButton.disabled = value;
    const ready = !value && round?.baseline;
    decoy.disabled = !ready;
    frame.style.pointerEvents = ready ? "auto" : "none";
  }

  function showBanner() {
    if (round?.confirmed) return;
    if (prediction === true) {
      banner.hidden = false;
      banner.className = "demo-banner warn";
      banner.dataset.verdict = "policy_prediction";
      banner.textContent = "策略预期：" + predictionReason + "，该来源不被允许嵌入。实际嵌入结果见审计；本轮业务结果按关联记录核对。";
    } else if (prediction === null) {
      banner.hidden = false;
      banner.className = "demo-banner warn";
      banner.dataset.verdict = "unknown";
      banner.textContent = "当前防御状态未确认；没有关联交易不能单独证明防御成功。";
    } else {
      banner.hidden = true;
      banner.dataset.verdict = "pending";
      banner.textContent = "";
    }
  }

  function renderState(state) {
    document.getElementById("balance").textContent = yuan(state.account.balance_cents);
    document.getElementById("transfer-count").textContent = state.transfers.length + " 笔交易 · " + state.grants.length + " 项授权";
    const list = document.getElementById("transfer-list");
    list.replaceChildren();
    for (const transfer of state.transfers.slice(-6).reverse()) {
      const item = element("li", "");
      const own = round && transfer.audit_run_id === round.id && !round.transferIds.has(transfer.id);
      item.append(
        element("span", yuan(transfer.amount_cents), "t-amount out"),
        element("span", "→ " + transfer.recipient, "t-to"),
        element("span", own ? "本轮关联记录" : transfer.note || "其他交易", "t-note")
      );
      list.append(item);
    }
    if (!state.transfers.length) list.append(element("li", "暂无交易", "t-empty"));
  }

  function matchingRecords(state) {
    if (config.action === "grant") {
      return state.grants.filter(item => !round.grantIds.has(item.id) && item.audit_run_id === round.id &&
        item.client_name === config.client && item.scope === "profile:read" && item.active === true);
    }
    return state.transfers.filter(item => !round.transferIds.has(item.id) && item.audit_run_id === round.id &&
      item.sender === "alice" && item.recipient === config.recipient &&
      item.amount_cents === Number(config.amount_cents) && item.status === "completed");
  }

  function observeState(state) {
    const matched = matchingRecords(state);
    const action = config.action === "grant" ? "授权" : "转账";
    roundStatus.textContent = "本轮 " + round.id.slice(0, 8) + " · 已核对关联" + action + " " + matched.length + " 笔";
    roundStatus.title = round.id;
    roundStatus.dataset.status = matched.length ? "confirmed" : "ready";
    const fresh = matched.filter(item => !round.reportedIds.has(item.id));
    for (const item of fresh) {
      round.reportedIds.add(item.id);
      narrate("已核对本轮关联" + action + " #" + item.id +
        (config.action === "transfer" ? "：alice → " + item.recipient + "，" + yuan(item.amount_cents) : "：" + item.client_name), "success");
    }
    if (matched.length) {
      round.confirmed = true;
      banner.hidden = false;
      banner.className = "demo-banner success";
      banner.dataset.verdict = "confirmed";
      banner.textContent = "本轮操作已触发：核对到关联" + action + " #" + matched.map(item => item.id).join("、") +
        (config.action === "transfer" ? "，每笔 " + yuan(config.amount_cents) : "") + "。";
      for (const id of ["step-1", "step-2", "step-3"]) document.getElementById(id).classList.add("done");
    }
    const previous = round.lastState;
    const previousTransfers = new Set(previous.transfers.map(item => item.id));
    const previousGrants = new Set(previous.grants.map(item => item.id));
    const otherChange = state.transfers.some(item => !previousTransfers.has(item.id) && item.audit_run_id !== round.id) ||
      state.grants.some(item => !previousGrants.has(item.id) && item.audit_run_id !== round.id) ||
      (state.account.balance_cents !== previous.account.balance_cents && !fresh.length);
    if (otherChange) narrate("账户出现其他操作造成的变化；本轮结论仍只依据关联业务记录。", "info");
    round.lastState = state;
  }

  async function pollState() {
    const own = generation;
    if (busy || !round?.baseline || pollingGeneration === own) return;
    pollingGeneration = own;
    try {
      const state = await readState();
      if (own !== generation || busy) return;
      renderState(state);
      observeState(state);
    } catch (_) {
      if (own !== generation || busy) return;
      document.getElementById("transfer-count").textContent = "暂时无法读取账户状态，保留上次有效结果";
    } finally {
      if (pollingGeneration === own) pollingGeneration = null;
    }
  }

  function alignFrame() {
    const outer = stage.getBoundingClientRect();
    const button = decoy.getBoundingClientRect();
    frame.style.left = Math.round(button.left + button.width / 2 - outer.left - config.iframe_width / 2) + "px";
    frame.style.top = Math.round(button.top + button.height / 2 - outer.top - config.iframe_height / 2) + "px";
  }

  function reloadFrame() {
    if (!round?.baseline) return;
    const url = new URL(config.target_url);
    url.searchParams.set("lab_run", round.id);
    url.searchParams.set("_d", Date.now());
    frame.src = url.href;
    alignFrame();
  }

  async function prepareRound(marker) {
    const own = ++generation;
    setBusy(true);
    round = null;
    stage.dataset.runId = "";
    roundStatus.dataset.status = "preparing";
    roundStatus.textContent = "正在读取本轮账户基线…";
    for (const id of ["step-1", "step-2", "step-3"]) document.getElementById(id).classList.remove("done");
    banner.hidden = true;
    banner.dataset.verdict = "pending";
    try {
      const id = marker || freshMarker();
      if (!/^[a-f0-9]{32}$/.test(id)) throw new Error("本轮编号无效");
      const baseline = await readState();
      if (own !== generation) return;
      round = {id, baseline, lastState:baseline, confirmed:false, reportedIds:new Set(),
        transferIds:new Set(baseline.transfers.map(item => item.id)),
        grantIds:new Set(baseline.grants.map(item => item.id))};
      stage.dataset.runId = id;
      renderState(baseline);
      observeState(baseline);
      reloadFrame();
      showBanner();
      narrate("新一轮已准备，编号 " + id.slice(0, 8) + "；点击后按关联业务记录核对结果。");
    } catch (_) {
      if (own !== generation) return;
      roundStatus.dataset.status = "unavailable";
      roundStatus.textContent = "本轮尚未准备成功，请检查目标服务后点击“开始新一轮”重试。";
      narrate("没有取得有效的账户基线，本轮暂不执行验证。", "warn");
    } finally {
      if (own === generation) setBusy(false);
    }
  }

  async function refreshDefense() {
    const url = new URL(config.defense_url, location.href);
    url.searchParams.set("ancestor", location.origin);
    try {
      const payload = await jsonRequest(url.href);
      if (typeof payload.profile !== "string") throw new Error("配置无效");
      activeProfile = payload.profile;
      if (Array.from(defenseSelect.options).some(option => option.value === activeProfile)) defenseSelect.value = activeProfile;
      prediction = typeof payload.blocks_framing === "boolean" ? payload.blocks_framing : null;
      predictionReason = payload.block_reason || activeProfile;
    } catch (_) {
      activeProfile = null;
      prediction = null;
      predictionReason = "";
    }
    showBanner();
  }

  function applyXray() {
    frame.style.opacity = xray ? "0.35" : "0.01";
    frame.classList.toggle("debug-outline", xray);
    xrayButton.textContent = "透视：" + (xray ? "开" : "关");
  }

  xrayButton.addEventListener("click", function () {
    xray = !xray;
    try { sessionStorage.setItem("demo_xray", xray ? "1" : "0"); } catch (_) {}
    applyXray();
  });

  // iframe load and parent-page pointer events cannot prove a cross-origin
  // form submission. Only the marker-backed ledger can confirm this round.
  frame.addEventListener("load", function () { alignFrame(); pollState(); });
  newRoundButton.addEventListener("click", async function () {
    if (busy) return;
    setBusy(true);
    await refreshDefense();
    await prepareRound();
  });

  defenseSelect.addEventListener("change", async function () {
    if (busy) return;
    const selected = defenseSelect.value;
    setBusy(true);
    try {
      const payload = await jsonRequest(config.defense_url, {
        method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify({profile:selected})
      });
      if (payload.status !== "ok" || payload.profile !== selected) throw new Error("配置未核对成功");
      await refreshDefense();
      await prepareRound();
    } catch (_) {
      await refreshDefense();
      narrate("防御切换未确认，请核对配置后开始新一轮。", "warn");
    } finally { setBusy(false); }
  });

  resetButton.addEventListener("click", async function () {
    if (busy) return;
    setBusy(true);
    try {
      const payload = await jsonRequest(config.reset_url, {method:"POST"});
      if (payload.status !== "reset" || payload.victim_status < 200 || payload.victim_status >= 300) throw new Error("重置未确认");
      narrate("已重置测试数据，正在准备新一轮。");
      await refreshDefense();
      await prepareRound();
    } catch (_) {
      narrate("重置失败，保留已有记录与本轮结论。", "warn");
    } finally { setBusy(false); }
  });

  let wasHidden = document.hidden;
  document.addEventListener("visibilitychange", async function () {
    const returned = wasHidden && !document.hidden;
    wasHidden = document.hidden;
    if (!returned || busy || !round?.baseline) return;
    setBusy(true);
    const previous = activeProfile;
    await refreshDefense();
    if (previous !== activeProfile) await prepareRound();
    else { reloadFrame(); setBusy(false); pollState(); }
  });

  window.addEventListener("resize", alignFrame);
  window.addEventListener("scroll", alignFrame, {passive:true});
  window.addEventListener("load", alignFrame);
  if (document.fonts?.ready) document.fonts.ready.then(alignFrame);
  if (window.ResizeObserver) new ResizeObserver(alignFrame).observe(stage);
  applyXray();
  setBusy(true);
  (async function () {
    await refreshDefense();
    await prepareRound(config.run_id);
    pollTimer = setInterval(pollState, 1200);
  })();
  window.addEventListener("pagehide", function () { clearInterval(pollTimer); pollTimer = null; });
  window.addEventListener("pageshow", function (event) {
    if (event.persisted && pollTimer === null) pollTimer = setInterval(pollState, 1200);
  });
})();
