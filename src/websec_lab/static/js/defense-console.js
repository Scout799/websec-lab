(function () {
  "use strict";
  const root = document.getElementById("defense-workbench");
  if (!root) return;
  const config = JSON.parse(document.getElementById("defense-config").textContent);
  const profiles = new Map(config.profiles.map(item => [item.name, item]));
  const form = document.getElementById("defense-profile-form");
  const applyButton = document.getElementById("defense-apply");
  const verifyButton = document.getElementById("defense-verify");
  const browserSelect = document.getElementById("defense-browser");
  const statusLabels = {queued:"排队中",running:"运行中",done:"完成",partial:"部分完成",failed:"执行失败",cancelled:"已取消",interrupted:"已中断"};
  const terminal = new Set(["done", "partial", "failed", "cancelled", "interrupted"]);
  const storeKey = "websec-defense-last-batch";
  let applying = false;
  let submitting = false;
  let record = null;
  let generation = 0;
  let bankState = null;
  let readSequence = 0;

  function node(tag, text, className) {
    const element = document.createElement(tag);
    if (text !== undefined && text !== null) element.textContent = String(text);
    if (className) element.className = className;
    return element;
  }
  function title(profile) { return profiles.get(profile)?.title || profile || "未确认"; }
  function selected() { return form.querySelector('[name="profile"]:checked')?.value || ""; }
  function running() { return record && !terminal.has(record.status); }
  function notice(message, tone) {
    const element = document.getElementById("defense-notice");
    element.textContent = message;
    element.dataset.tone = tone || "info";
    element.hidden = !message;
  }
  function localURL(value) {
    if (typeof value !== "string") return null;
    try {
      const url = new URL(value, location.origin);
      return url.origin === location.origin && ["http:", "https:"].includes(url.protocol) ? url.href : null;
    } catch (_) { return null; }
  }
  function link(label, url, className) {
    const anchor = node("a", label, className);
    const safe = localURL(url);
    if (safe) anchor.href = safe;
    else anchor.removeAttribute("href");
    return anchor;
  }
  function setBusy() {
    applyButton.disabled = applying;
    applyButton.textContent = applying ? "正在应用…" : "应用到目标服务";
    verifyButton.disabled = submitting || running() || !browserSelect.value;
    verifyButton.textContent = submitting ? "正在创建验证…" : running() ? "防御对照进行中" : "运行防御对照";
  }
  async function request(url, options) {
    const response = await fetch(url, {cache:"no-store", ...options});
    let data;
    try { data = await response.json(); }
    catch (_) {
      const error = new Error(response.status === 404 ? "记录不存在。" : "服务未返回有效结果，请检查服务状态后重试。");
      error.status = response.status;
      throw error;
    }
    if (!response.ok || data.ok === false) {
      const error = new Error(data.error || data.detail || "请求失败，请稍后重试。");
      error.payload = data;
      error.status = response.status;
      throw error;
    }
    return data;
  }
  function jsonPost(url, payload) {
    return request(url, {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify(payload)});
  }
  function updateSelection() {
    const profile = selected();
    document.getElementById("defense-selected-name").textContent = title(profile);
    document.getElementById("defense-verify-profile").textContent = title(profile);
    document.getElementById("defense-verify-protocol").textContent = profile === "coop-same-origin" ? "受控双窗口流程 · 桌面视口" : "透明 iframe 覆盖 · 桌面视口";
    const attackLink = document.getElementById("defense-attack-link");
    attackLink.href = config.origins.attacker.replace(/\/$/, "") + (profile === "coop-same-origin" ? "/window-lab" : "/demo/classic");
    attackLink.textContent = profile === "coop-same-origin" ? "打开双窗口演示 ↗" : "打开攻击演示 ↗";
    const hints = {
      none:"先观察无防御时的账户变化，作为后续方案的对照。",
      "xfo-deny":"观察攻击者嵌入被拒绝时，合作方的正常组件是否也受到影响。",
      "csp-partner-allowlist":"对比攻击者和合作方两个来源：攻击是否被阻断，合法组件是否仍能显示。",
      "confirm-reconfirm":"页面仍可嵌入。本轮用一次诱导点击检查操作是否停在详情或确认步骤。",
      "coop-same-origin":"打开双窗口演示，观察窗口联系和后续点击；下方对照会自动使用相同流程。"
    };
    document.getElementById("defense-observe-hint").textContent = hints[profile] || "选择方案后观察实际页面和验证结果。";
  }
  function renderBank(state) {
    bankState = state;
    const available = state.ok !== false && Boolean(state.profile);
    const stable = state.snapshot_stable !== false;
    const current = document.getElementById("defense-current");
    current.dataset.profile = available ? state.profile : "";
    document.getElementById("defense-current-name").textContent = available ? state.profile_label || title(state.profile) : "目标服务状态未确认";
    document.getElementById("defense-current-code").textContent = available ? state.profile : "—";
    const badge = document.getElementById("defense-bank-status");
    badge.textContent = !available ? "读取失败" : !stable ? "配置正在变化" : "已读取实际配置";
    badge.dataset.tone = !available ? "error" : stable ? "ok" : "warning";
    const container = document.getElementById("defense-headers");
    container.replaceChildren();
    for (const name of ["X-Frame-Options", "Content-Security-Policy", "Cross-Origin-Opener-Policy"]) {
      const item = node("div"), term = node("dt", name), definition = node("dd");
      const value = state.headers?.[name];
      definition.append(node("code", !available ? "未读取" : value == null || value === "" ? "未设置" : Array.isArray(value) ? value.join("\n") : value));
      item.append(term, definition); container.append(item);
    }
    const observed = state.observed_at ? new Date(state.observed_at) : null;
    document.getElementById("defense-observed").textContent = available
      ? "HTTP " + (state.http_status ?? "—") + (observed && !Number.isNaN(observed.valueOf()) ? " · 更新于 " + observed.toLocaleTimeString() : "") + (!stable ? " · 请刷新确认最新配置" : "")
      : "未取得目标服务的实际响应";
    document.getElementById("defense-header-target").textContent = state.final_url || "—";
    const error = document.getElementById("defense-state-error");
    error.hidden = !state.error;
    error.textContent = state.error || "";
    const preview = document.getElementById("defense-policy-preview"); preview.replaceChildren();
    for (const role of ["attacker", "partner"]) {
      const predicted = (state.policy_preview || []).find(item => item.role === role);
      const item = node("div"), term = node("dt", role === "attacker" ? "攻击来源" : "合作方来源");
      const decision = !available || !stable || predicted?.allowed == null ? "尚未确认" : predicted.allowed ? "预计允许嵌入" : "预计拒绝嵌入";
      const definition = node("dd", decision); definition.dataset.allowed = available && stable && predicted?.allowed != null ? String(predicted.allowed) : "unknown";
      if (predicted?.origin) term.title = predicted.origin;
      item.append(term, definition); preview.append(item);
    }
    document.getElementById("defense-preview-basis").textContent = state.policy_preview_basis || "按实际响应头推导；浏览器实测见下方防御对照。";
  }
  async function readBank(explicit) {
    const sequence = ++readSequence;
    const button = document.getElementById("defense-refresh");
    if (explicit) button.disabled = true;
    try {
      const state = await request("/defense/state");
      if (sequence === readSequence) renderBank(state);
      if (explicit) notice(state.snapshot_stable === false ? "配置刚发生变化，请再刷新一次。" : "已刷新目标服务实际配置与响应头。", state.snapshot_stable === false ? "warning" : "info");
    } catch (error) {
      if (sequence === readSequence) renderBank({...error.payload, ok:false, error:error.message});
      if (explicit) notice(error.message, "error");
    } finally { if (explicit) button.disabled = false; }
  }
  form.addEventListener("change", updateSelection);
  browserSelect.addEventListener("change", setBusy);
  document.querySelectorAll("[data-select-profile]").forEach(button => button.addEventListener("click", function () {
    const radio = form.querySelector('[name="profile"][value="' + button.dataset.selectProfile + '"]');
    if (radio) { radio.checked = true; updateSelection(); }
  }));
  document.getElementById("defense-refresh").addEventListener("click", () => readBank(true));
  form.addEventListener("submit", async function (event) {
    event.preventDefault();
    if (applying) return;
    const profile = selected();
    applying = true; setBusy();
    try {
      const state = await jsonPost("/defense/apply", {profile});
      ++readSequence; renderBank(state);
      const applied = state.profile === profile && state.snapshot_stable !== false;
      notice(applied ? "已应用“" + title(profile) + "”。请刷新攻击演示和合作方钱包，查看实际效果。" : "目标服务配置已变化，请刷新状态核对当前方案。", applied ? "success" : "warning");
    } catch (error) {
      if (error.payload?.headers) renderBank(error.payload);
      notice("应用失败：" + error.message, "error");
      await readBank(false);
    } finally { applying = false; setBusy(); }
  });

  function rowResult(row) {
    if (!row) return {label:"待运行", tone:"pending"};
    if (row.status === "error" || row.errors?.length) return {label:"执行异常", tone:"warning"};
    if (!row.verification_valid) return {label:"结果待确认", tone:"pending"};
    if (row.kind !== "attack") {
      return row.business_triggered === true ? {label:"正常支付完成", tone:"good"}
        : row.business_triggered === false ? {label:"正常支付受阻", tone:"warning"} : {label:"业务结果未确认", tone:"pending"};
    }
    if (row.business_triggered === true) return {label:"诱导操作触发转账", tone:"bad"};
    if (row.business_triggered !== false) return {label:"业务结果未确认", tone:"pending"};
    if (row.window_opener_isolated) return {label:"窗口联系已隔离", tone:"good"};
    if (row.dynamic_framing === "blocked") return {label:"嵌入被阻断", tone:"good"};
    const cause = typeof row.diagnosis === "object" ? row.diagnosis?.cause : "";
    if (cause?.includes("confirm")) return {label:"停在确认步骤", tone:"good"};
    if (cause?.includes("reauth")) return {label:"需要重新认证", tone:"good"};
    return {label:"本轮未触发转账", tone:"good"};
  }
  function badge(result) { const item = node("span", result.label, "defense-result-badge"); item.dataset.tone = result.tone; return item; }
  function findRow(profile, kind) { return record?.rows?.find(row => row.profile === profile && row.kind === kind); }
  function renderResultTable() {
    const rows = document.getElementById("defense-result-rows"); rows.replaceChildren();
    for (const profile of record.spec?.profiles || []) {
      const row = node("tr"); row.dataset.profile = profile;
      const name = node("td"), copy = node("div", null, "defense-result-profile");
      copy.append(node("strong", title(profile)), node("code", profile)); name.append(copy); row.append(name);
      for (const kind of ["attack", "legit", "normal"]) {
        const item = findRow(profile, kind), cell = node("td"), content = node("div", null, "defense-result-cell");
        content.append(badge(rowResult(item)));
        if (item?.report_ready) content.append(link("查看报告 ↗", item.report_url || "/audit/experiments/" + record.batch_id + "/case/" + item.case_id));
        cell.append(content); row.append(cell);
      }
      rows.append(row);
    }
  }
  function renderConclusion() {
    const element = document.getElementById("defense-conclusion");
    element.dataset.tone = "pending";
    if (!terminal.has(record.status)) { element.textContent = "验证进行中，已完成案例会逐项显示。"; return; }
    if (record.status !== "done" || record.completed !== record.total) {
      element.textContent = "本轮验证未完整结束。已保存的结果可以查看，未完成或异常案例需要重新核对。"; return;
    }
    const profile = record.selected_profile || record.spec?.profiles?.find(value => value !== "none") || "none";
    const attack = findRow(profile, "attack"), legal = findRow(profile, "legit"), normal = findRow(profile, "normal");
    if (![attack, legal, normal].every(row => row && row.verification_valid && !row.errors?.length)) {
      element.textContent = "部分案例尚未获得有效观察，请查看对应报告中的执行状态和证据。"; return;
    }
    if (attack.business_triggered === true) {
      element.dataset.tone = "bad";
      element.textContent = profile === "none" ? "无防御基线中，诱导操作触发了实际业务记录。可选择防御方案继续比较。" : "本轮诱导操作仍产生业务记录，请查看实际命中和交易证据。";
    } else if (attack.business_triggered === false && legal.business_triggered === true && normal.business_triggered === true) {
      element.dataset.tone = "good";
      element.textContent = attack.window_opener_isolated ? "本轮窗口联系被隔离，未执行后续目标点击；合作方和直接支付均完成。" : "本轮诱导操作未完成转账，合作方支付和直接支付均完成。";
    } else if (attack.business_triggered === false && legal.business_triggered === false && normal.business_triggered === true) {
      element.textContent = "本轮诱导操作未完成转账，合作方支付同时受阻，直接支付仍可完成。";
    } else {
      element.textContent = "已保存本轮攻击与正常业务结果，请结合受影响的支付场景进行比较。";
    }
  }
  function fact(list, name, value) {
    const row = node("div"); row.append(node("dt", name), node("dd", value)); list.append(row);
  }
  function money(value) { return value != null && /^-?\d+(\.\d+)?$/.test(String(value)) ? value + " 元" : "未采集"; }
  function selectScreenshot(row) {
    const images = row.screenshots || [];
    const order = row.dynamic_framing === "blocked" ? ["framing_probe.png", "clickjacking_before.png", "clickjacking_after.png"] : ["clickjacking_after.png", "clickjacking_before.png", "framing_probe.png"];
    return order.map(name => images.find(image => image.name === name)).find(Boolean) || images[0];
  }
  function renderEvidence() {
    const selector = document.getElementById("defense-evidence-profile");
    const profile = selector.value;
    const cards = document.getElementById("defense-evidence-cards"); cards.replaceChildren();
    for (const kind of ["attack", "legit"]) {
      const row = findRow(profile, kind), article = node("article", null, "defense-evidence-card"); article.dataset.kind = kind;
      const heading = node("div", null, "defense-evidence-head");
      heading.append(node("h3", kind === "attack" ? record.scenario === "window" ? "双窗口诱导操作" : "攻击者诱导操作" : "合法合作方支付"), badge(rowResult(row))); article.append(heading);
      const image = row && selectScreenshot(row);
      if (image && localURL(image.url)) {
        const figure = node("figure"), picture = node("img", null, "defense-evidence-image");
        picture.src = image.url; picture.alt = (kind === "attack" ? "诱导操作" : "合作方支付") + "的实际浏览器截图";
        picture.addEventListener("error", function () { picture.hidden = true; figure.prepend(node("div", "截图暂时不可用，可打开报告查看已保存的证据。", "defense-evidence-missing")); }, {once:true});
        figure.append(picture, node("figcaption", image.label || image.name)); article.append(figure);
      } else article.append(node("div", row ? "该案例没有可显示的截图，可查看完整报告。" : "案例完成后显示实际截图。", "defense-evidence-missing"));
      if (row) {
        const facts = node("dl", null, "defense-evidence-facts"), business = row.business_evidence || {};
        fact(facts, "操作前余额", money(business.before_balance)); fact(facts, "操作后余额", money(business.after_balance));
        fact(facts, "余额变化", money(business.delta_balance));
        fact(facts, "关联转账", Array.isArray(business.attributed_transfers) ? business.attributed_transfers.length + " 笔" : "未采集");
        const post = (row.requests || []).find(item => item.method === "POST");
        let requestText = "未记录目标业务 POST";
        if (post) { let path = post.url; try { path = new URL(post.url).pathname; } catch (_) {} requestText = "POST " + path + " · HTTP " + (post.status ?? "未记录"); }
        fact(facts, "业务请求", requestText); article.append(facts);
        if (row.report_ready) article.append(link("打开该案例完整报告 ↗", row.report_url || "/audit/experiments/" + record.batch_id + "/case/" + row.case_id, "defense-evidence-report"));
        if (row.errors?.length) article.append(node("p", row.errors.join("；"), "defense-evidence-error"));
      }
      cards.append(article);
    }
  }
  function updateEvidenceProfiles() {
    const selector = document.getElementById("defense-evidence-profile");
    const wanted = record.spec?.profiles || [], previous = selector.value;
    if (Array.from(selector.options).map(option => option.value).join("|") !== wanted.join("|")) {
      selector.replaceChildren(...wanted.map(profile => { const option = node("option", title(profile)); option.value = profile; return option; }));
      selector.value = wanted.includes(previous) ? previous : record.selected_profile || wanted[wanted.length - 1] || "none";
    }
    renderEvidence();
  }
  document.getElementById("defense-evidence-profile").addEventListener("change", renderEvidence);
  function renderVerification() {
    const progress = document.getElementById("defense-progress"); progress.hidden = false; progress.dataset.batchId = record.batch_id;
    document.getElementById("defense-phase").textContent = statusLabels[record.status] || record.status;
    document.getElementById("defense-progress-detail").textContent = "已完成 " + record.completed + " / " + record.total;
    const bar = document.getElementById("defense-progress-bar"); bar.max = record.total || 1; bar.value = record.completed || 0;
    const current = record.current_case;
    const kindLabels = {attack:"诱导操作",legit:"合作方支付",normal:"直接支付"};
    document.getElementById("defense-progress-case").textContent = terminal.has(record.status) ? record.error || "本轮记录已保存" : current ? title(current.profile) + " · " + (kindLabels[current.kind] || current.scenario || "正在执行") : "正在准备浏览器与独立数据";
    document.getElementById("defense-cancel").hidden = terminal.has(record.status);
    document.getElementById("defense-results").hidden = false;
    document.getElementById("defense-empty").hidden = true;
    const profile = record.selected_profile || record.spec?.profiles?.find(value => value !== "none") || "none";
    const browserNames = (record.spec?.browsers || []).map(channel => config.browsers.find(item => item.channel === channel)?.name || channel).join("、");
    document.getElementById("defense-result-context").textContent = "已记录方案：“" + title(profile) + "” · " + (record.scenario === "window" ? "受控双窗口流程" : "透明 iframe 覆盖") + (browserNames ? " · " + browserNames : "") + " · 桌面视口 · 独立实验数据 · 编号 " + record.batch_id;
    document.getElementById("defense-detail-link").href = localURL(record.detail_url) || "/audit/experiments/" + record.batch_id;
    const downloads = document.getElementById("defense-downloads"); downloads.replaceChildren();
    for (const format of ["json", "csv", "md"]) downloads.append(link("下载 " + format.toUpperCase(), "/audit/experiments/" + record.batch_id + "/download/" + format));
    renderResultTable(); renderConclusion();
    document.getElementById("defense-evidence").hidden = !(record.rows?.length);
    updateEvidenceProfiles(); setBusy();
  }
  function remember(identifier) {
    try { sessionStorage.setItem(storeKey, identifier); } catch (_) {}
    const url = new URL(location.href); url.searchParams.set("batch", identifier); history.replaceState(null, "", url);
  }
  function forget(identifier) {
    try { if (sessionStorage.getItem(storeKey) === identifier) sessionStorage.removeItem(storeKey); } catch (_) {}
    const url = new URL(location.href);
    if (url.searchParams.get("batch") === identifier) { url.searchParams.delete("batch"); history.replaceState(null, "", url); }
  }
  function missingRecord(identifier) {
    forget(identifier); record = null; submitting = false;
    const progress = document.getElementById("defense-progress"); progress.hidden = false; progress.dataset.batchId = "";
    document.getElementById("defense-phase").textContent = "记录不存在";
    document.getElementById("defense-progress-detail").textContent = "";
    document.getElementById("defense-progress-bar").value = 0;
    document.getElementById("defense-progress-case").textContent = "该实验记录已不存在，可以重新运行防御对照。";
    document.getElementById("defense-cancel").hidden = true;
    document.getElementById("defense-retry").hidden = true;
    document.getElementById("defense-results").hidden = true;
    document.getElementById("defense-evidence").hidden = true;
    document.getElementById("defense-empty").hidden = false;
    notice("保存的实验记录已不存在，请重新运行防御对照。", "warning"); setBusy();
  }
  async function watch(identifier) {
    const ownGeneration = ++generation;
    document.getElementById("defense-retry").hidden = true;
    let failures = 0;
    async function poll() {
      if (ownGeneration !== generation) return;
      try {
        const data = await request("/defense/verification/" + identifier);
        if (ownGeneration !== generation) return;
        record = data.batch || data; failures = 0;
        renderVerification();
        if (terminal.has(record.status)) return;
      } catch (error) {
        if (ownGeneration !== generation) return;
        if (error.status === 404) { missingRecord(identifier); return; }
        failures += 1;
        document.getElementById("defense-progress").hidden = false;
        document.getElementById("defense-progress-case").textContent = "状态读取失败：" + error.message;
        if (failures >= 4) {
          document.getElementById("defense-phase").textContent = "进度读取中断";
          document.getElementById("defense-retry").hidden = false;
          notice("暂时无法读取验证进度。点击“重新读取进度”继续查看这轮实验。", "error");
          submitting = false; setBusy(); return;
        }
      }
      setTimeout(poll, 1400);
    }
    await poll();
  }
  document.getElementById("defense-retry").addEventListener("click", function () {
    if (!record) return;
    notice("正在重新读取当前实验的进度。", "info");
    document.getElementById("defense-phase").textContent = "重新连接中";
    watch(record.batch_id);
  });
  verifyButton.addEventListener("click", async function () {
    if (submitting || running() || !browserSelect.value) return;
    submitting = true; setBusy(); notice("", "info");
    try {
      const started = await jsonPost("/defense/verify", {profile:selected(), browser:browserSelect.value});
      if (!/^[a-f0-9]{12}$/.test(started.batch_id)) throw new Error("验证编号无效，请重试。");
      record = {batch_id:started.batch_id,status:"queued",completed:0,total:started.total || 6,rows:[],spec:{profiles:Array.from(new Set(["none",selected()]))},selected_profile:started.selected_profile || selected(),scenario:started.scenario || "overlay",detail_url:started.detail_url};
      remember(started.batch_id); renderVerification();
      await watch(started.batch_id);
    } catch (error) { notice("验证未启动：" + error.message, "error"); }
    finally { submitting = false; setBusy(); }
  });
  document.getElementById("defense-cancel").addEventListener("click", async function () {
    if (!record || terminal.has(record.status)) return;
    const button = document.getElementById("defense-cancel"); button.disabled = true;
    try {
      const response = await fetch("/audit/experiments/" + record.batch_id + "/cancel", {method:"POST"});
      if (!response.ok) throw new Error("停止请求未成功，请重试。");
      notice("已请求停止，当前案例结束后保留已完成的结果。", "info");
    } catch (error) { notice(error.message, "error"); }
    finally { button.disabled = false; }
  });
  updateSelection(); setBusy(); readBank(false);
  let restored = config.initial_batch_id || new URL(location.href).searchParams.get("batch");
  if (!restored) { try { restored = sessionStorage.getItem(storeKey); } catch (_) {} }
  if (restored && /^[a-f0-9]{12}$/.test(restored)) {
    record = {batch_id:restored,status:"queued",completed:0,total:1,rows:[],spec:{profiles:[]}};
    setBusy(); watch(restored);
  }
  setInterval(function () { if (!applying && !document.hidden) readBank(false); }, 6000);
})();
