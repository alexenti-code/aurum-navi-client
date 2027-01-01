// Aurum Navi — фоновая служба расширения-моста (MV3).
// Общается только с локальной программой моста внутри компьютера (Native Messaging).
// Никакие данные напрямую в интернет расширение не отправляет.

"use strict";

const NATIVE_HOST = "ru.aurumnavi.companion";
const OPEN_TIMEOUT_MS = 22000;
let nativePort = null;
let reconnectTimer = null;

function sendNative(obj) {
  if (!nativePort) return false;
  try {
    nativePort.postMessage(obj);
    return true;
  } catch (e) {
    nativePort = null;
    scheduleReconnect();
    return false;
  }
}

function scheduleReconnect() {
  if (reconnectTimer) return;
  reconnectTimer = setTimeout(() => {
    reconnectTimer = null;
    connectNative();
  }, 4000);
}

function connectNative() {
  if (nativePort) return;
  try {
    nativePort = chrome.runtime.connectNative(NATIVE_HOST);
    nativePort.onMessage.addListener(onNativeMessage);
    nativePort.onDisconnect.addListener(() => {
      nativePort = null;
      scheduleReconnect();
    });
    sendNative({
      type: "hello",
      extension_id: chrome.runtime.id,
      version: chrome.runtime.getManifest().version,
      ts: Date.now(),
    });
  } catch (e) {
    nativePort = null;
    scheduleReconnect();
  }
}

function pageQuickState() {
  var navs = performance.getEntriesByType("navigation");
  var nav = navs && navs.length ? navs[navs.length - 1] : null;
  var title = document.title || "";
  var txt = (document.body && document.body.innerText) ? document.body.innerText.trim() : "";
  var lowT = title.toLowerCase();
  var lowB = txt.slice(0, 2000).toLowerCase();
  var challenge = lowT.indexOf("just a moment") !== -1 || lowB.indexOf("checking your browser") !== -1 ||
                  lowB.indexOf("проверяем, что вы не робот") !== -1 || lowB.indexOf("проверка безопасности") !== -1 ||
                  lowB.indexOf("cf-chl") !== -1 || lowT === "" && txt.length < 120;
  var st = nav && typeof nav.responseStatus === "number" ? nav.responseStatus : 0;
  if (location.protocol === "chrome-error:") st = 0;
  return { status: st, textLen: txt.length, challenge: challenge, title: title.slice(0, 120) };
}

function extractPageData() {
  var navs = performance.getEntriesByType("navigation");
  var nav = navs && navs.length ? navs[navs.length - 1] : null;
  var txt = (document.body && document.body.innerText) ? document.body.innerText.trim() : "";
  var html = document.documentElement ? document.documentElement.outerHTML.slice(0, 320000) : "";
  return {
    title: document.title || "",
    html: html,
    text: txt.slice(0, 60000),
    responseStatus: nav && typeof nav.responseStatus === "number" ? nav.responseStatus : 0,
    durationMs: nav && nav.duration ? Math.round(nav.duration) : 0,
    finalUrl: location.href || "",
    isErrorPage: location.protocol === "chrome-error:"
  };
}

function waitTabComplete(tabId, timeoutMs) {
  return new Promise((resolve, reject) => {
    let done = false;
    const finish = (err) => {
      if (done) return;
      done = true;
      chrome.tabs.onUpdated.removeListener(listener);
      clearTimeout(timer);
      if (err) reject(err);
      else resolve();
    };
    const timer = setTimeout(() => finish(new Error("timeout")), timeoutMs);
    const listener = (tid, changeInfo) => {
      if (tid === tabId && changeInfo && changeInfo.status === "complete") finish(null);
    };
    chrome.tabs.onUpdated.addListener(listener);
    chrome.tabs.get(tabId).then((t) => {
      if (t && t.status === "complete") finish(null);
    }).catch((e) => finish(e));
  });
}


function extractSearchLinks(maxResults) {
  function decodeHref(href) {
    try {
      var full = new URL(href, location.href).href;
      var u = new URL(full);
      var q = u.searchParams;
      if (q.get("uddg")) return decodeURIComponent(q.get("uddg"));
      var uu = q.get("u") || "";
      if (uu.indexOf("a1") === 0) {
        var b = uu.slice(2).replace(/-/g, "+").replace(/_/g, "/");
        while (b.length % 4) b += "=";
        try { var dec = atob(b); if (dec.indexOf("http") === 0) return dec; } catch (e) {}
      }
      return full;
    } catch (e) { return ""; }
  }
  var out = [];
  var seen = {};
  function push(a) {
    if (!a) return;
    var real = decodeHref(a.getAttribute("href") || "");
    if (!real || real.indexOf("http") !== 0) return;
    var host = "";
    try { host = new URL(real).hostname.toLowerCase(); } catch (e) { return; }
    var own = location.hostname.toLowerCase();
    if (host.indexOf("duckduckgo.com") !== -1 || host.indexOf("bing.com") !== -1 || host.indexOf("microsoft.com") !== -1 ||
        host.indexOf("yandex.") !== -1 || host.indexOf("yastatic.") !== -1) return;
    if (seen[real]) return;
    seen[real] = true;
    out.push({ title: (a.textContent || "").trim().slice(0, 200), url: real });
  }
  var selectors = ["a.result__a", "li.serp-item h2 a", ".OrganicTitle-Link", "li.b_algo h2 a", "h2 a"];
  for (var s = 0; s < selectors.length; s++) {
    var arr = document.querySelectorAll(selectors[s]);
    for (var i = 0; i < arr.length; i++) push(arr[i]);
    if (out.length >= maxResults) break;
  }
  return out.slice(0, maxResults);
}

async function searchInBrowser(msg) {
  const jobId = msg.job_id;
  const maxResults = Math.min(40, Math.max(5, Number(msg.max_results) || 20));
  const q = String(msg.query || "");
  const urlsToTry = [
    { engine: "duckduckgo", url: "https://html.duckduckgo.com/html/?q=" + encodeURIComponent(q) },
    { engine: "yandex", url: "https://yandex.ru/search/?text=" + encodeURIComponent(q) },
    { engine: "bing", url: "https://www.bing.com/search?q=" + encodeURIComponent(q) },
  ];
  let tabId = null;
  try {
    for (const cand of urlsToTry) {
      const tab = await chrome.tabs.create({ url: cand.url, active: false });
      tabId = tab.id;
      try {
        await waitTabComplete(tabId, 20000);
        // Даём JS-проверке поисковика 2,5 с при HTTP 202/редиректе на выдачу.
        await new Promise(r => setTimeout(r, 2500));
        const injected = await chrome.scripting.executeScript({
          target: { tabId: tabId },
          args: [maxResults],
          func: extractSearchLinks,
        });
        let items = [];
        if (Array.isArray(injected) && injected[0] && Array.isArray(injected[0].result)) items = injected[0].result;
        try { await chrome.tabs.remove(tabId); } catch (e) {}
        tabId = null;
        if (items.length >= 3) {
          return { type: "job_result", job_id: jobId, ok: true, items: items, engine: cand.engine };
        }
      } catch (e) {
        try { await chrome.tabs.remove(tabId); } catch (e2) {}
        tabId = null;
      }
    }
    return { type: "job_result", job_id: jobId, ok: false, items: [] };
  } finally {
    if (tabId !== null) { try { await chrome.tabs.remove(tabId); } catch (e) {} }
  }
}

async function openAndRead(msg) {
  const jobId = msg.job_id;
  const rawUrl = String(msg.url || "");
  let u;
  try {
    u = new URL(rawUrl);
  } catch (e) {
    return { type: "job_result", job_id: jobId, ok: false, status: 0, transport_error: "bad_url", html: "" };
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    return { type: "job_result", job_id: jobId, ok: false, status: 0, transport_error: "bad_url_scheme", html: "" };
  }

  const t0 = Date.now();
  let tabId = null;
  try {
    const tab = await chrome.tabs.create({ url: u.href, active: false });
    tabId = tab.id;
    await waitTabComplete(tabId, 15000);
    // Терпеливый цикл дорисовки SPA и прохождения JS-проверок WAF (до 12 с с момента открытия):
    // сайты отдают 401/403/498 с JS-скриптом проверки, браузер решает его и перезагружает страницу.
    const maxWaitMs = 12500;
    let stable = 0;
    let prevLen = -1;
    while (Date.now() - t0 < maxWaitMs) {
      await new Promise(r => setTimeout(r, 900));
      let snap = null;
      try {
        const snapRes = await chrome.scripting.executeScript({ target: { tabId: tabId }, func: pageQuickState });
        if (Array.isArray(snapRes) && snapRes[0]) snap = snapRes[0].result;
      } catch (e) {
        // Страница в момент перезагрузки после защиты — просто продолжаем ждать следующую итерацию.
        continue;
      }
      if (!snap) continue;
      const elapsed = Date.now() - t0;
      if (snap.challenge) {
        // Заглушка WAF — ждём решения JS-проверки.
        stable = 0;
        continue;
      }
      if (snap.status >= 400 && snap.textLen < 700 && elapsed < 8000) {
        // Проверка защиты ещё идёт — ждём, не закрывая вкладку досрочно.
        stable = 0;
        continue;
      }
      if (snap.textLen >= 220 && elapsed >= 2000) {
        if (Math.abs(snap.textLen - prevLen) < 50) stable += 1; else stable = 0;
        if (stable >= 1 || elapsed >= 5000) break;
      }
      if (elapsed >= 5500 && snap.status < 400 && snap.textLen < 700) break;
      prevLen = snap.textLen;
    }
    const injected = await chrome.scripting.executeScript({
      target: { tabId: tabId },
      func: extractPageData,
    });
    let data = null;
    if (Array.isArray(injected) && injected[0]) data = injected[0].result;
    else if (injected && injected.result) data = injected.result;
    if (!data) throw new Error("no_injected_result");

    const wallMs = Math.max(1, Date.now() - t0);
    const isErr = Boolean(data.isErrorPage);
    const st = isErr ? 0 : (Number(data.responseStatus) || 0);
    return {
      type: "job_result",
      job_id: jobId,
      ok: !isErr,
      status: st,
      final_url: data.finalUrl || u.href,
      html: data.html || "",
      text: data.text || "",
      latency_ms: wallMs,
      headers: {},
      transport_error: isErr ? "navigation_failed" : "",
    };
  } catch (e) {
    const msgErr = String((e && e.message) || e || "error");
    return {
      type: "job_result", job_id: jobId, ok: false, status: 0,
      transport_error: msgErr.includes("timeout") ? "timeout" : "browser_scripting_error",
      html: "",
    };
  } finally {
    if (tabId !== null) {
      try { await chrome.tabs.remove(tabId); } catch (e) {}
    }
  }
}


// ── Шаговые команды сессии для канонического lk_step.py (контракт ответа WebbridgeA) ──
let lastAgentWindowId = null;
const hostLastNavAt = {};

function okStep(data) {
  return { success: true, data: data || {}, error: null };
}

function errStep(msg) {
  return { error: String(msg || "browser_step_error"), success: false, data: { error: String(msg || "browser_step_error") } };
}

function firstInjected(res) {
  if (Array.isArray(res) && res.length && res[0]) return res[0].result;
  if (res && typeof res === "object" && "result" in res) return res.result;
  return null;
}

// Выражения lk_step.py исполняем так же, как в WebbridgeA (WebbridgeA/extension/background.js: evaluate, cdpOn):
// через chrome.debugger и команду CDP Runtime.evaluate в основном мире страницы.
// Ошибка unsafe-eval раньше давала моя самодельная lkEvalInPage со строковым eval(), запрещённым CSP страницы.
const cdpAttachedTabs = new Set();

chrome.debugger.onDetach.addListener((source) => {
  if (source && source.tabId) cdpAttachedTabs.delete(source.tabId);
});

async function ensureCdpTab(tabId) {
  if (cdpAttachedTabs.has(tabId)) return;
  await chrome.debugger.attach({ tabId: tabId }, "1.3");
  cdpAttachedTabs.add(tabId);
  try { await chrome.debugger.sendCommand({ tabId: tabId }, "Runtime.enable", {}); } catch (e) {}
}

async function cdpEvalValue(tabId, code) {
  await ensureCdpTab(tabId);
  const r = await chrome.debugger.sendCommand({ tabId: tabId }, "Runtime.evaluate", {
    expression: String(code || ""), returnByValue: true, awaitPromise: false
  });
  if (r && r.exceptionDetails) {
    const ex = r.exceptionDetails.exception || {};
    return { value: null, error: String(ex.description || ex.value || r.exceptionDetails.text || "JS error") };
  }
  const v = (r && r.result && "value" in r.result) ? r.result.value : null;
  return { value: v === undefined ? null : v };
}

function lkClickInPage(selector) {
  var el = document.querySelector(selector);
  if (!el) return { __err: "элемент не найден: " + selector };
  try { el.scrollIntoView({ block: "center", inline: "center" }); } catch (e) {}
  try { if (typeof el.focus === "function") el.focus(); } catch (e) {}
  el.click();
  return { tag: (el.tagName || "").toLowerCase(), text: String(el.innerText || el.textContent || el.value || "").slice(0, 80) };
}

function lkFillInPage(selector, value) {
  var el = document.querySelector(selector);
  if (!el) return { __err: "поле не найдено: " + selector };
  var val = String(value == null ? "" : value);
  try { el.focus(); } catch (e) {}
  if (el.isContentEditable) {
    el.textContent = val;
    el.dispatchEvent(new InputEvent("input", { bubbles: true }));
    return { ok: true };
  }
  var tag = (el.tagName || "").toUpperCase();
  var proto = tag === "TEXTAREA" ? HTMLTextAreaElement.prototype : (tag === "SELECT" ? HTMLSelectElement.prototype : HTMLInputElement.prototype);
  var desc = Object.getOwnPropertyDescriptor(proto, "value");
  if (desc && desc.set) desc.set.call(el, val); else el.value = val;
  el.dispatchEvent(new Event("input", { bubbles: true }));
  el.dispatchEvent(new Event("change", { bubbles: true }));
  return { ok: true };
}

function lkSendKeysInPage(keysStr) {
  var s = String(keysStr || "");
  var target = document.activeElement || document.body;
  if (!target) return { dispatched: 0 };
  if (s === "enter" || s === "Enter" || s === "return") {
    var opts = { key: "Enter", code: "Enter", keyCode: 13, which: 13, bubbles: true, cancelable: true };
    var kd = new KeyboardEvent("keydown", opts);
    var notCancelled = target.dispatchEvent(kd);
    try { target.dispatchEvent(new KeyboardEvent("keypress", opts)); } catch (e) {}
    try { target.dispatchEvent(new KeyboardEvent("keyup", opts)); } catch (e) {}
    if (notCancelled) {
      var form = target.form || (target.closest && target.closest("form"));
      if (form) {
        if (typeof form.requestSubmit === "function") form.requestSubmit();
        else form.submit();
      }
    }
    return { dispatched: 1 };
  }
  // Обычный текстовый ввод в активное поле через нативный сеттер (не печатаем значение в ответе).
  if (target.isContentEditable) {
    target.textContent = (target.textContent || "") + s;
    target.dispatchEvent(new InputEvent("input", { bubbles: true }));
    return { dispatched: 1 };
  }
  if (typeof target.value === "string") {
    var tag = (target.tagName || "").toUpperCase();
    var proto = tag === "TEXTAREA" ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    var desc = Object.getOwnPropertyDescriptor(proto, "value");
    var next = (target.value || "") + s;
    if (desc && desc.set) desc.set.call(target, next); else target.value = next;
    target.dispatchEvent(new Event("input", { bubbles: true }));
    target.dispatchEvent(new Event("change", { bubbles: true }));
    return { dispatched: s.split(/\s+/).filter(Boolean).length || 1 };
  }
  return { dispatched: 0 };
}

function lkReadTextInPage(maxChars) {
  var txt = (document.body && document.body.innerText) ? document.body.innerText : "";
  return {
    url: location.href || "",
    title: document.title || "",
    text: String(txt).slice(0, Math.max(100, Number(maxChars) || 20000))
  };
}

async function getOrCreateAgentWindow() {
  if (lastAgentWindowId !== null) {
    try {
      await chrome.windows.get(lastAgentWindowId);
      return lastAgentWindowId;
    } catch (e) {
      lastAgentWindowId = null;
    }
  }
  try {
    const st = await chrome.storage.local.get(["aurumAgentWindowId"]);
    const wid = st && st.aurumAgentWindowId;
    if (typeof wid === "number") {
      try { await chrome.windows.get(wid); lastAgentWindowId = wid; return wid; } catch (e) {}
    }
  } catch (e) {}
  const win = await chrome.windows.create({ width: 1100, height: 800, focused: false });
  lastAgentWindowId = win.id;
  try { await chrome.storage.local.set({ aurumAgentWindowId: win.id }); } catch (e) {}
  return win.id;
}

async function executeBrowserCmd(msg) {
  const jobId = msg.job_id;
  const cmd = String(msg.cmd || "");
  const args = msg.args && typeof msg.args === "object" ? msg.args : {};
  const timeoutMs = Math.min(90000, Math.max(5000, Number(msg.timeout_s || 35) * 1000));

  try {
    if (cmd === "action_begin") {
      return { type: "job_result", job_id: jobId, ok: true, result: okStep({ session: String(args.label || "aurum"), bridge: "companion" }) };
    }

    if (cmd === "navigate") {
      const rawUrl = String(args.url || "");
      let u;
      try { u = new URL(rawUrl); } catch (e) { return { type: "job_result", job_id: jobId, ok: false, result: errStep("bad_url") }; }
      if (u.protocol !== "http:" && u.protocol !== "https:") {
        return { type: "job_result", job_id: jobId, ok: false, result: errStep("bad_url_scheme") };
      }
      // Вежливость на стороне расширения: между переходами на один домен пауза не меньше 1,5 с.
      const host = u.hostname.toLowerCase();
      const prev = Number(hostLastNavAt[host] || 0);
      const gap = Date.now() - prev;
      if (gap < 1500) await new Promise(r => setTimeout(r, 1500 - gap));
      hostLastNavAt[host] = Date.now();

      let tabId = null;
      if (args.tabId !== undefined && args.tabId !== null && args.tabId !== "") {
        const tid = Number(args.tabId);
        try { await chrome.tabs.get(tid); tabId = tid; } catch (e) { tabId = null; }
      }
      if (tabId === null || args.newTab) {
        const wid = await getOrCreateAgentWindow();
        const tab = await chrome.tabs.create({ windowId: wid, url: u.href, active: true });
        tabId = tab.id;
      } else {
        await chrome.tabs.update(tabId, { url: u.href, active: true });
      }
      try { await waitTabComplete(tabId, Math.min(15000, timeoutMs - 1000)); } catch (e) {}
      return { type: "job_result", job_id: jobId, ok: true, result: okStep({ tabId: tabId, url: u.href }) };
    }

    if (cmd === "closeTab") {
      const tid = Number(args.tabId);
      if (tid) {
        if (cdpAttachedTabs.has(tid)) {
          try { await chrome.debugger.detach({ tabId: tid }); } catch (e) {}
          cdpAttachedTabs.delete(tid);
        }
        try { await chrome.tabs.remove(tid); } catch (e) {}
      }
      return { type: "job_result", job_id: jobId, ok: true, result: okStep({ closed: true, tabId: tid }) };
    }

    const tid = Number(args.tabId);
    if (!tid || !isFinite(tid)) {
      return { type: "job_result", job_id: jobId, ok: false, result: errStep("tabId не задан для команды " + cmd) };
    }

    if (cmd === "evaluate") {
      const r = await cdpEvalValue(tid, String(args.code || ""));
      if (r.error) return { type: "job_result", job_id: jobId, ok: true, result: okStep({ value: null, error: String(r.error) }) };
      return { type: "job_result", job_id: jobId, ok: true, result: okStep({ value: r.value }) };
    }
    if (cmd === "web_readText") {
      const res = await chrome.scripting.executeScript({
        target: { tabId: tid }, func: lkReadTextInPage, args: [Number(args.maxChars) || 20000]
      });
      return { type: "job_result", job_id: jobId, ok: true, result: okStep(firstInjected(res) || {}) };
    }
    if (cmd === "click" || cmd === "mouseClick") {
      const res = await chrome.scripting.executeScript({
        target: { tabId: tid }, func: lkClickInPage, args: [String(args.selector || "")]
      });
      const r = firstInjected(res) || {};
      if (r.__err) return { type: "job_result", job_id: jobId, ok: false, result: errStep(r.__err) };
      return { type: "job_result", job_id: jobId, ok: true, result: okStep(r) };
    }
    if (cmd === "fill") {
      const res = await chrome.scripting.executeScript({
        target: { tabId: tid }, func: lkFillInPage, args: [String(args.selector || ""), String(args.value == null ? "" : args.value)]
      });
      const r = firstInjected(res) || {};
      if (r.__err) return { type: "job_result", job_id: jobId, ok: false, result: errStep(r.__err) };
      return { type: "job_result", job_id: jobId, ok: true, result: okStep(r) };
    }
    if (cmd === "sendKeys") {
      const res = await chrome.scripting.executeScript({
        target: { tabId: tid }, func: lkSendKeysInPage, args: [String(args.keys || "")]
      });
      return { type: "job_result", job_id: jobId, ok: true, result: okStep(firstInjected(res) || { dispatched: 0 }) };
    }
    if (cmd === "screenshot") {
      const t = await chrome.tabs.get(tid);
      await chrome.tabs.update(tid, { active: true });
      await new Promise(r => setTimeout(r, 150));
      const dataUrl = await chrome.tabs.captureVisibleTab(t.windowId, { format: "png" });
      const b64 = String(dataUrl || "").split(",")[1] || "";
      return { type: "job_result", job_id: jobId, ok: true, result: okStep({ data: b64, format: "png" }) };
    }
    return { type: "job_result", job_id: jobId, ok: false, result: errStep("неизвестная команда моста: " + cmd) };
  } catch (e) {
    return { type: "job_result", job_id: jobId, ok: false, result: errStep(String((e && e.message) || e || "bridge_step_error")) };
  }
}


function onNativeMessage(msg) {
  if (!msg || typeof msg !== "object") return;
  if (msg.type === "search_web") {
    searchInBrowser(msg).then(sendNative).catch(() => {
      sendNative({ type: "job_result", job_id: msg.job_id, ok: false, items: [] });
    });
  } else if (msg.type === "open_url") {
    openAndRead(msg).then(sendNative).catch((e) => {
      sendNative({ type: "job_result", job_id: msg.job_id, ok: false, status: 0, transport_error: "bridge_exception", html: "" });
    });
  } else if (msg.type === "browser_cmd") {
    executeBrowserCmd(msg).then(sendNative).catch((e) => {
      sendNative({ type: "job_result", job_id: msg.job_id, ok: false,
                   result: { error: String((e && e.message) || e || "bridge_cmd_exception"), success: false } });
    });
  } else if (msg.type === "ping") {
    sendNative({ type: "pong", ts: Date.now() });
  }
}

chrome.runtime.onStartup.addListener(connectNative);
chrome.runtime.onInstalled.addListener(connectNative);
connectNative();

setInterval(() => {
  sendNative({ type: "ping", ts: Date.now() });
}, 20000);
