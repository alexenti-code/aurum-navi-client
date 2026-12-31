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
