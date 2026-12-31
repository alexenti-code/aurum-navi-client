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

function extractPageData() {
  const navEntries = performance.getEntriesByType("navigation");
  const nav = navEntries && navEntries.length ? navEntries[0] : null;
  const isErrorPage = location.protocol === "chrome-error:";
  const html = document.documentElement ? document.documentElement.outerHTML.slice(0, 210000) : "";
  return {
    title: document.title || "",
    html: html,
    responseStatus: nav && typeof nav.responseStatus === "number" ? nav.responseStatus : 0,
    durationMs: nav && nav.duration ? Math.round(nav.duration) : 0,
    finalUrl: location.href || "",
    isErrorPage: isErrorPage,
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
    await waitTabComplete(tabId, OPEN_TIMEOUT_MS);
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
      latency_ms: Number(data.durationMs) > 0 ? Number(data.durationMs) : wallMs,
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
  if (msg.type === "open_url") {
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
