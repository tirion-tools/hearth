// Hearth Browser Shield — MV3 Background Service Worker
// 100% offline: runs pure-Rust `hearth_wasm_browser.wasm` (`maillookalike` + `hearth-intel`).
// Zero cloud lookups, zero URL telemetry, zero persistent logging of card data.

import {
  assessCardReader,
  assessCheckout,
  assessNavigation,
  assessWebRtc,
  inspectAitmLogin,
  inspectCheckoutScript,
  inspectClipboard,
  inspectConsentFix,
  inspectFakeCaptcha,
  inspectScareware,
} from "./wasm-bridge.js";

const ext = globalThis.browser ?? globalThis.chrome;

const ICON_PATHS = {
  gold: {
    16: "icons/hearth-gold-16.png",
    48: "icons/hearth-gold-48.png",
    128: "icons/hearth-gold-128.png",
  },
  grey: {
    16: "icons/hearth-grey-16.png",
    48: "icons/hearth-grey-48.png",
    128: "icons/hearth-grey-128.png",
  },
  alert: {
    16: "icons/hearth-alert-16.png",
    48: "icons/hearth-alert-48.png",
    128: "icons/hearth-alert-128.png",
  },
};

function setTabIconState(tabId, state) {
  if (typeof tabId !== "number" || tabId < 0) return;
  const key = state === "paused" ? "grey" : state === "danger" || state === "caution" ? "alert" : "gold";
  const title =
    key === "grey"
      ? "Tirion Hearth — Paused on this site"
      : key === "alert"
      ? "Tirion Hearth — Threat blocked on this page"
      : "Tirion Hearth — Protection is on";
  try {
    ext.action?.setIcon?.({ tabId, path: ICON_PATHS[key] });
    ext.action?.setTitle?.({ tabId, title });
  } catch {
    // Icon APIs may vary on some mobile browsers.
  }
}

// Volatile per-tab status map (cleared on tab close / navigation).
const tabStatus = new Map();

async function getPausedHosts() {
  try {
    const res = await ext.storage.local.get({ pausedHosts: [] });
    return new Set(Array.isArray(res.pausedHosts) ? res.pausedHosts : []);
  } catch {
    return new Set();
  }
}

async function isHostPaused(urlStr) {
  try {
    const host = new URL(urlStr).hostname.toLowerCase();
    const paused = await getPausedHosts();
    return paused.has(host);
  } catch {
    return false;
  }
}

function recordTabAlert(tabId, severity, alert) {
  if (typeof tabId !== "number" || tabId < 0) return;
  const cur = tabStatus.get(tabId) ?? { state: "protected", alerts: [] };
  if (severity === "danger" || cur.state !== "danger") {
    cur.state = severity;
  }
  if (alert && cur.alerts.length < 10) {
    cur.alerts.push(alert);
  }
  tabStatus.set(tabId, cur);

  setTabIconState(tabId, cur.state);
  try {
    if (ext.action?.setBadgeText) {
      ext.action.setBadgeText({ tabId, text: severity === "danger" ? "!" : "i" });
      ext.action.setBadgeBackgroundColor({
        tabId,
        color: severity === "danger" ? "#c62828" : "#d97706",
      });
    }
  } catch {
    // Badge APIs are optional on some mobile browsers.
  }
}

// Check top-level page navigations for Chromium-156 IDN spoofs, brand lookalikes, and blocklist hits.
ext.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status === "loading" && changeInfo.url) {
    tabStatus.set(tabId, { state: "protected", alerts: [] });
    setTabIconState(tabId, "protected");
    try {
      ext.action?.setBadgeText?.({ tabId, text: "" });
    } catch {
      // ignore
    }
  }

  const targetUrl = changeInfo.url || (changeInfo.status === "complete" ? tab?.url : null);
  if (!targetUrl || !/^https?:\/\//i.test(targetUrl)) return;
  if (await isHostPaused(targetUrl)) {
    setTabIconState(tabId, "paused");
    return;
  }

  try {
    const nav = await assessNavigation(targetUrl);
    if (nav && nav.verdict !== "safe" && nav.alert) {
      const sev = nav.verdict === "danger" ? "danger" : "caution";
      recordTabAlert(tabId, sev, nav.alert);
      ext.tabs.sendMessage(tabId, {
        type: "hearth_show_banner",
        severity: sev,
        alert: nav.alert,
      }).catch(() => {});
    }
  } catch {
    // Fail open on unexpected Wasm error — never break normal browsing.
  }
});

ext.tabs.onRemoved.addListener((tabId) => {
  tabStatus.delete(tabId);
});

function isFromOwnPopup(sender) {
  if (!sender || sender.tab) return false;
  try {
    const popupUrl = ext.runtime.getURL("popup.html");
    return typeof sender.url === "string" && sender.url.startsWith(popupUrl);
  } catch {
    return false;
  }
}

ext.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    const tabId = sender?.tab?.id;
    const senderUrl = sender?.tab?.url || msg?.pageUrl || "";

    if (msg?.type === "hearth_get_popup_state") {
      if (!isFromOwnPopup(sender)) {
        sendResponse({ error: "forbidden" });
        return;
      }
      const activeTabs = await ext.tabs.query({ active: true, currentWindow: true });
      const active = activeTabs[0];
      const host = (() => {
        try {
          return new URL(active?.url || "").hostname.toLowerCase();
        } catch {
          return "";
        }
      })();
      const pausedHosts = await getPausedHosts();
      const status = (active?.id != null && tabStatus.get(active.id)) || {
        state: "protected",
        alerts: [],
      };
      sendResponse({
        host,
        paused: host ? pausedHosts.has(host) : false,
        state: status.state,
        alerts: status.alerts,
      });
      return;
    }

    if (msg?.type === "hearth_toggle_pause") {
      if (!isFromOwnPopup(sender)) {
        sendResponse({ ok: false, error: "forbidden" });
        return;
      }
      const host = String(msg.host || "").trim().toLowerCase();
      if (!host || !/^[a-z0-9.-]{1,253}$/.test(host)) {
        sendResponse({ ok: false });
        return;
      }
      const paused = await getPausedHosts();
      if (paused.has(host)) {
        paused.delete(host);
      } else {
        paused.add(host);
      }
      await ext.storage.local.set({ pausedHosts: Array.from(paused) });
      const activeTabs = await ext.tabs.query({ active: true, currentWindow: true });
      if (activeTabs[0]?.id != null) {
        setTabIconState(activeTabs[0].id, paused.has(host) ? "paused" : "protected");
      }
      sendResponse({ ok: true, paused: paused.has(host) });
      return;
    }

    if (senderUrl && (await isHostPaused(senderUrl))) {
      sendResponse({ paused: true });
      return;
    }

    switch (msg?.type) {
      case "hearth_inspect_clipboard": {
        const res = await inspectClipboard(msg.text);
        if (res?.verdict === "block" && res.alert) {
          recordTabAlert(tabId, "danger", res.alert);
        }
        sendResponse(res);
        return;
      }
      case "hearth_inspect_fake_captcha": {
        const flagged = await inspectFakeCaptcha(msg.text);
        if (flagged) {
          const alert = {
            title: "Stop — This looks like a fake \"Verify you are human\" scam",
            summary:
              "Real security checks never ask you to press Win+R, open PowerShell or Terminal, or paste a command.",
            action: "Close this tab. Do not follow the copy-and-paste instructions on this page.",
            technical_detail: "detector=fake_captcha_dom",
          };
          recordTabAlert(tabId, "danger", alert);
          sendResponse({ flagged: true, alert });
        } else {
          sendResponse({ flagged: false });
        }
        return;
      }
      case "hearth_assess_checkout": {
        const res = await assessCheckout({
          page_url: msg.pageUrl || senderUrl,
          destination_url: msg.destinationUrl,
          payload: msg.payload || "",
          card_digits: Array.isArray(msg.cardDigits) ? msg.cardDigits : [],
          recent_card_read: Boolean(msg.recentCardRead),
          crypto_used_after_card_read: Boolean(msg.cryptoUsedAfterCardRead),
        });
        if (res?.should_block && res?.assessment?.alert) {
          recordTabAlert(tabId, "danger", res.assessment.alert);
        }
        sendResponse(res);
        return;
      }
      case "hearth_assess_webrtc": {
        const res = await assessWebRtc({
          page_url: msg.pageUrl || senderUrl,
          ice_urls: Array.isArray(msg.iceUrls) ? msg.iceUrls : [],
          ice_usernames: Array.isArray(msg.iceUsernames) ? msg.iceUsernames : [],
          data_channel_payload_len: Number(msg.dataChannelPayloadLen || 0),
        });
        if (res?.should_block && res?.alert) {
          recordTabAlert(tabId, "danger", res.alert);
        }
        sendResponse(res);
        return;
      }
      case "hearth_assess_card_reader": {
        const res = await assessCardReader({
          page_url: msg.pageUrl || senderUrl,
          script_url: String(msg.scriptUrl || ""),
        });
        if (res?.suspicious && res?.alert) {
          recordTabAlert(tabId, "danger", res.alert);
        }
        sendResponse(res);
        return;
      }
      case "hearth_inspect_checkout_script": {
        const res = await inspectCheckoutScript(msg.body || "");
        if (res?.suspicious) {
          const alert = {
            title: "Caution — Unusual hidden script on this checkout page",
            summary:
              "Hearth noticed an obfuscated script reading payment inputs on this page. Your card has not been sent anywhere unexpected yet.",
            action:
              "Stay alert and consider using PayPal or Apple Pay instead of typing a card directly.",
            technical_detail: `script_rules=${(res.reasons || []).join(",")}`,
          };
          recordTabAlert(tabId, "caution", alert);
          sendResponse({ suspicious: true, alert });
        } else {
          sendResponse({ suspicious: false });
        }
        return;
      }
      case "hearth_inspect_scareware": {
        const res = await inspectScareware({
          page_url: msg.pageUrl || senderUrl,
          text: msg.text || "",
          has_fullscreen_attempt: Boolean(msg.hasFullscreenAttempt),
          has_keyboard_lock_attempt: Boolean(msg.hasKeyboardLockAttempt),
          has_audio_siren: Boolean(msg.hasAudioSiren),
        });
        if (res?.blocked && res.alert) {
          recordTabAlert(tabId, "danger", res.alert);
        }
        sendResponse(res);
        return;
      }
      case "hearth_inspect_consentfix": {
        const res = await inspectConsentFix({
          pasted_text: msg.pastedText || "",
          target_page_url: msg.pageUrl || senderUrl,
        });
        if (res?.blocked && res.alert) {
          recordTabAlert(tabId, "danger", res.alert);
        }
        sendResponse(res);
        return;
      }
      case "hearth_inspect_aitm_login": {
        const res = await inspectAitmLogin({
          page_url: msg.pageUrl || senderUrl,
          page_title: msg.pageTitle || "",
          visible_text: msg.visibleText || "",
          has_password_input: Boolean(msg.hasPasswordInput),
          has_otp_or_mfa_prompt: Boolean(msg.hasOtpOrMfaPrompt),
        });
        if (res?.blocked && res.alert) {
          recordTabAlert(tabId, "danger", res.alert);
        }
        sendResponse(res);
        return;
      }
      case "hearth_local_skimmer_block": {
        if (msg.alert) {
          recordTabAlert(tabId, "danger", msg.alert);
        }
        sendResponse({ ok: true });
        return;
      }
      default:
        sendResponse({ ignored: true });
    }
  })().catch(() => {
    sendResponse({ error: true });
  });

  return true; // Keep message channel open for async response.
});
