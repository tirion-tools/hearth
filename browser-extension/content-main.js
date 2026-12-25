// Hearth Browser Shield — MAIN World Tamper-Hardened Sentinel (`run_at: "document_start"`)
//
// Runs BEFORE any website script loads:
//   1. Captures native clipboard & network APIs before page JS can tamper with them.
//   2. Blocks ClickFix/FileFix clipboard hijacks before they touch the OS clipboard.
//   3. Enters Sensitive Form Mode only on checkout/payment pages, holding typed card digits
//      strictly in closure-private volatile RAM (never logged, never stored, wiped on pagehide),
//      and SYNCHRONOUSLY cancels third-party card exfiltration (`fetch`, `XHR`, `sendBeacon`,
//      `WebSocket`, `Image.src`, `form.submit`) before bytes leave the browser.

(() => {
  if (globalThis.__hearthMainSentinelInstalled) return;
  Object.defineProperty(globalThis, "__hearthMainSentinelInstalled", {
    value: true,
    configurable: false,
    enumerable: false,
    writable: false,
  });

  // Per-page secret channel token handed off once at document_start to content-bridge.js.
  const channelNonce = (() => {
    const buf = new Uint8Array(16);
    crypto.getRandomValues(buf);
    return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
  })();
  const REQ_EVT = `hearth:req:${channelNonce}`;
  const RES_EVT = `hearth:res:${channelNonce}`;

  // Capture native functions before page scripts execute.
  const NativeCustomEvent = globalThis.CustomEvent;
  const NativeURL = globalThis.URL;
  const NativePromise = globalThis.Promise;
  const nativeDispatch = EventTarget.prototype.dispatchEvent;
  const nativeAddListener = EventTarget.prototype.addEventListener;
  const nativeBtoa = typeof globalThis.btoa === "function" ? globalThis.btoa.bind(globalThis) : null;
  const nativeFetch = typeof globalThis.fetch === "function" ? globalThis.fetch.bind(globalThis) : null;
  const nativeSendBeacon =
    typeof navigator?.sendBeacon === "function" ? navigator.sendBeacon.bind(navigator) : null;
  const nativeXhrOpen = XMLHttpRequest.prototype.open;
  const nativeXhrSend = XMLHttpRequest.prototype.send;
  const nativeWsSend = typeof WebSocket !== "undefined" ? WebSocket.prototype.send : null;
  const NativeEventSource = typeof EventSource !== "undefined" ? EventSource : null;
  const NativeRTCPeerConnection =
    typeof RTCPeerConnection !== "undefined"
      ? RTCPeerConnection
      : typeof webkitRTCPeerConnection !== "undefined"
      ? webkitRTCPeerConnection
      : null;
  const nativeRtcDcSend =
    typeof RTCDataChannel !== "undefined" ? RTCDataChannel.prototype.send : null;
  const nativeSubtleEncrypt =
    globalThis.crypto?.subtle?.encrypt
      ? globalThis.crypto.subtle.encrypt.bind(globalThis.crypto.subtle)
      : null;
  const nativeFormSubmit = HTMLFormElement.prototype.submit;
  const nativeWriteText =
    navigator?.clipboard?.writeText ? navigator.clipboard.writeText.bind(navigator.clipboard) : null;
  const nativeWrite =
    navigator?.clipboard?.write ? navigator.clipboard.write.bind(navigator.clipboard) : null;
  const nativeExecCommand =
    typeof document.execCommand === "function" ? document.execCommand.bind(document) : null;

  // One-time handshake announcing the per-page channel to the ISOLATED content-bridge.js.
  // Supports either execution order between ISOLATED and MAIN worlds at document_start.
  let handshakeSent = false;
  function sendHandshake() {
    if (handshakeSent) return;
    handshakeSent = true;
    nativeDispatch.call(
      window,
      new NativeCustomEvent("hearth:handshake", { detail: { nonce: channelNonce } })
    );
  }
  nativeAddListener.call(window, "hearth:bridge-ready", sendHandshake, { once: true, capture: true });
  sendHandshake();

  // Request/response bridge to ISOLATED content-bridge.js (and Rust Wasm engine).
  let nextReqId = 1;
  const pending = new Map();

  nativeAddListener.call(window, RES_EVT, (ev) => {
    const d = ev?.detail;
    if (!d || typeof d.id !== "number") return;
    const resolve = pending.get(d.id);
    if (resolve) {
      pending.delete(d.id);
      resolve(d.payload);
    }
  });

  function askBridge(action, payload, timeoutMs = 400) {
    return new NativePromise((resolve) => {
      const id = nextReqId++;
      const timer = setTimeout(() => {
        pending.delete(id);
        resolve(null);
      }, timeoutMs);
      pending.set(id, (resp) => {
        clearTimeout(timer);
        resolve(resp);
      });
      nativeDispatch.call(
        window,
        new NativeCustomEvent(REQ_EVT, { detail: { id, action, payload } })
      );
    });
  }

  function notifyBridge(action, payload) {
    nativeDispatch.call(
      window,
      new NativeCustomEvent(REQ_EVT, { detail: { id: 0, action, payload } })
    );
  }

  // =========================================================================
  // Engine A: In-Browser ClickFix Clipboard Guard
  // =========================================================================
  if (nativeWriteText && navigator?.clipboard) {
    try {
      Object.defineProperty(navigator.clipboard, "writeText", {
        configurable: false,
        writable: false,
        value: async function hearthWriteText(text) {
          const str = String(text ?? "");
          if (str.length >= 12) {
            const verdict = await askBridge("inspect_clipboard", { text: str }, 500);
            if (verdict && verdict.verdict === "block") {
              // Quietly cancel malicious clipboard write; banner is already shown by bridge.
              return undefined;
            }
          }
          return nativeWriteText(str);
        },
      });
    } catch {
      // Fallback if browser freezes navigator.clipboard descriptor.
    }
  }

  if (nativeWrite && navigator?.clipboard) {
    try {
      Object.defineProperty(navigator.clipboard, "write", {
        configurable: false,
        writable: false,
        value: async function hearthClipboardWrite(items) {
          if (Array.isArray(items)) {
            for (const item of items) {
              const types = Array.isArray(item?.types) ? item.types : [];
              for (const t of types) {
                if (t === "text/plain" || t === "text/html") {
                  try {
                    const blob = await item.getType(t);
                    const str = await blob.text();
                    if (str.length >= 12) {
                      const verdict = await askBridge("inspect_clipboard", { text: str }, 500);
                      if (verdict && verdict.verdict === "block") {
                        return undefined;
                      }
                    }
                  } catch {
                    // ignore unreadable ClipboardItem blob
                  }
                }
              }
            }
          }
          return nativeWrite(items);
        },
      });
    } catch {
      // Fallback if browser freezes navigator.clipboard descriptor.
    }
  }

  // Intercept `copy` event `clipboardData.setData` (classic ClickFix fallback when Clipboard API is blocked).
  nativeAddListener.call(
    document,
    "copy",
    (ev) => {
      const cd = ev?.clipboardData;
      if (!cd || typeof cd.setData !== "function") return;
      const origSetData = cd.setData.bind(cd);
      cd.setData = function hearthSetData(format, data) {
        const str = String(data ?? "");
        if (str.length >= 12 && quickLooksLikeClickFix(str)) {
          notifyBridge("inspect_clipboard", { text: str });
          return origSetData(format, "");
        }
        return origSetData(format, data);
      };
    },
    true
  );

  // Fast synchronous heuristic ONLY for synchronous `copy` event `setData` interception;
  // full Rust Wasm engine always runs on `navigator.clipboard.writeText` and confirms alerts.
  function quickLooksLikeClickFix(raw) {
    const lower = raw.replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g, "")
      .replace(/([a-zA-Z])[`^]([a-zA-Z])/g, "$1$2")
      .toLowerCase();
    if (/(powershell|pwsh|mshta|msiexec|certutil|bitsadmin|regsvr32|rundll32)/.test(lower) &&
        /(https?:\/\/|\b\d{1,3}(?:\.\d{1,3}){3}\b|-enc|-encodedcommand|iwr\s|irm\s|downloadstring|iex)/.test(lower)) {
      return true;
    }
    if (/(curl|wget)\s+.*\|\s*(sudo\s+)?(\/bin\/)?(sh|bash|zsh|osascript)/.test(lower)) {
      return true;
    }
    return false;
  }

  // =========================================================================
  // Engine B: Behavioral Checkout Credit Card Skimmer Guard (Magecart)
  // =========================================================================
  // Closure-private volatile RAM store of Luhn-valid card digits entered on this page.
  // NEVER persisted, NEVER logged, wiped immediately on pagehide/beforeunload.
  const activeCards = new Set();
  const ccInputs = new WeakSet();
  const alertedCardReaders = new Set();
  let sensitiveFormMode = false;
  let lastCardReadMs = 0;
  let lastCryptoAfterCardMs = 0;

  // Detect `RTCGnaw`-style blockchain smart-contract RPCs on checkout pages synchronously.
  function isBlockchainRpcSync(destUrlStr, payloadStr) {
    const pLower = String(payloadStr || "").toLowerCase();
    if (
      pLower.includes('"eth_call"') ||
      pLower.includes('"eth_getstorageat"') ||
      pLower.includes('"eth_getcode"')
    ) {
      return true;
    }
    try {
      const h = new NativeURL(destUrlStr, location.href).hostname.toLowerCase();
      return /(bsc-dataseed|binance\.org|sepolia|polygon-rpc|infura\.io|alchemy\.com|ankr\.com|llamarpc\.com|publicnode\.com|cloudflare-eth\.com|quicknode\.pro|drpc\.org|flashbots\.net)/.test(
        h
      );
    } catch {
      return false;
    }
  }

  function extractExternalCallerFromStack(stackStr) {
    if (!stackStr) return null;
    const matches = stackStr.match(/https?:\/\/[^\s)\]:]+/g);
    if (!matches) return null;
    for (const raw of matches) {
      const clean = raw.replace(/:\d+:\d+$/, "");
      if (!isAllowedDestinationSync(clean)) {
        return clean;
      }
    }
    return null;
  }

  // Wrap `HTMLInputElement.prototype.value` getter to detect untrusted third-party scripts
  // (`jsDelivr`, chat/accessibility widgets, `CompatSkim`/`Payhijack`/`ChatSDK`) reading
  // credit card numbers BEFORE they encrypt or exfiltrate them!
  const inputValueDesc = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value");
  if (inputValueDesc && inputValueDesc.get && inputValueDesc.set) {
    try {
      Object.defineProperty(HTMLInputElement.prototype, "value", {
        configurable: true,
        enumerable: inputValueDesc.enumerable,
        get() {
          const val = inputValueDesc.get.call(this);
          if (sensitiveFormMode && ccInputs.has(this) && activeCards.size > 0) {
            lastCardReadMs = Date.now();
            const caller = extractExternalCallerFromStack(new Error().stack || "");
            if (caller && !alertedCardReaders.has(caller)) {
              alertedCardReaders.add(caller);
              notifyBridge("card_reader_detected", {
                pageUrl: location.href,
                scriptUrl: caller,
              });
            }
          }
          return val;
        },
        set(v) {
          return inputValueDesc.set.call(this, v);
        },
      });
    } catch {
      // ignore if frozen
    }
  }

  // Correlate `crypto.subtle.encrypt` invoked right after reading a card input (`CompatSkim`/`Payhijack`).
  if (nativeSubtleEncrypt && globalThis.crypto?.subtle) {
    try {
      globalThis.crypto.subtle.encrypt = function hearthSubtleEncrypt(...args) {
        if (sensitiveFormMode && Date.now() - lastCardReadMs <= 3000) {
          lastCryptoAfterCardMs = Date.now();
        }
        return nativeSubtleEncrypt(...args);
      };
    } catch {
      // ignore
    }
  }

  // Curated synchronous payment-processor allowlist (mirrors crates/hearth-intel/src/reputation.rs).
  const PAYMENT_PROCESSORS = new Set([
    "stripe.com", "stripe.network", "adyen.com", "adyenpayments.com",
    "braintreegateway.com", "braintree-api.com", "paypal.com", "paypalobjects.com",
    "venmo.com", "squareup.com", "squarecdn.com", "klarna.com", "klarnacdn.net",
    "shopify.com", "shopifycs.com", "shop.app", "checkout.com", "worldpay.com",
    "authorize.net", "cybersource.com", "apple.com", "google.com", "affirm.com",
    "afterpay.com", "clearpay.co.uk", "sezzle.com", "zip.co", "razorpay.com",
    "mollie.com", "recurly.com", "chargebee.com", "bolt.com", "paddle.com",
    "fastspring.com", "globalpayments.com", "elavon.com", "fiserv.com",
    "cardconnect.com", "moneris.com", "bambora.com", "nuvei.com", "payu.com",
    "mercadopago.com", "trustly.com", "gocardless.com", "cardinalcommerce.com",
    "accertify.net", "forter.com", "signifyd.com", "riskified.com",
    "amazon.com", "amazonpay.com",
  ]);

  function luhnValid(raw) {
    const digits = String(raw || "").replace(/\D/g, "");
    if (digits.length < 13 || digits.length > 19) return false;
    if (/^(\d)\1+$/.test(digits)) return false;
    let sum = 0;
    let dbl = false;
    for (let i = digits.length - 1; i >= 0; i--) {
      let d = digits.charCodeAt(i) - 48;
      if (dbl) {
        d *= 2;
        if (d > 9) d -= 9;
      }
      sum += d;
      dbl = !dbl;
    }
    return sum % 10 === 0;
  }

  function naiveRegistrable(host) {
    const h = String(host || "").toLowerCase().replace(/\.$/, "");
    const parts = h.split(".");
    if (parts.length <= 2) return h;
    // Handle common two-level public suffixes synchronously before Wasm confirms with full PSL.
    const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
    const multiTlds = new Set(["co.uk", "org.uk", "com.au", "co.nz", "co.jp", "com.br", "co.in"]);
    if (multiTlds.has(lastTwo) && parts.length >= 3) {
      return `${parts[parts.length - 3]}.${lastTwo}`;
    }
    return lastTwo;
  }

  function isAllowedDestinationSync(destUrlStr) {
    try {
      const pageUrl = new NativeURL(location.href);
      const destUrl = new NativeURL(destUrlStr, location.href);
      if (destUrl.protocol !== "http:" && destUrl.protocol !== "https:" && destUrl.protocol !== "ws:" && destUrl.protocol !== "wss:") {
        return true;
      }
      const pageReg = naiveRegistrable(pageUrl.hostname);
      const destReg = naiveRegistrable(destUrl.hostname);
      if (destReg === pageReg) return true;
      if (PAYMENT_PROCESSORS.has(destReg)) return true;
      return false;
    } catch {
      return false;
    }
  }

  function payloadLeaksCardSync(payloadText) {
    if (activeCards.size === 0 || !payloadText) return false;
    const bounded = payloadText.length > 262144 ? payloadText.slice(0, 262144) : payloadText;
    const compact = bounded.replace(/\D/g, "");
    const lower = bounded.toLowerCase();

    for (const card of activeCards) {
      if (bounded.includes(card) || compact.includes(card)) return true;
      const rev = card.split("").reverse().join("");
      if (bounded.includes(rev) || compact.includes(rev)) return true;
      if (nativeBtoa) {
        const b64 = nativeBtoa(card).replace(/=+$/, "");
        if (bounded.includes(b64)) return true;
      }
      let hex = "";
      for (let i = 0; i < card.length; i++) {
        hex += card.charCodeAt(i).toString(16).padStart(2, "0");
      }
      if (lower.includes(hex)) return true;
    }
    return false;
  }

  function serializeBody(body) {
    if (body == null) return "";
    if (typeof body === "string") return body;
    if (body instanceof URLSearchParams) return body.toString();
    if (body instanceof FormData) {
      const parts = [];
      for (const [k, v] of body.entries()) {
        if (typeof v === "string") parts.push(`${k}=${v}`);
      }
      return parts.join("&");
    }
    if (body instanceof ArrayBuffer || ArrayBuffer.isView(body)) {
      try {
        return new TextDecoder().decode(body);
      } catch {
        return "";
      }
    }
    return "";
  }

  function reportBlockedSkimmer(destUrlStr, payloadSample) {
    let destHost = destUrlStr;
    let pageReg = location.hostname;
    try {
      destHost = new NativeURL(destUrlStr, location.href).hostname;
      pageReg = naiveRegistrable(location.hostname);
    } catch {
      // ignore
    }
    notifyBridge("skimmer_blocked_sync", {
      pageUrl: location.href,
      destinationUrl: destUrlStr,
      payload: payloadSample.slice(0, 1024),
      cardDigits: Array.from(activeCards),
      fallbackAlert: {
        title: "Blocked a possible credit card skimmer on this page",
        summary: `An unrecognized script tried to send your card details to ${destHost}, which doesn't belong to ${pageReg}.`,
        action:
          "Do not complete checkout here. Consider using PayPal/Apple Pay or calling the store.",
        technical_detail: `page=${pageReg} dest_host=${destHost}`,
      },
    });
  }

  // Activate Sensitive Form Mode when user types a Luhn-valid card number into an input.
  nativeAddListener.call(
    document,
    "input",
    (ev) => {
      const el = ev?.target;
      if (!el || (el.tagName !== "INPUT" && el.tagName !== "TEXTAREA")) return;
      const ac = String(el.getAttribute?.("autocomplete") || "").toLowerCase();
      const nameId = `${el.name || ""} ${el.id || ""}`.toLowerCase();
      if (ac.includes("cc-") || /(card|ccnum|cvv|cvc)/.test(nameId)) {
        sensitiveFormMode = true;
        if (el.tagName === "INPUT") ccInputs.add(el);
      }
      const val = String(inputValueDesc?.get && el.tagName === "INPUT" ? inputValueDesc.get.call(el) : el.value || "");
      const digits = val.replace(/\D/g, "");
      if (digits.length >= 13 && digits.length <= 19 && luhnValid(digits)) {
        sensitiveFormMode = true;
        if (el.tagName === "INPUT") ccInputs.add(el);
        activeCards.add(digits);
        notifyBridge("sensitive_form_active", { pageUrl: location.href });
      }
    },
    true
  );

  // Wipe volatile card memory immediately when leaving the page.
  nativeAddListener.call(window, "pagehide", () => {
    activeCards.clear();
    alertedCardReaders.clear();
    sensitiveFormMode = false;
    lastCardReadMs = 0;
    lastCryptoAfterCardMs = 0;
  });

  // 1. Wrap `window.fetch`
  if (nativeFetch) {
    globalThis.fetch = async function hearthFetch(input, init) {
      const urlStr = typeof input === "string" ? input : input?.url || "";
      if (sensitiveFormMode && urlStr && !isAllowedDestinationSync(urlStr)) {
        let bodyStr = serializeBody(init?.body);
        if (!bodyStr && typeof Request !== "undefined" && input instanceof Request) {
          try {
            bodyStr = await input.clone().text();
          } catch {
            // ignore opaque/unreadable request body
          }
        }
        const combined = `${urlStr}\n${bodyStr}`;
        // Block `RTCGnaw`-style blockchain smart-contract RPCs immediately on checkout pages
        if (isBlockchainRpcSync(urlStr, bodyStr)) {
          notifyBridge("assess_checkout_notify", {
            pageUrl: location.href,
            destinationUrl: new NativeURL(urlStr, location.href).href,
            payload: combined.slice(0, 8192),
            cardDigits: [],
            recentCardRead: true,
            cryptoUsedAfterCardRead: false,
          });
          throw new TypeError("Blocked by Hearth Browser Shield (blockchain skimmer RPC)");
        }
        if (activeCards.size > 0 && payloadLeaksCardSync(combined)) {
          reportBlockedSkimmer(urlStr, combined);
          throw new TypeError("Blocked by Hearth Browser Shield");
        }
        const now = Date.now();
        const recentCardRead = now - lastCardReadMs <= 3000;
        const cryptoUsedAfterCardRead = now - lastCryptoAfterCardMs <= 3000;
        if (activeCards.size > 0 || recentCardRead) {
          const wasmVerdict = await askBridge(
            "assess_checkout",
            {
              pageUrl: location.href,
              destinationUrl: new NativeURL(urlStr, location.href).href,
              payload: combined.slice(0, 65536),
              cardDigits: Array.from(activeCards),
              recentCardRead,
              cryptoUsedAfterCardRead,
            },
            350
          );
          if (wasmVerdict && wasmVerdict.should_block) {
            throw new TypeError("Blocked by Hearth Browser Shield");
          }
        }
      }
      return nativeFetch(input, init);
    };
  }

  // 2. Wrap `XMLHttpRequest.prototype.open` + `send`
  const xhrMeta = new WeakMap();
  XMLHttpRequest.prototype.open = function hearthXhrOpen(method, url, ...rest) {
    xhrMeta.set(this, String(url || ""));
    return nativeXhrOpen.call(this, method, url, ...rest);
  };
  XMLHttpRequest.prototype.send = function hearthXhrSend(body) {
    const urlStr = xhrMeta.get(this) || "";
    if (sensitiveFormMode && activeCards.size > 0 && urlStr && !isAllowedDestinationSync(urlStr)) {
      const combined = `${urlStr}\n${serializeBody(body)}`;
      if (payloadLeaksCardSync(combined)) {
        reportBlockedSkimmer(urlStr, combined);
        return;
      }
    }
    return nativeXhrSend.call(this, body);
  };

  // 3. Wrap `navigator.sendBeacon`
  if (nativeSendBeacon) {
    navigator.sendBeacon = function hearthSendBeacon(url, data) {
      const urlStr = String(url || "");
      if (sensitiveFormMode && activeCards.size > 0 && urlStr && !isAllowedDestinationSync(urlStr)) {
        const combined = `${urlStr}\n${serializeBody(data)}`;
        if (payloadLeaksCardSync(combined)) {
          reportBlockedSkimmer(urlStr, combined);
          return false;
        }
      }
      return nativeSendBeacon(url, data);
    };
  }

  // 4. Wrap `WebSocket.prototype.send`
  if (nativeWsSend) {
    WebSocket.prototype.send = function hearthWsSend(data) {
      const urlStr = this?.url || "";
      if (sensitiveFormMode && activeCards.size > 0 && urlStr && !isAllowedDestinationSync(urlStr)) {
        const combined = `${urlStr}\n${serializeBody(data)}`;
        if (payloadLeaksCardSync(combined)) {
          reportBlockedSkimmer(urlStr, combined);
          return;
        }
      }
      return nativeWsSend.call(this, data);
    };
  }

  // 5. Wrap `HTMLFormElement.prototype.submit` (catches hidden injected form exfil)
  HTMLFormElement.prototype.submit = function hearthFormSubmit() {
    const action = this.getAttribute("action") || location.href;
    if (sensitiveFormMode && activeCards.size > 0 && !isAllowedDestinationSync(action)) {
      const fd = serializeBody(new FormData(this));
      if (payloadLeaksCardSync(`${action}\n${fd}`)) {
        reportBlockedSkimmer(action, fd);
        return;
      }
    }
    return nativeFormSubmit.call(this);
  };

  // 6. Wrap `Image.prototype.src` setter (catches `new Image().src = "https://skimmer/?c=..."`)
  const imgSrcDesc = Object.getOwnPropertyDescriptor(HTMLImageElement.prototype, "src");
  if (imgSrcDesc && imgSrcDesc.set) {
    Object.defineProperty(HTMLImageElement.prototype, "src", {
      configurable: true,
      enumerable: imgSrcDesc.enumerable,
      get: imgSrcDesc.get,
      set(val) {
        const urlStr = String(val || "");
        if (sensitiveFormMode && activeCards.size > 0 && urlStr && !isAllowedDestinationSync(urlStr)) {
          if (payloadLeaksCardSync(urlStr)) {
            reportBlockedSkimmer(urlStr, urlStr);
            return;
          }
        }
        return imgSrcDesc.set.call(this, val);
      },
    });
  }

  // 7. Wrap `RTCPeerConnection` & `RTCDataChannel.prototype.send` (`KghRtc` / `QuickFetch` / `RTCGnaw` WebRTC skimmers!)
  // Legitimate credit-card checkouts never open peer-to-peer WebRTC channels while card fields are active.
  if (NativeRTCPeerConnection) {
    const WrappedRTC = function hearthRTCPeerConnection(config, constraints) {
      if (sensitiveFormMode) {
        const iceUrls = [];
        const iceUsernames = [];
        const servers = Array.isArray(config?.iceServers) ? config.iceServers : [];
        for (const s of servers) {
          if (typeof s?.urls === "string") iceUrls.push(s.urls);
          else if (Array.isArray(s?.urls)) iceUrls.push(...s.urls.map(String));
          if (typeof s?.username === "string" && s.username.length > 0) {
            iceUsernames.push(s.username);
          }
        }
        notifyBridge("webrtc_blocked_sync", {
          pageUrl: location.href,
          iceUrls,
          iceUsernames,
          dataChannelPayloadLen: 0,
        });
        throw new DOMException(
          "WebRTC blocked on payment checkout by Hearth Browser Shield",
          "SecurityError"
        );
      }
      return new NativeRTCPeerConnection(config, constraints);
    };
    WrappedRTC.prototype = NativeRTCPeerConnection.prototype;
    try {
      Object.defineProperty(globalThis, "RTCPeerConnection", {
        value: WrappedRTC,
        configurable: false,
        writable: false,
      });
      if ("webkitRTCPeerConnection" in globalThis) {
        Object.defineProperty(globalThis, "webkitRTCPeerConnection", {
          value: WrappedRTC,
          configurable: false,
          writable: false,
        });
      }
    } catch {
      // fallback if non-configurable
    }
  }

  if (nativeRtcDcSend && typeof RTCDataChannel !== "undefined") {
    RTCDataChannel.prototype.send = function hearthRtcDataChannelSend(data) {
      if (sensitiveFormMode) {
        const body = serializeBody(data);
        notifyBridge("webrtc_blocked_sync", {
          pageUrl: location.href,
          iceUrls: [],
          iceUsernames: [],
          dataChannelPayloadLen: body.length,
        });
        throw new DOMException(
          "RTCDataChannel exfiltration blocked on payment checkout by Hearth Browser Shield",
          "SecurityError"
        );
      }
      return nativeRtcDcSend.call(this, data);
    };
  }

  // 8. Wrap `EventSource` (SSE exfiltration sink on checkout pages)
  if (NativeEventSource) {
    const WrappedES = function hearthEventSource(url, opts) {
      const urlStr = String(url || "");
      if (sensitiveFormMode && activeCards.size > 0 && urlStr && !isAllowedDestinationSync(urlStr)) {
        if (payloadLeaksCardSync(urlStr)) {
          reportBlockedSkimmer(urlStr, urlStr);
          throw new TypeError("Blocked by Hearth Browser Shield");
        }
      }
      return new NativeEventSource(url, opts);
    };
    WrappedES.prototype = NativeEventSource.prototype;
    globalThis.EventSource = WrappedES;
  }

  // =========================================================================
  // Engine C: Scareware / "Browlock" Tech-Support Scam Killer
  // =========================================================================
  let sawFullscreenAttempt = false;
  let sawKeyboardLockAttempt = false;
  let sawAudioSiren = false;
  let scarewareTriggered = false;

  function looksLikeScarewarePageSync() {
    const text = (document.body?.innerText || "").slice(0, 12000).toLowerCase();
    if (!text) return false;
    const hasBrand =
      /(windows defender|microsoft defender|microsoft support|apple security|apple support|windows security alert|mcafee security alert|norton security alert|geek squad)/.test(
        text
      );
    const hasPanic =
      /(trojan spyware|computer has been blocked|pc has been blocked|pc is infected|computer is infected|do not restart|do not shut down|error code:\s*0x|call support immediately|access to this pc has been blocked)/.test(
        text
      );
    return hasBrand && hasPanic;
  }

  function disarmScarewareTrap() {
    if (scarewareTriggered) return;
    scarewareTriggered = true;
    try {
      if (document.fullscreenElement && typeof document.exitFullscreen === "function") {
        document.exitFullscreen().catch(() => {});
      }
    } catch {
      // ignore
    }
    try {
      globalThis.speechSynthesis?.cancel?.();
    } catch {
      // ignore
    }
    try {
      for (const el of document.querySelectorAll("audio, video")) {
        el.muted = true;
        el.pause?.();
      }
    } catch {
      // ignore
    }
    notifyBridge("scareware_trap_detected", {
      pageUrl: location.href,
      text: (document.body?.innerText || "").slice(0, 12000),
      hasFullscreenAttempt: sawFullscreenAttempt,
      hasKeyboardLockAttempt: sawKeyboardLockAttempt,
      hasAudioSiren: sawAudioSiren,
    });
  }

  const nativeReqFullscreen =
    Element.prototype.requestFullscreen || Element.prototype.webkitRequestFullscreen;
  if (typeof nativeReqFullscreen === "function") {
    const wrappedFs = function hearthRequestFullscreen(...args) {
      sawFullscreenAttempt = true;
      if (looksLikeScarewarePageSync()) {
        disarmScarewareTrap();
        return NativePromise.reject(
          new DOMException("Fullscreen blocked on scareware page by Tirion Hearth", "NotAllowedError")
        );
      }
      return nativeReqFullscreen.apply(this, args);
    };
    try {
      Element.prototype.requestFullscreen = wrappedFs;
      if ("webkitRequestFullscreen" in Element.prototype) {
        Element.prototype.webkitRequestFullscreen = wrappedFs;
      }
    } catch {
      // ignore
    }
  }

  if (navigator?.keyboard && typeof navigator.keyboard.lock === "function") {
    const nativeKbLock = navigator.keyboard.lock.bind(navigator.keyboard);
    try {
      navigator.keyboard.lock = function hearthKeyboardLock(...args) {
        sawKeyboardLockAttempt = true;
        if (looksLikeScarewarePageSync()) {
          disarmScarewareTrap();
          return NativePromise.reject(
            new DOMException("Keyboard lock blocked on scareware page by Tirion Hearth", "NotAllowedError")
          );
        }
        return nativeKbLock(...args);
      };
    } catch {
      // ignore
    }
  }

  if (globalThis.speechSynthesis && typeof globalThis.speechSynthesis.speak === "function") {
    const nativeSpeak = globalThis.speechSynthesis.speak.bind(globalThis.speechSynthesis);
    try {
      globalThis.speechSynthesis.speak = function hearthSpeechSpeak(utterance) {
        const spoken = String(utterance?.text || "").toLowerCase();
        if (
          /(virus|trojan|defender|call support|microsoft|apple security|do not restart|infected)/.test(
            spoken
          ) &&
          looksLikeScarewarePageSync()
        ) {
          sawAudioSiren = true;
          disarmScarewareTrap();
          return;
        }
        return nativeSpeak(utterance);
      };
    } catch {
      // ignore
    }
  }

  // =========================================================================
  // Engine D: ConsentFix (OAuth Authorization-Code Paste-Back) Blocker
  // =========================================================================
  function looksLikeConsentFixPasteSync(text) {
    const s = String(text || "").trim();
    if (s.length < 24 || s.length > 8192) return false;
    const h = location.hostname.toLowerCase();
    if (
      h === "localhost" ||
      h === "127.0.0.1" ||
      h === "::1" ||
      h === "login.microsoftonline.com" ||
      h === "accounts.google.com" ||
      h === "github.com"
    ) {
      return false;
    }
    const lower = s.toLowerCase();
    const isOauthRedirect =
      (lower.startsWith("http://localhost") ||
        lower.startsWith("https://localhost") ||
        lower.startsWith("http://127.0.0.1") ||
        lower.startsWith("https://login.microsoftonline.com/common/oauth2/nativeclient") ||
        lower.startsWith("ms-appx-web://")) &&
      (lower.includes("?code=") || lower.includes("&code="));
    const isRawEntraCode = s.startsWith("0.A") && s.length >= 120 && /^[A-Za-z0-9._-]+$/.test(s);
    const isRawGoogleCode = s.startsWith("4/0A") && s.length >= 48 && /^[A-Za-z0-9/_-]+$/.test(s);
    return isOauthRedirect || isRawEntraCode || isRawGoogleCode;
  }

  nativeAddListener.call(
    document,
    "paste",
    (ev) => {
      const pasted = ev?.clipboardData?.getData?.("text/plain") || "";
      if (pasted && looksLikeConsentFixPasteSync(pasted)) {
        ev.preventDefault();
        ev.stopImmediatePropagation();
        notifyBridge("consentfix_paste_blocked", {
          pageUrl: location.href,
          pastedText: pasted,
        });
      }
    },
    true
  );

  // Keep reference to nativeExecCommand alive for future hardening hooks.
  void nativeExecCommand;
})();
