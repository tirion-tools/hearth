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
  function maskFn(fn, nativeName) {
    try {
      Object.defineProperty(fn, "name", { value: nativeName, configurable: true });
    } catch {
      // ignore
    }
    return fn;
  }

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
  const NativeWebTransport = typeof WebTransport !== "undefined" ? WebTransport : null;
  const NativeWorker = typeof Worker !== "undefined" ? Worker : null;
  const NativeSharedWorker = typeof SharedWorker !== "undefined" ? SharedWorker : null;
  const nativeWorkerPostMessage =
    typeof Worker !== "undefined" && Worker.prototype?.postMessage
      ? Worker.prototype.postMessage
      : null;
  const NativeFontFace = typeof FontFace !== "undefined" ? FontFace : null;
  const NativeFormData = typeof FormData !== "undefined" ? FormData : null;
  const nativeSetAttribute = Element.prototype.setAttribute;
  const nativeStorageSetItem =
    typeof Storage !== "undefined" && Storage.prototype?.setItem
      ? Storage.prototype.setItem
      : null;
  const nativeSwRegister =
    navigator?.serviceWorker && typeof navigator.serviceWorker.register === "function"
      ? navigator.serviceWorker.register.bind(navigator.serviceWorker)
      : null;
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
  const nativeFormRequestSubmit =
    typeof HTMLFormElement.prototype.requestSubmit === "function"
      ? HTMLFormElement.prototype.requestSubmit
      : null;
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
        value: maskFn(async function writeText(text) {
          const str = String(text ?? "");
          if (str.length >= 12) {
            const verdict = await askBridge("inspect_clipboard", { text: str }, 500);
            if (verdict && verdict.verdict === "block") {
              // Quietly cancel malicious clipboard write; banner is already shown by bridge.
              return undefined;
            }
          }
          return nativeWriteText(str);
        }, "writeText"),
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
        value: maskFn(async function write(items) {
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
        }, "write"),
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
      cd.setData = maskFn(function setData(format, data) {
        const str = String(data ?? "");
        if (str.length >= 12 && quickLooksLikeClickFix(str)) {
          notifyBridge("inspect_clipboard", { text: str });
          return origSetData(format, "");
        }
        return origSetData(format, data);
      }, "setData");
    },
    true
  );

  // Fast synchronous heuristic ONLY for synchronous `copy` event `setData` interception;
  // full Rust Wasm engine always runs on `navigator.clipboard.writeText` and confirms alerts.
  function quickLooksLikeClickFix(raw) {
    const bounded = String(raw || "").slice(0, 8192);
    const lower = bounded.replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g, "")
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
      globalThis.crypto.subtle.encrypt = maskFn(function encrypt(...args) {
        if (sensitiveFormMode && Date.now() - lastCardReadMs <= 3000) {
          lastCryptoAfterCardMs = Date.now();
        }
        return nativeSubtleEncrypt(...args);
      }, "encrypt");
    } catch {
      // ignore
    }
  }

  // Curated synchronous payment-processor, e-commerce platform, & 3DS2 allowlist
  // (mirrors crates/hearth-intel/src/reputation.rs so Stripe, Shopify, Etsy, Adyen, PayPal, etc. never break).
  const PAYMENT_PROCESSORS = new Set([
    "stripe.com", "stripe.network", "stripecdn.com",
    "adyen.com", "adyenpayments.com",
    "braintreegateway.com", "braintree-api.com",
    "paypal.com", "paypalobjects.com", "venmo.com",
    "squareup.com", "squarecdn.com",
    "klarna.com", "klarnacdn.net",
    "checkout.com", "worldpay.com", "authorize.net", "cybersource.com",
    "apple.com", "google.com", "gstatic.com",
    "affirm.com", "afterpay.com", "clearpay.co.uk", "sezzle.com", "zip.co",
    "razorpay.com", "mollie.com", "recurly.com", "chargebee.com", "bolt.com",
    "paddle.com", "fastspring.com", "globalpayments.com", "elavon.com",
    "fiserv.com", "cardconnect.com", "moneris.com", "bambora.com", "nuvei.com",
    "payu.com", "mercadopago.com", "trustly.com", "gocardless.com",
    "amazon.com", "amazonpay.com", "payments-amazon.com",
    "spreedly.com", "verygoodvault.com", "basistheory.com", "zuora.com",
    "bluesnap.com", "paystack.com", "flutterwave.com", "wepay.com",
    "2checkout.com", "verifone.com", "chasepaymentech.com", "firstdata.com",
    "vantiv.com", "heartlandpaymentsystems.com", "nmi.com", "eway.com.au", "windcave.com",
    // Major PCI e-commerce & hosted checkout platforms
    "shopify.com", "shopifycs.com", "shopifycdn.com", "myshopify.com", "shop.app",
    "etsy.com", "etsystatic.com",
    "bigcommerce.com", "mybigcommerce.com",
    "woocommerce.com", "wix.com", "wixstatic.com",
    "squarespace.com", "sqspcdn.com", "ebay.com", "ebaystatic.com",
    "gumroad.com", "lemonsqueezy.com",
    // 3-D Secure (3DS2) & PCI fraud screening
    "cardinalcommerce.com", "accertify.net", "forter.com", "signifyd.com",
    "riskified.com", "sift.com", "siftscience.com", "kount.com", "kount.net",
    "online-metrix.net", "arkoselabs.com", "arcot.com", "modirum.com", "netcetera.com",
  ]);

  function isCurrentPageTrustedPaymentOrigin() {
    try {
      return PAYMENT_PROCESSORS.has(naiveRegistrable(location.hostname));
    } catch {
      return false;
    }
  }

  // Fast synchronous high-entropy post-card ciphertext check so XHR, sendBeacon, WebSocket,
  // storage, and Worker sinks catch encrypted skimmers (`CompatSkim`/`Payhijack`) synchronously.
  function looksLikePostCardCiphertextSync(payloadText) {
    if (!sensitiveFormMode || !payloadText) return false;
    const now = Date.now();
    if (now - lastCryptoAfterCardMs > 3000) return false;
    const str = String(payloadText);
    const matches = str.match(/[A-Za-z0-9+/_=-]{48,}/g);
    if (!matches) return false;
    for (const tok of matches) {
      if (tok.startsWith("eyJ")) continue; // ordinary JWT header
      const freq = new Map();
      const sample = tok.slice(0, 256);
      for (let i = 0; i < sample.length; i++) {
        const ch = sample[i];
        freq.set(ch, (freq.get(ch) || 0) + 1);
      }
      let ent = 0;
      for (const c of freq.values()) {
        const p = c / sample.length;
        ent -= p * Math.log2(p);
      }
      if (ent >= 4.2) return true;
    }
    return false;
  }

  // Detect DNS-label subdomain exfiltration (`<24+ hex/base32 chars>.evil.example`) on checkouts.
  function looksLikeDnsSubdomainExfil(destUrlStr) {
    if (!sensitiveFormMode || !destUrlStr || isAllowedDestinationSync(destUrlStr)) return false;
    try {
      const host = new NativeURL(destUrlStr, location.href).hostname.toLowerCase();
      const labels = host.split(".");
      if (labels.length < 3) return false;
      for (let i = 0; i < labels.length - 2; i++) {
        const lbl = labels[i];
        if (lbl.length >= 24 && (/^[0-9a-f]+$/.test(lbl) || /^[a-z2-7]+$/.test(lbl))) {
          return true;
        }
      }
    } catch {
      // ignore
    }
    return false;
  }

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
  function makeHardenedFetch(targetNativeFetch) {
    return maskFn(async function fetch(input, init) {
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
          throw new TypeError("Failed to fetch");
        }
        if (activeCards.size > 0 && payloadLeaksCardSync(combined)) {
          reportBlockedSkimmer(urlStr, combined);
          throw new TypeError("Failed to fetch");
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
            throw new TypeError("Failed to fetch");
          }
        }
      }
      return targetNativeFetch(input, init);
    }, "fetch");
  }
  if (nativeFetch) {
    globalThis.fetch = makeHardenedFetch(nativeFetch);
  }

  // 2. Wrap `XMLHttpRequest.prototype.open` + `send`
  const xhrMeta = new WeakMap();
  function hardenXhrProto(XhrCtor) {
    if (!XhrCtor?.prototype?.open || !XhrCtor?.prototype?.send) return;
    const origOpen = XhrCtor.prototype.open;
    const origSend = XhrCtor.prototype.send;
    XhrCtor.prototype.open = maskFn(function open(method, url, ...rest) {
      xhrMeta.set(this, String(url || ""));
      return origOpen.call(this, method, url, ...rest);
    }, "open");
    XhrCtor.prototype.send = maskFn(function send(body) {
      const urlStr = xhrMeta.get(this) || "";
      if (sensitiveFormMode && urlStr && !isAllowedDestinationSync(urlStr)) {
        const bodyStr = serializeBody(body);
        const combined = `${urlStr}\n${bodyStr}`;
        if (isBlockchainRpcSync(urlStr, bodyStr)) {
          reportBlockedSkimmer(urlStr, combined);
          return;
        }
        if ((activeCards.size > 0 && payloadLeaksCardSync(combined)) || looksLikePostCardCiphertextSync(combined)) {
          reportBlockedSkimmer(urlStr, combined);
          return;
        }
      }
      return origSend.call(this, body);
    }, "send");
  }
  void nativeXhrOpen;
  void nativeXhrSend;
  hardenXhrProto(XMLHttpRequest);

  // 3. Wrap `navigator.sendBeacon` (locked non-configurably where allowed)
  function makeHardenedSendBeacon(targetNativeBeacon) {
    return maskFn(function sendBeacon(url, data) {
      const urlStr = String(url || "");
      if (sensitiveFormMode && urlStr && !isAllowedDestinationSync(urlStr)) {
        const combined = `${urlStr}\n${serializeBody(data)}`;
        if ((activeCards.size > 0 && payloadLeaksCardSync(combined)) || looksLikePostCardCiphertextSync(combined)) {
          reportBlockedSkimmer(urlStr, combined);
          return false;
        }
      }
      return targetNativeBeacon(url, data);
    }, "sendBeacon");
  }
  if (nativeSendBeacon) {
    const wrappedBeacon = makeHardenedSendBeacon(nativeSendBeacon);
    try {
      Object.defineProperty(navigator, "sendBeacon", {
        value: wrappedBeacon,
        configurable: false,
        writable: false,
      });
    } catch {
      navigator.sendBeacon = wrappedBeacon;
    }
  }

  // 4. Wrap `WebSocket.prototype.send`
  function hardenWebSocketProto(WsCtor) {
    if (!WsCtor?.prototype?.send) return;
    const origWsSend = WsCtor.prototype.send;
    WsCtor.prototype.send = maskFn(function send(data) {
      const urlStr = this?.url || "";
      if (sensitiveFormMode && urlStr && !isAllowedDestinationSync(urlStr)) {
        const combined = `${urlStr}\n${serializeBody(data)}`;
        if ((activeCards.size > 0 && payloadLeaksCardSync(combined)) || looksLikePostCardCiphertextSync(combined)) {
          reportBlockedSkimmer(urlStr, combined);
          return;
        }
      }
      return origWsSend.call(this, data);
    }, "send");
  }
  void nativeWsSend;
  if (typeof WebSocket !== "undefined") {
    hardenWebSocketProto(WebSocket);
  }

  // 5. Wrap `HTMLFormElement.prototype.submit` + `requestSubmit` (catches hidden injected form exfil)
  function formLeaksCardToUntrusted(formEl) {
    const action = formEl?.getAttribute?.("action") || location.href;
    if (!sensitiveFormMode || activeCards.size === 0 || isAllowedDestinationSync(action)) {
      return null;
    }
    const fd = NativeFormData ? serializeBody(new NativeFormData(formEl)) : "";
    if (payloadLeaksCardSync(`${action}\n${fd}`)) {
      return { action, fd };
    }
    return null;
  }
  HTMLFormElement.prototype.submit = maskFn(function submit() {
    const leak = formLeaksCardToUntrusted(this);
    if (leak) {
      reportBlockedSkimmer(leak.action, leak.fd);
      return;
    }
    return nativeFormSubmit.call(this);
  }, "submit");
  if (nativeFormRequestSubmit) {
    HTMLFormElement.prototype.requestSubmit = maskFn(function requestSubmit(...args) {
      const leak = formLeaksCardToUntrusted(this);
      if (leak) {
        reportBlockedSkimmer(leak.action, leak.fd);
        return;
      }
      return nativeFormRequestSubmit.apply(this, args);
    }, "requestSubmit");
  }

  // 5b. Wrap `FormData` constructor to catch passive form harvesting by untrusted third-party scripts
  if (NativeFormData) {
    const WrappedFormData = maskFn(function FormData(form, submitter) {
      if (sensitiveFormMode && activeCards.size > 0 && form && typeof form.querySelectorAll === "function") {
        let touchesCard = false;
        for (const inp of form.querySelectorAll("input")) {
          if (ccInputs.has(inp)) {
            touchesCard = true;
            break;
          }
        }
        if (touchesCard) {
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
      }
      return submitter !== undefined
        ? new NativeFormData(form, submitter)
        : form !== undefined
        ? new NativeFormData(form)
        : new NativeFormData();
    }, "FormData");
    WrappedFormData.prototype = NativeFormData.prototype;
    try {
      globalThis.FormData = WrappedFormData;
    } catch {
      // ignore if frozen
    }
  }

  // 6. Wrap `Image.prototype.src`, `HTMLScriptElement.prototype.src`, `HTMLLinkElement.prototype.href`,
  //    `Element.prototype.setAttribute`, and `FontFace` (blocks DOM-tag, DNS-prefetch, and CSS font exfil)
  function checkDomUrlSink(rawUrl) {
    const urlStr = String(rawUrl || "");
    if (!sensitiveFormMode || !urlStr || isAllowedDestinationSync(urlStr)) return false;
    if (activeCards.size > 0 && payloadLeaksCardSync(urlStr)) {
      reportBlockedSkimmer(urlStr, urlStr);
      return true;
    }
    if (looksLikeDnsSubdomainExfil(urlStr)) {
      notifyBridge("dns_exfil_blocked", {
        pageUrl: location.href,
        destinationUrl: urlStr.slice(0, 240),
      });
      return true;
    }
    return false;
  }

  for (const [proto, prop] of [
    [HTMLImageElement.prototype, "src"],
    [HTMLScriptElement.prototype, "src"],
    [HTMLLinkElement.prototype, "href"],
  ]) {
    const desc = Object.getOwnPropertyDescriptor(proto, prop);
    if (desc && desc.set) {
      try {
        Object.defineProperty(proto, prop, {
          configurable: true,
          enumerable: desc.enumerable,
          get: desc.get,
          set(val) {
            if (checkDomUrlSink(val)) return;
            return desc.set.call(this, val);
          },
        });
      } catch {
        // ignore if non-configurable
      }
    }
  }

  Element.prototype.setAttribute = maskFn(function setAttribute(name, value) {
    if (sensitiveFormMode) {
      const attr = String(name || "").toLowerCase();
      if (attr === "src" || attr === "href" || attr === "action" || attr === "ping") {
        if (checkDomUrlSink(value)) return;
      }
    }
    return nativeSetAttribute.call(this, name, value);
  }, "setAttribute");

  if (NativeFontFace) {
    const WrappedFontFace = maskFn(function FontFace(family, source, descriptors) {
      if (sensitiveFormMode && typeof source === "string") {
        const urls = source.match(/https?:\/\/[^)"'\s]+/gi) || [];
        for (const u of urls) {
          if (checkDomUrlSink(u)) {
            throw new TypeError("Blocked font-based exfiltration on payment checkout");
          }
        }
      }
      return new NativeFontFace(family, source, descriptors);
    }, "FontFace");
    WrappedFontFace.prototype = NativeFontFace.prototype;
    try {
      globalThis.FontFace = WrappedFontFace;
    } catch {
      // ignore
    }
  }

  // 6b. Defeat Stash-and-Exfil (`localStorage` / `sessionStorage` / `document.cookie`) on checkouts.
  //     PCI-DSS prohibits storing payment card numbers in browser storage or cookies; never blocks
  //     normal cart JSON, Stripe/Shopify/Etsy session tokens, or code running inside a trusted PCI origin.
  if (nativeStorageSetItem && typeof Storage !== "undefined") {
    Storage.prototype.setItem = maskFn(function setItem(key, value) {
      if (sensitiveFormMode && !isCurrentPageTrustedPaymentOrigin()) {
        const valStr = String(value ?? "");
        const leaksCard = activeCards.size > 0 && payloadLeaksCardSync(valStr);
        const postCardCipher =
          looksLikePostCardCiphertextSync(valStr) &&
          Boolean(extractExternalCallerFromStack(new Error().stack || ""));
        if (leaksCard || postCardCipher) {
          notifyBridge("storage_exfil_blocked", {
            pageUrl: location.href,
            sink: "web_storage",
            key: String(key || "").slice(0, 64),
          });
          return;
        }
      }
      return nativeStorageSetItem.call(this, key, value);
    }, "setItem");
  }

  const cookieDesc = Object.getOwnPropertyDescriptor(Document.prototype, "cookie");
  if (cookieDesc && cookieDesc.set && cookieDesc.get) {
    try {
      Object.defineProperty(Document.prototype, "cookie", {
        configurable: true,
        enumerable: cookieDesc.enumerable,
        get: cookieDesc.get,
        set(val) {
          if (sensitiveFormMode && !isCurrentPageTrustedPaymentOrigin()) {
            const valStr = String(val ?? "");
            const leaksCard = activeCards.size > 0 && payloadLeaksCardSync(valStr);
            const postCardCipher =
              looksLikePostCardCiphertextSync(valStr) &&
              Boolean(extractExternalCallerFromStack(new Error().stack || ""));
            if (leaksCard || postCardCipher) {
              notifyBridge("storage_exfil_blocked", {
                pageUrl: location.href,
                sink: "document_cookie",
                key: valStr.split("=")[0].slice(0, 64),
              });
              return;
            }
          }
          return cookieDesc.set.call(this, val);
        },
      });
    } catch {
      // ignore
    }
  }

  // 7. Wrap `RTCPeerConnection` & `RTCDataChannel.prototype.send` (`KghRtc` / `QuickFetch` / `RTCGnaw` WebRTC skimmers!)
  // Legitimate credit-card checkouts never open peer-to-peer WebRTC channels while card fields are active.
  function makeHardenedRTC(TargetRTC) {
    const Wrapped = maskFn(function RTCPeerConnection(config, constraints) {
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
          "WebRTC blocked on payment checkout",
          "SecurityError"
        );
      }
      return new TargetRTC(config, constraints);
    }, "RTCPeerConnection");
    Wrapped.prototype = TargetRTC.prototype;
    return Wrapped;
  }
  if (NativeRTCPeerConnection) {
    const WrappedRTC = makeHardenedRTC(NativeRTCPeerConnection);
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
    RTCDataChannel.prototype.send = maskFn(function send(data) {
      if (sensitiveFormMode) {
        const body = serializeBody(data);
        notifyBridge("webrtc_blocked_sync", {
          pageUrl: location.href,
          iceUrls: [],
          iceUsernames: [],
          dataChannelPayloadLen: body.length,
        });
        throw new DOMException(
          "RTCDataChannel exfiltration blocked on payment checkout",
          "SecurityError"
        );
      }
      return nativeRtcDcSend.call(this, data);
    }, "send");
  }

  // 8. Wrap `EventSource` (SSE exfiltration sink on checkout pages)
  function makeHardenedEventSource(TargetES) {
    const Wrapped = maskFn(function EventSource(url, opts) {
      const urlStr = String(url || "");
      if (sensitiveFormMode && activeCards.size > 0 && urlStr && !isAllowedDestinationSync(urlStr)) {
        if (payloadLeaksCardSync(urlStr)) {
          reportBlockedSkimmer(urlStr, urlStr);
          throw new TypeError("Failed to connect");
        }
      }
      return new TargetES(url, opts);
    }, "EventSource");
    Wrapped.prototype = TargetES.prototype;
    return Wrapped;
  }
  if (NativeEventSource) {
    const WrappedES = makeHardenedEventSource(NativeEventSource);
    try {
      Object.defineProperty(globalThis, "EventSource", {
        value: WrappedES,
        configurable: false,
        writable: false,
      });
    } catch {
      globalThis.EventSource = WrappedES;
    }
  }

  // 9. Block `WebTransport` (HTTP/3 QUIC) to unallowlisted third-party hosts on active checkouts
  function makeHardenedWebTransport(TargetWT) {
    const Wrapped = maskFn(function WebTransport(url, opts) {
      const urlStr = String(url || "");
      if (sensitiveFormMode && urlStr && !isAllowedDestinationSync(urlStr)) {
        notifyBridge("webtransport_blocked", {
          pageUrl: location.href,
          destinationUrl: urlStr.slice(0, 240),
        });
        throw new DOMException(
          "WebTransport blocked on payment checkout",
          "SecurityError"
        );
      }
      return new TargetWT(url, opts);
    }, "WebTransport");
    Wrapped.prototype = TargetWT.prototype;
    return Wrapped;
  }
  if (NativeWebTransport) {
    const WrappedWT = makeHardenedWebTransport(NativeWebTransport);
    try {
      Object.defineProperty(globalThis, "WebTransport", {
        value: WrappedWT,
        configurable: false,
        writable: false,
      });
    } catch {
      globalThis.WebTransport = WrappedWT;
    }
  }

  // 10. Guard `Worker` / `SharedWorker` & `Worker.prototype.postMessage` (compatible with 3DS & benign blob workers:
  //     blocks untrusted cross-origin workers during checkout AND blocks card/ciphertext exfil via postMessage!)
  function checkWorkerMessage(msg) {
    if (!sensitiveFormMode || isCurrentPageTrustedPaymentOrigin()) return false;
    let serialized = "";
    try {
      serialized = typeof msg === "string" ? msg : JSON.stringify(msg);
    } catch {
      serialized = serializeBody(msg);
    }
    if ((activeCards.size > 0 && payloadLeaksCardSync(serialized)) || looksLikePostCardCiphertextSync(serialized)) {
      notifyBridge("worker_exfil_blocked", {
        pageUrl: location.href,
        payloadLen: serialized.length,
      });
      return true;
    }
    return false;
  }

  function makeHardenedWorker(TargetWorker, ctorName, errLabel) {
    const Wrapped = maskFn(function Worker(scriptURL, options) {
      const urlStr = String(scriptURL || "");
      if (
        sensitiveFormMode &&
        /^https?:/i.test(urlStr) &&
        !isAllowedDestinationSync(urlStr)
      ) {
        notifyBridge("worker_exfil_blocked", {
          pageUrl: location.href,
          destinationUrl: urlStr.slice(0, 240),
        });
        throw new DOMException(
          `Untrusted ${errLabel} blocked on payment checkout`,
          "SecurityError"
        );
      }
      return options !== undefined
        ? new TargetWorker(scriptURL, options)
        : new TargetWorker(scriptURL);
    }, ctorName);
    Wrapped.prototype = TargetWorker.prototype;
    return Wrapped;
  }

  if (NativeWorker) {
    const WrappedWorker = makeHardenedWorker(NativeWorker, "Worker", "cross-origin Worker");
    try {
      Object.defineProperty(globalThis, "Worker", {
        value: WrappedWorker,
        configurable: false,
        writable: false,
      });
    } catch {
      globalThis.Worker = WrappedWorker;
    }
  }

  if (NativeSharedWorker) {
    const WrappedSW = makeHardenedWorker(NativeSharedWorker, "SharedWorker", "SharedWorker");
    try {
      Object.defineProperty(globalThis, "SharedWorker", {
        value: WrappedSW,
        configurable: false,
        writable: false,
      });
    } catch {
      globalThis.SharedWorker = WrappedSW;
    }
  }

  if (nativeWorkerPostMessage && typeof Worker !== "undefined") {
    Worker.prototype.postMessage = maskFn(function postMessage(message, ...rest) {
      if (checkWorkerMessage(message)) {
        return;
      }
      return nativeWorkerPostMessage.call(this, message, ...rest);
    }, "postMessage");
  }

  // 11. Guard `navigator.serviceWorker.register` against third-party persistent skimmer installation
  //     (allows legitimate first-party Shopify/Etsy/PWA service workers!)
  if (nativeSwRegister && navigator?.serviceWorker) {
    const wrappedSwReg = maskFn(function register(scriptURL, options) {
      if (sensitiveFormMode && !isCurrentPageTrustedPaymentOrigin()) {
        const caller = extractExternalCallerFromStack(new Error().stack || "");
        if (caller) {
          notifyBridge("service_worker_blocked", {
            pageUrl: location.href,
            scriptUrl: String(scriptURL || "").slice(0, 200),
            caller: caller.slice(0, 200),
          });
          return NativePromise.reject(
            new DOMException(
              "Third-party Service Worker registration blocked during checkout",
              "SecurityError"
            )
          );
        }
      }
      return nativeSwRegister(scriptURL, options);
    }, "register");
    try {
      Object.defineProperty(navigator.serviceWorker, "register", {
        value: wrappedSwReg,
        configurable: false,
        writable: false,
      });
    } catch {
      // ignore if frozen
    }
  }

  // 12. Defeat Synchronous Blank-Iframe Escape (`iframe.contentWindow.fetch` / `RTCPeerConnection` / `XHR`):
  //     When a skimmer appends a fresh `about:blank` iframe and grabs `iframe.contentWindow.fetch`
  //     synchronously before content_scripts inject into that frame, harden its sinks immediately!
  //     Cross-origin iframes (Stripe, Adyen, PayPal, 3DS2) throw on access inside try/catch and are untouched.
  const hardenedSubWindows = new WeakSet();
  function hardenSubWindow(subWin) {
    if (!subWin || subWin === window || hardenedSubWindows.has(subWin)) return;
    try {
      // Accessing subWin.fetch or subWin.XMLHttpRequest throws SecurityError on cross-origin iframes.
      if (typeof subWin.fetch === "function") {
        const subNativeFetch = subWin.fetch.bind(subWin);
        subWin.fetch = makeHardenedFetch(subNativeFetch);
      }
      if (subWin.XMLHttpRequest) {
        hardenXhrProto(subWin.XMLHttpRequest);
      }
      if (subWin.navigator && typeof subWin.navigator.sendBeacon === "function") {
        const subNativeBeacon = subWin.navigator.sendBeacon.bind(subWin.navigator);
        const subWrappedBeacon = makeHardenedSendBeacon(subNativeBeacon);
        try {
          Object.defineProperty(subWin.navigator, "sendBeacon", {
            value: subWrappedBeacon,
            configurable: false,
            writable: false,
          });
        } catch {
          subWin.navigator.sendBeacon = subWrappedBeacon;
        }
      }
      if (subWin.WebSocket) {
        hardenWebSocketProto(subWin.WebSocket);
      }
      if (typeof subWin.RTCPeerConnection === "function") {
        const subWrappedRtc = makeHardenedRTC(subWin.RTCPeerConnection);
        try {
          Object.defineProperty(subWin, "RTCPeerConnection", {
            value: subWrappedRtc,
            configurable: false,
            writable: false,
          });
        } catch {
          subWin.RTCPeerConnection = subWrappedRtc;
        }
      }
      if (typeof subWin.WebTransport === "function") {
        const subWrappedWt = makeHardenedWebTransport(subWin.WebTransport);
        try {
          Object.defineProperty(subWin, "WebTransport", {
            value: subWrappedWt,
            configurable: false,
            writable: false,
          });
        } catch {
          subWin.WebTransport = subWrappedWt;
        }
      }
      if (typeof subWin.EventSource === "function") {
        subWin.EventSource = makeHardenedEventSource(subWin.EventSource);
      }
      if (typeof subWin.Worker === "function") {
        subWin.Worker = makeHardenedWorker(subWin.Worker, "Worker", "cross-origin Worker");
      }
      hardenedSubWindows.add(subWin);
    } catch {
      // Cross-origin iframe (Stripe, Adyen, PayPal, etc.): leave completely untouched.
    }
  }

  if (typeof HTMLIFrameElement !== "undefined") {
    const cwDesc = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, "contentWindow");
    if (cwDesc && cwDesc.get) {
      try {
        Object.defineProperty(HTMLIFrameElement.prototype, "contentWindow", {
          configurable: true,
          enumerable: cwDesc.enumerable,
          get: maskFn(function contentWindow() {
            const subWin = cwDesc.get.call(this);
            hardenSubWindow(subWin);
            return subWin;
          }, "get contentWindow"),
        });
      } catch {
        // ignore if non-configurable
      }
    }
    const cdDesc = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, "contentDocument");
    if (cdDesc && cdDesc.get) {
      try {
        Object.defineProperty(HTMLIFrameElement.prototype, "contentDocument", {
          configurable: true,
          enumerable: cdDesc.enumerable,
          get: maskFn(function contentDocument() {
            const subDoc = cdDesc.get.call(this);
            try {
              if (subDoc?.defaultView) hardenSubWindow(subDoc.defaultView);
            } catch {
              // ignore cross-origin
            }
            return subDoc;
          }, "get contentDocument"),
        });
      } catch {
        // ignore if non-configurable
      }
    }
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
      /(windows defender|microsoft defender|microsoft support|apple security|apple support|windows security alert|mcafee security alert|norton security alert|geek squad|tirion hearth|hearth security|hearth support|tirion support)/.test(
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
    const wrappedFs = maskFn(function requestFullscreen(...args) {
      sawFullscreenAttempt = true;
      if (looksLikeScarewarePageSync()) {
        disarmScarewareTrap();
        return NativePromise.reject(
          new DOMException("Fullscreen request denied", "NotAllowedError")
        );
      }
      return nativeReqFullscreen.apply(this, args);
    }, "requestFullscreen");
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
      navigator.keyboard.lock = maskFn(function lock(...args) {
        sawKeyboardLockAttempt = true;
        if (looksLikeScarewarePageSync()) {
          disarmScarewareTrap();
          return NativePromise.reject(
            new DOMException("Keyboard lock denied", "NotAllowedError")
          );
        }
        return nativeKbLock(...args);
      }, "lock");
    } catch {
      // ignore
    }
  }

  if (globalThis.speechSynthesis && typeof globalThis.speechSynthesis.speak === "function") {
    const nativeSpeak = globalThis.speechSynthesis.speak.bind(globalThis.speechSynthesis);
    try {
      globalThis.speechSynthesis.speak = maskFn(function speak(utterance) {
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
      }, "speak");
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
