// Hearth Browser Shield — ISOLATED World Bridge, Fake-CAPTCHA Observer & Shadow-DOM Banner
// Runs at `document_start` BEFORE `content-main.js` so it catches the one-time nonce handshake.

(() => {
  const ext = globalThis.browser ?? globalThis.chrome;
  let channelNonce = null;
  let reqEventName = null;
  let resEventName = null;
  let sensitivePage = false;
  let fakeCaptchaWarned = false;
  let iframeSwapWarned = false;
  let bitbWarned = false;
  let aitmWarned = false;
  let scarewareWarned = false;
  let activeBannerHost = null;
  const displayedAlertKeys = new Set();
  const displayedAlerts = [];

  function replyToMain(id, payload) {
    if (!resEventName || !id) return;
    window.dispatchEvent(
      new CustomEvent(resEventName, { detail: { id, payload } })
    );
  }

  // Receive one-time per-page random nonce from `content-main.js` at document_start.
  function onHandshake(ev) {
    const nonce = ev?.detail?.nonce;
    if (channelNonce || typeof nonce !== "string" || nonce.length < 16) return;
    channelNonce = nonce;
    reqEventName = `hearth:req:${nonce}`;
    resEventName = `hearth:res:${nonce}`;
    window.removeEventListener("hearth:handshake", onHandshake, true);
    window.addEventListener(reqEventName, onMainRequest, true);
  }
  window.addEventListener("hearth:handshake", onHandshake, true);
  // Signal MAIN world in case MAIN executed before ISOLATED on Firefox/Safari.
  window.dispatchEvent(new CustomEvent("hearth:bridge-ready"));

  async function onMainRequest(ev) {
    const detail = ev?.detail;
    if (!detail || typeof detail.action !== "string") return;
    const { id, action, payload } = detail;

    try {
      if (action === "inspect_clipboard") {
        const res = await ext.runtime.sendMessage({
          type: "hearth_inspect_clipboard",
          text: payload?.text || "",
          pageUrl: location.href,
        });
        if (res?.verdict === "block" && res.alert) {
          showBanner("danger", res.alert);
        }
        replyToMain(id, res);
        return;
      }

      if (action === "assess_checkout" || action === "assess_checkout_notify") {
        const res = await ext.runtime.sendMessage({
          type: "hearth_assess_checkout",
          pageUrl: payload?.pageUrl || location.href,
          destinationUrl: payload?.destinationUrl || "",
          payload: payload?.payload || "",
          cardDigits: payload?.cardDigits || [],
          recentCardRead: Boolean(payload?.recentCardRead),
          cryptoUsedAfterCardRead: Boolean(payload?.cryptoUsedAfterCardRead),
        });
        if (res?.should_block && res?.assessment?.alert) {
          showBanner("danger", res.assessment.alert);
        }
        replyToMain(id, res);
        return;
      }

      if (action === "webrtc_blocked_sync") {
        const res = await ext.runtime.sendMessage({
          type: "hearth_assess_webrtc",
          pageUrl: payload?.pageUrl || location.href,
          iceUrls: payload?.iceUrls || [],
          iceUsernames: payload?.iceUsernames || [],
          dataChannelPayloadLen: payload?.dataChannelPayloadLen || 0,
        });
        showBanner(
          "danger",
          res?.alert || {
            title: "Blocked a hidden WebRTC credit card skimmer on this page",
            summary:
              "A script on this checkout tried to open a hidden WebRTC channel while payment card fields were active.",
            action: "Do not complete checkout here. Close this tab or use PayPal/Apple Pay.",
            technical_detail: "webrtc_blocked=true",
          }
        );
        return;
      }

      if (action === "card_reader_detected") {
        const res = await ext.runtime.sendMessage({
          type: "hearth_assess_card_reader",
          pageUrl: payload?.pageUrl || location.href,
          scriptUrl: payload?.scriptUrl || "",
        });
        if (res?.suspicious && res?.alert) {
          showBanner("danger", res.alert);
        }
        return;
      }

      if (action === "skimmer_blocked_sync") {
        const alert = payload?.fallbackAlert || {
          title: "Blocked a possible credit card skimmer on this page",
          summary: "An unrecognized script tried to send your payment card details to another website.",
          action: "Do not complete checkout here. Consider paying with PayPal or Apple Pay.",
          technical_detail: "",
        };
        showBanner("danger", alert);
        // Confirm & record via background Wasm engine.
        ext.runtime
          .sendMessage({
            type: "hearth_assess_checkout",
            pageUrl: payload?.pageUrl || location.href,
            destinationUrl: payload?.destinationUrl || "",
            payload: payload?.payload || "",
            cardDigits: payload?.cardDigits || [],
          })
          .then((res) => {
            if (!res?.should_block) {
              ext.runtime.sendMessage({
                type: "hearth_local_skimmer_block",
                alert,
              });
            }
          })
          .catch(() => {});
        return;
      }

      if (action === "scareware_trap_detected") {
        scarewareWarned = true;
        const res = await ext.runtime.sendMessage({
          type: "hearth_inspect_scareware",
          pageUrl: payload?.pageUrl || location.href,
          text: payload?.text || "",
          hasFullscreenAttempt: Boolean(payload?.hasFullscreenAttempt),
          hasKeyboardLockAttempt: Boolean(payload?.hasKeyboardLockAttempt),
          hasAudioSiren: Boolean(payload?.hasAudioSiren),
        });
        showBanner(
          "danger",
          res?.alert || {
            title: "Fake virus alarm stopped",
            summary:
              "Your computer is NOT infected. This webpage tried to lock your screen and scare you into calling a fake tech-support scammer.",
            action: "Do NOT call any phone number shown here. You can safely close this tab.",
            technical_detail: "scareware_trap=blocked",
          }
        );
        return;
      }

      if (action === "consentfix_paste_blocked") {
        const res = await ext.runtime.sendMessage({
          type: "hearth_inspect_consentfix",
          pageUrl: payload?.pageUrl || location.href,
          pastedText: payload?.pastedText || "",
        });
        showBanner(
          "danger",
          res?.alert || {
            title: "Blocked an account sign-in key paste (ConsentFix)",
            summary:
              "This website tried to get you to paste a secret sign-in link from another tab, which would bypass two-factor authentication and Passkeys.",
            action: "Do not paste that link here. Close this tab immediately.",
            technical_detail: "consentfix_paste=blocked",
          }
        );
        return;
      }

      if (action === "sensitive_form_active") {
        sensitivePage = true;
        return;
      }

      if (action === "storage_exfil_blocked") {
        const alert = {
          title: "Blocked hidden card stashing on this checkout",
          summary:
            "A script tried to save your payment card data into browser storage or cookies (a trick skimmers use to steal your card after checkout finishes).",
          action: "Do not complete checkout here. Close this tab or pay with PayPal or Apple Pay.",
          technical_detail: `sink=${payload?.sink || "storage"} key=${payload?.key || ""}`,
        };
        showBanner("danger", alert);
        ext.runtime.sendMessage({ type: "hearth_local_skimmer_block", alert }).catch(() => {});
        return;
      }

      if (action === "webtransport_blocked") {
        const alert = {
          title: "Blocked a hidden WebTransport channel on this checkout",
          summary:
            "A script tried to open a covert HTTP/3 WebTransport connection to an unrecognized server while payment card fields were active.",
          action: "Do not complete checkout here. Close this tab or use PayPal or Apple Pay.",
          technical_detail: `webtransport_dest=${payload?.destinationUrl || ""}`,
        };
        showBanner("danger", alert);
        ext.runtime.sendMessage({ type: "hearth_local_skimmer_block", alert }).catch(() => {});
        return;
      }

      if (action === "dns_exfil_blocked") {
        const alert = {
          title: "Blocked a covert DNS or prefetch card leak on this checkout",
          summary:
            "A script tried to encode data into a long subdomain prefetch or resource tag to an unrecognized server during checkout.",
          action: "Do not complete checkout here. Close this tab.",
          technical_detail: `dns_exfil_url=${payload?.destinationUrl || ""}`,
        };
        showBanner("danger", alert);
        ext.runtime.sendMessage({ type: "hearth_local_skimmer_block", alert }).catch(() => {});
        return;
      }

      if (action === "worker_exfil_blocked") {
        const alert = {
          title: "Blocked a hidden background Worker skimmer on this checkout",
          summary:
            "A script tried to pass card data to a hidden background Web Worker to bypass browser security checks.",
          action: "Do not complete checkout here. Close this tab or pay with PayPal or Apple Pay.",
          technical_detail: `worker_dest=${payload?.destinationUrl || "postMessage"}`,
        };
        showBanner("danger", alert);
        ext.runtime.sendMessage({ type: "hearth_local_skimmer_block", alert }).catch(() => {});
        return;
      }

      if (action === "service_worker_blocked") {
        const alert = {
          title: "Blocked a third-party Service Worker install during checkout",
          summary:
            "An external script tried to install a persistent background Service Worker while payment fields were active.",
          action: "Do not complete checkout here. Close this tab.",
          technical_detail: `sw_script=${payload?.scriptUrl || ""} caller=${payload?.caller || ""}`,
        };
        showBanner("danger", alert);
        ext.runtime.sendMessage({ type: "hearth_local_skimmer_block", alert }).catch(() => {});
        return;
      }
    } catch {
      replyToMain(id, null);
    }
  }

  // Receive top-level navigation warnings (IDN spoof / lookalike / blocklist) from background.js.
  ext.runtime.onMessage.addListener((msg) => {
    if (msg?.type === "hearth_show_banner" && msg.alert) {
      showBanner(msg.severity === "danger" ? "danger" : "caution", msg.alert);
    }
  });

  // =========================================================================
  // Un-spoofable Closed Shadow-DOM Plain-English Warning Banner
  // =========================================================================
  function showBanner(severity, alert) {
    // Only render banner in the top-level document (or fallback to current frame if top is cross-origin).
    if (window.top !== window) return;

    // Accumulate multiple distinct skimmer alerts on the same checkout (e.g. dual-skimmer infections!)
    const key = `${alert?.title || ""}|${alert?.technical_detail || ""}`;
    if (!displayedAlertKeys.has(key)) {
      displayedAlertKeys.add(key);
      displayedAlerts.push({ severity, alert });
    }
    const effectiveDanger = displayedAlerts.some((x) => x.severity === "danger");
    const primary = displayedAlerts[0]?.alert || alert;
    const extraCount = displayedAlerts.length - 1;

    if (activeBannerHost) {
      try {
        activeBannerHost.remove();
      } catch {
        // ignore
      }
      activeBannerHost = null;
    }

    const host = document.createElement("div");
    host.style.cssText =
      "position:fixed!important;top:0!important;left:0!important;right:0!important;z-index:2147483647!important;margin:0!important;padding:0!important;all:initial;";
    const shadow = host.attachShadow({ mode: "closed" });

    const isDanger = effectiveDanger;
    const bg = isDanger ? "#991b1b" : "#92400e";
    const border = isDanger ? "#fca5a5" : "#fcd34d";
    const badgeText =
      extraCount > 0
        ? `TIRION HEARTH · ${displayedAlerts.length} SEPARATE THREATS BLOCKED`
        : isDanger
        ? "TIRION HEARTH · BLOCKED"
        : "TIRION HEARTH · CAUTION";

    const style = document.createElement("style");
    style.textContent = `
      .wrap {
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        background: ${bg};
        color: #ffffff;
        border-bottom: 3px solid ${border};
        box-shadow: 0 6px 24px rgba(0, 0, 0, 0.35);
        padding: 14px 20px;
        line-height: 1.45;
        font-size: 14px;
      }
      .inner {
        max-width: 960px;
        margin: 0 auto;
        display: flex;
        flex-direction: column;
        gap: 6px;
      }
      .top {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 12px;
      }
      .badge {
        font-size: 11px;
        font-weight: 700;
        letter-spacing: 0.06em;
        background: rgba(255, 255, 255, 0.16);
        padding: 2px 8px;
        border-radius: 4px;
      }
      .title {
        font-size: 16px;
        font-weight: 700;
        margin: 2px 0 0 0;
      }
      .body {
        margin: 0;
        color: #f9fafb;
      }
      .action {
        margin: 2px 0 0 0;
        font-weight: 600;
        color: #fef3c7;
      }
      .row {
        display: flex;
        align-items: center;
        gap: 12px;
        margin-top: 6px;
        flex-wrap: wrap;
      }
      button {
        cursor: pointer;
        border-radius: 6px;
        font-size: 13px;
        font-weight: 600;
        padding: 6px 12px;
        border: 1px solid rgba(255, 255, 255, 0.35);
        background: rgba(255, 255, 255, 0.14);
        color: #ffffff;
      }
      button.primary {
        background: #ffffff;
        color: #111827;
        border-color: #ffffff;
      }
      details {
        font-size: 12px;
        color: #e5e7eb;
        margin-top: 4px;
      }
      code {
        background: rgba(0, 0, 0, 0.25);
        padding: 2px 5px;
        border-radius: 4px;
        word-break: break-all;
      }
    `;

    const wrap = document.createElement("div");
    wrap.className = "wrap";
    wrap.setAttribute("role", "alert");

    const inner = document.createElement("div");
    inner.className = "inner";

    const top = document.createElement("div");
    top.className = "top";
    const badge = document.createElement("span");
    badge.className = "badge";
    badge.textContent = badgeText;
    top.appendChild(badge);

    const dismiss = document.createElement("button");
    dismiss.textContent = "Dismiss";
    dismiss.addEventListener("click", () => {
      host.remove();
      if (activeBannerHost === host) activeBannerHost = null;
    });
    top.appendChild(dismiss);

    const title = document.createElement("div");
    title.className = "title";
    title.textContent = primary.title || "Hearth Security Alert";

    const summary = document.createElement("p");
    summary.className = "body";
    summary.textContent =
      extraCount > 0
        ? `${primary.summary || ""} (+ ${extraCount} additional suspicious script(s) detected on this same checkout.)`
        : primary.summary || "";

    const actionEl = document.createElement("p");
    actionEl.className = "action";
    actionEl.textContent = primary.action || "";

    inner.appendChild(top);
    inner.appendChild(title);
    inner.appendChild(summary);
    if (primary.action) inner.appendChild(actionEl);

    const allTech = displayedAlerts
      .map((x) => x.alert?.technical_detail)
      .filter(Boolean)
      .join(" | ");
    if (allTech) {
      const details = document.createElement("details");
      const sum = document.createElement("summary");
      sum.textContent = "Show technical details";
      const code = document.createElement("code");
      code.textContent = allTech;
      details.appendChild(sum);
      details.appendChild(code);
      inner.appendChild(details);
    }

    wrap.appendChild(inner);
    shadow.appendChild(style);
    shadow.appendChild(wrap);

    const mount = () => {
      const root = document.documentElement || document.body;
      if (root) {
        root.appendChild(host);
        activeBannerHost = host;
      }
    };
    if (document.documentElement) {
      mount();
    } else {
      document.addEventListener("DOMContentLoaded", mount, { once: true });
    }
  }

  // =========================================================================
  // Visual Fake-CAPTCHA Overlay Observer + Dynamic Checkout Script Observer
  // =========================================================================
  let scanTimer = null;
  function scheduleDomScan() {
    if (scanTimer) return;
    scanTimer = setTimeout(async () => {
      scanTimer = null;
      if (!document.body) return;

      // 1. Check whether checkout card fields exist on this page (and detect Payhijack/CompatSkim
      //    fake payment form overlay swapping a hidden legitimate Stripe/Adyen/Braintree iframe).
      const ccField = document.querySelector(
        'input[autocomplete*="cc-number"], input[autocomplete*="cc-csc"], input[name*="cardnumber" i], input[id*="cardnumber" i]'
      );
      if (ccField) {
        sensitivePage = true;
        if (!iframeSwapWarned && window.top === window) {
          const LEGIT_PAYMENT_IFRAME_HOSTS = new Set([
            "js.stripe.com",
            "checkoutshopper-live.adyen.com",
            "assets.braintreegateway.com",
            "deposit.us.shopifycs.com",
            "checkout.shopifycs.com",
            "web.squarecdn.com",
          ]);
          // Legitimate payment providers (Stripe, PayPal, Adyen) intentionally use hidden helper
          // iframes for 3DS2, hCaptcha, controller buses, and fraud metrics. Never flag those!
          const BENIGN_HIDDEN_IFRAME_PATHS =
            /(controller|m-outer|hcaptcha|three-ds|3ds|authorize-with-url|metrics|fingerprint|inner-bridge|px\.html|pixel)/i;
          const iframes = document.querySelectorAll("iframe[src]");
          for (const frame of iframes) {
            const rawSrc = String(frame.getAttribute("src") || "");
            let parsed = null;
            try {
              parsed = new URL(rawSrc, location.href);
            } catch {
              continue;
            }
            const host = parsed.hostname.toLowerCase();
            const pathLower = parsed.pathname.toLowerCase();
            if (BENIGN_HIDDEN_IFRAME_PATHS.test(pathLower)) continue;
            const isLegitPayFrame =
              (parsed.protocol === "https:" || parsed.protocol === "http:") &&
              (LEGIT_PAYMENT_IFRAME_HOSTS.has(host) ||
                ((host === "paypal.com" || host.endsWith(".paypal.com")) &&
                  pathLower.startsWith("/smart/buttons")));
            if (isLegitPayFrame) {
              const cs = getComputedStyle(frame);
              const rect = frame.getBoundingClientRect();
              const offscreen =
                rect.right <= -50 ||
                rect.bottom <= -50 ||
                rect.left > window.innerWidth + 200 ||
                Math.abs(rect.left) > 3000;
              const hidden =
                cs.display === "none" ||
                cs.visibility === "hidden" ||
                Number(cs.opacity) === 0 ||
                cs.pointerEvents === "none" ||
                (frame.offsetWidth === 0 && frame.offsetHeight === 0) ||
                offscreen;
              if (hidden) {
                iframeSwapWarned = true;
                showBanner("danger", {
                  title: "Warning: Hidden payment form swap detected on this checkout",
                  summary:
                    "This page hid or moved its real payment provider frame offscreen and placed a separate credit card form on top, which is a classic credit card skimmer trick.",
                  action: "Do not enter your card number here. Close this tab or call the store.",
                  technical_detail: `hidden_payment_iframe=${parsed.origin}${parsed.pathname}`.slice(
                    0,
                    120
                  ),
                });
                break;
              }
            }
          }
        }
      }

      // 1b. Speculation Rules exfil check on active checkout pages
      if (sensitivePage && window.top === window) {
        const specScripts = document.querySelectorAll('script[type="speculationrules"]');
        for (const s of specScripts) {
          const raw = (s.textContent || "").slice(0, 8192);
          const urls = raw.match(/https?:\/\/[^"'\s]+/gi) || [];
          for (const u of urls) {
            try {
              const dest = new URL(u, location.href);
              if (dest.hostname.toLowerCase() !== location.hostname.toLowerCase()) {
                const alert = {
                  title: "Caution: External Speculation Rules prefetch detected on checkout",
                  summary: `This checkout page contains background prefetch rules pointing to ${dest.hostname}.`,
                  action: "Verify the site address carefully or pay using PayPal or Apple Pay.",
                  technical_detail: `speculationrules_host=${dest.hostname}`,
                };
                showBanner("caution", alert);
                break;
              }
            } catch {
              // ignore
            }
          }
        }
      }

      // 2. Fake-CAPTCHA overlay check (catches ClickFix BEFORE user clicks Copy).
      if (!fakeCaptchaWarned && window.top === window) {
        const text = (document.body.innerText || "").slice(0, 12000);
        if (
          text.length >= 40 &&
          /(win\s*\+\s*r|windows\s*\+\s*r|ctrl\s*\+\s*v|powershell|terminal|file explorer)/i.test(
            text
          )
        ) {
          try {
            const res = await ext.runtime.sendMessage({
              type: "hearth_inspect_fake_captcha",
              text,
              pageUrl: location.href,
            });
            if (res?.flagged && res.alert) {
              fakeCaptchaWarned = true;
              showBanner("danger", res.alert);
            }
          } catch {
            // ignore
          }
        }
      }

      // 3. Tech-support scareware DOM check (catches fake Defender/Apple/Hearth virus screens even before fullscreen click).
      if (!scarewareWarned && window.top === window) {
        const text = (document.body.innerText || "").slice(0, 12000);
        if (
          text.length >= 60 &&
          /(windows defender|microsoft support|apple security|apple support|tirion hearth|hearth support|trojan spyware|computer has been blocked)/i.test(
            text
          )
        ) {
          try {
            const res = await ext.runtime.sendMessage({
              type: "hearth_inspect_scareware",
              pageUrl: location.href,
              text,
              hasFullscreenAttempt: Boolean(document.fullscreenElement),
              hasKeyboardLockAttempt: false,
              hasAudioSiren: false,
            });
            if (res?.blocked && res.alert) {
              scarewareWarned = true;
              showBanner("danger", res.alert);
            }
          } catch {
            // ignore
          }
        }
      }

      // 3b. AiTM reverse-proxy login clone check (Evilginx / Tycoon2FA phishing pages mimicking Microsoft/Google/Apple/Okta/PayPal)
      if (!aitmWarned && window.top === window) {
        const hasPassword = Boolean(document.querySelector('input[type="password"]'));
        const text = (document.body.innerText || "").slice(0, 12000);
        const hasOtp =
          Boolean(document.querySelector('input[autocomplete="one-time-code"]')) ||
          /(authenticator|verification code|approve sign in|2-step verification|okta verify)/i.test(
            text
          );
        if (hasPassword || hasOtp) {
          try {
            const res = await ext.runtime.sendMessage({
              type: "hearth_inspect_aitm_login",
              pageUrl: location.href,
              pageTitle: document.title || "",
              visibleText: text,
              hasPasswordInput: hasPassword,
              hasOtpOrMfaPrompt: hasOtp,
            });
            if (res?.blocked && res.alert) {
              aitmWarned = true;
              showBanner("danger", res.alert);
            }
          } catch {
            // ignore
          }
        }
      }

      // 4. Browser-in-the-Browser (BitB) fake login popup detector (`mrd0x/BITB` pattern):
      //    Detects a high-z-index fixed/absolute overlay drawing a fake https:// brand URL bar
      //    (accounts.google.com, login.microsoftonline.com, appleid.apple.com, paypal.com)
      //    paired with a password input or iframe when the real page host is NOT that brand.
      if (!bitbWarned && window.top === window) {
        const BITB_BRANDS = [
          { label: "accounts.google.com", suffix: "google.com" },
          { label: "login.microsoftonline.com", suffix: "microsoftonline.com" },
          { label: "login.live.com", suffix: "live.com" },
          { label: "appleid.apple.com", suffix: "apple.com" },
          { label: "www.paypal.com", suffix: "paypal.com" },
        ];
        const curHost = location.hostname.toLowerCase();
        const overlays = document.querySelectorAll("div, section, dialog");
        let checked = 0;
        for (const el of overlays) {
          if (++checked > 250) break;
          const cs = getComputedStyle(el);
          const pos = cs.position;
          const z = Number.parseInt(cs.zIndex || "0", 10);
          if ((pos !== "fixed" && pos !== "absolute") || !(z >= 100)) continue;
          if (el.offsetWidth < 260 || el.offsetHeight < 220) continue;
          const hasLoginSink = Boolean(
            el.querySelector('input[type="password"], input[type="email"], iframe')
          );
          if (!hasLoginSink) continue;
          const snippet = (el.innerText || "").slice(0, 1200).toLowerCase();
          for (const b of BITB_BRANDS) {
            if (curHost === b.suffix || curHost.endsWith(`.${b.suffix}`)) continue;
            if (snippet.includes(`https://${b.label}`) || snippet.includes(b.label)) {
              bitbWarned = true;
              const alert = {
                title: `Fake sign-in window detected (${b.label})`,
                summary: `This website drew a fake browser popup pretending to be ${b.label}. Real sign-in popups are separate windows you can drag outside your browser.`,
                action: "Do not enter your email or password here. Close this tab.",
                technical_detail: `bitb_spoofed_brand=${b.label} actual_host=${curHost}`,
              };
              showBanner("danger", alert);
              ext.runtime
                .sendMessage({ type: "hearth_local_skimmer_block", alert })
                .catch(() => {});
              break;
            }
          }
          if (bitbWarned) break;
        }
      }
    }, 350);
  }

  const startObserver = () => {
    const target = document.documentElement || document;
    const obs = new MutationObserver((mutations) => {
      scheduleDomScan();
      if (!sensitivePage) return;
      for (const m of mutations) {
        for (const node of m.addedNodes) {
          if (node.nodeType === 1 && node.tagName === "SCRIPT") {
            const inlineBody = node.textContent || "";
            if (inlineBody.length >= 64) {
              ext.runtime
                .sendMessage({
                  type: "hearth_inspect_checkout_script",
                  body: inlineBody.slice(0, 65536),
                  pageUrl: location.href,
                })
                .then((res) => {
                  if (res?.suspicious && res.alert) {
                    showBanner("caution", res.alert);
                  }
                })
                .catch(() => {});
            }
          }
        }
      }
    });
    obs.observe(target, { childList: true, subtree: true });
    scheduleDomScan();
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", startObserver, { once: true });
  } else {
    startObserver();
  }
})();
