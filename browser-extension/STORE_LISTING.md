# Browser Store Listing & Reviewer Submission Pack

Ready-to-paste text and checklists for submitting **Tirion Hearth: Browser Shield** to **Firefox Add-ons (AMO)**, **Chrome Web Store**, and **Microsoft Edge Add-ons**.

---

## 1. Store Listing Copy

### Extension Name
`Tirion Hearth: Browser Shield`

### Short Summary (under 132 chars)
`Offline protection against fake virus alarms, checkout credit-card skimmers, fake login popups, and copy-paste scams. Zero tracking.`

### Detailed Description
```text
Tirion Hearth Browser Shield stops the web scams that traditional antivirus misses, running 100% locally in your browser with zero accounts and zero tracking.

What it protects against:
- Fake virus alarms ("browlocks"): stops fullscreen lockouts, keyboard traps, and siren scam pages trying to get you to call fake tech support.
- Hidden checkout card skimmers: blocks covert credit-card theft on shopping checkouts (including WebRTC, WebTransport, encrypted, DNS-prefetch, storage-stashing, and swapped payment form skimmers) while validated for compatibility with Stripe, Shopify, Etsy, Adyen, PayPal, Square, Klarna, and 20+ payment providers.
- Copy-paste malware traps (ClickFix / ConsentFix): stops fake "Verify you are human" pages from writing hidden commands to your clipboard and blocks account sign-in link paste scams that bypass two-factor authentication.
- Fake sign-in pages and popups: flags Browser-in-the-Browser (BitB) fake login windows, reverse-proxy login clones (Microsoft, Google, Apple, PayPal, Okta), and look-alike phishing websites.

Privacy first:
- 100% local Rust WebAssembly engine inside the extension.
- Zero cloud lookups, zero analytics, zero browsing history collection.
- Card numbers checked during checkout stay strictly in volatile tab memory and are wiped immediately when you leave the page.
- Free and open source under GPL-3.0-or-later: https://github.com/tirion-tools/hearth
```

### Links
- **Homepage:** `https://tirion.tools/hearth`
- **Privacy Policy:** `https://tirion.tools/privacy#hearth`
- **Support / Source Code:** `https://github.com/tirion-tools/hearth`
- **Category:** Privacy & Security

---

## 2. Chrome Web Store & Edge Add-ons: Permission Justifications

### Single-Purpose Statement
`Protects users locally in the browser against fake virus scareware traps, checkout credit-card skimmers, ClickFix/ConsentFix copy-paste scams, fake login popups, and look-alike phishing websites with zero data collection.`

### `storage` Justification
`Stores only the user's local list of paused hostnames in browser.storage.local so users can pause or resume protection on a specific website.`

### `tabs` Justification
`Reads the active tab's top-level URL locally to run offline look-alike / IDN spoof checks in WebAssembly and updates the toolbar icon color (gold, grey, or red) per tab.`

### Host Permissions (`http://*/*`, `https://*/*`) Justification
`Scams, fake CAPTCHA copy-paste traps, checkout card skimmers, and phishing login pages can appear on any website. Content scripts run locally in WebAssembly to inspect checkout forms, clipboard hijack attempts, fullscreen scareware traps, and fake login overlays without sending any page data off the device.`

### Remote Code Declaration
- **Are you using remote code?** **No.** All JavaScript and the `hearth_wasm_browser.wasm` WebAssembly module are bundled inside the extension package. No code is downloaded or executed from remote servers.

### Privacy Practices Tab
- **Does this extension collect or use user data?** **No.** (Check the box declaring you do not collect or transmit any user data.)
- **EU DSA / Trader status (Chrome Web Store):** Select **Non-Trader** (free, open-source, non-commercial software) so your personal street address is not published.

---

## 3. Firefox Add-ons (AMO) Reviewer Notes

Paste into **"Notes to Reviewer"** when uploading `hearth-browser-shield-firefox-amo-v0.3.0.zip` + `hearth-browser-shield-firefox-amo-source-v0.3.0.tar.gz`:

```text
All JavaScript files are shipped unminified and verbatim with zero npm/bundler dependencies.
The only compiled artifact is wasm/hearth_wasm_browser.wasm, built from the pure-Rust crate
crates/hearth-wasm-browser in the attached source tarball (see BUILD_FOR_AMO.md inside).

Build command (stable Rust + wasm32-unknown-unknown target):
  ./browser-extension/build.sh

All inspection runs 100% locally in WebAssembly; zero URLs, clipboard text, or payment card
digits are ever sent over the network.
```

---

## 4. Upload Checklist

Run `./browser-extension/package-stores.sh` to generate everything inside `dist/stores/`:

1. **Firefox Add-ons (`https://addons.mozilla.org/developers/`):**
   - Upload `hearth-browser-shield-firefox-amo-v0.3.0.zip`
   - Check "Yes" for source code submission and upload `hearth-browser-shield-firefox-amo-source-v0.3.0.tar.gz`
   - Paste AMO Reviewer Notes above + attach `screenshot-1-overview.png` and `screenshot-2-protection.png`
2. **Chrome Web Store (`https://chrome.google.com/webstore/devconsole`):**
   - Upload `hearth-browser-shield-chrome-edge-v0.3.0.zip`
   - Attach `screenshot-1-overview.png` (`1280x800`), `screenshot-2-protection.png` (`1280x800`), and `promo-small-440x280.png` (`440x280`)
   - Set Privacy Policy URL to `https://tirion.tools/privacy#hearth` and declare Non-Trader
3. **Microsoft Edge Add-ons (`https://partner.microsoft.com/dashboard/microsoftedge`):**
   - Upload the exact same `hearth-browser-shield-chrome-edge-v0.3.0.zip`, screenshots, promo tile, and listing copy
