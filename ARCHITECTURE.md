# Clikk — Architecture & Technical Specification

Version documented: **0.7.0**. This file is the exhaustive technical reference —
every module, message, storage key, schema, and design decision in the codebase.
For the product pitch and ML narrative, see [README.md](README.md). For the
Chrome Web Store submission kit, see [store/LISTING.md](store/LISTING.md).

---

## 1. What it is

Clikk is a Chrome Extension (Manifest V3) that intercepts link clicks on any
webpage, scans the destination URL through a layered local-first pipeline, and
shows a verdict (safe / suspicious / dangerous / unknown) before navigation
happens. It ships an **on-device machine-learning URL classifier** — no
network round-trip required for the model to render a verdict.

Internal identifiers still say `linkguard` — the product was renamed to Clikk
late in development (2026-07-16), user-facing strings only. IndexedDB database
name, `lg-` CSS class prefixes, the `LinkGuardModel` JS global, model file
names, and the GitHub repo name were deliberately left unchanged: renaming
storage keys would break existing installs (blocklists would re-download, per
tab state would reset) for zero user-visible benefit.

---

## 2. High-level architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│  Chrome Tab (any webpage)                                            │
│                                                                       │
│   content.js  (injected into every frame, document_idle)             │
│   ┌────────────────────────────────────────────────────────────┐    │
│   │ • window-level capture click interceptor (runs first)      │    │
│   │ • per-<a> badge + hover pre-scan                            │    │
│   │ • scan overlay (Scan? → Scanning… → Verdict card)           │    │
│   │ • host safety banner (top frame only)                       │    │
│   └───────────────────────┬──────────────────────────────────────┘  │
│                            │ chrome.runtime.sendMessage               │
└────────────────────────────┼─────────────────────────────────────────┘
                             │
┌────────────────────────────▼─────────────────────────────────────────┐
│  background.js  (MV3 service worker — event-driven, no persistent    │
│                   global state beyond in-memory caches)              │
│                                                                       │
│   scanUrl(url, includeVT, force)                                     │
│     1. in-memory verdict cache (1 hr TTL, shallow-flag aware)         │
│     2. local blocklists — IndexedDB (URLhaus/OpenPhish/ThreatFox/     │
│        Community), loaded into in-memory Sets on startup             │
│     3. India-focused heuristics (regex + TLD + subdomain depth)      │
│     4. on-device ML model  (model.js + model/linkguard_model_v1.json)│
│        — decides alone at ≥90% confidence, else falls through        │
│     5. VirusTotal API v3   (only if user supplied a key)             │
│                                                                       │
│   + IndexedDB blocklist manager (daily alarm refresh)                │
│   + Supabase client (community sync, reports, consent-gated logging) │
│   + per-tab stats                                                    │
└───────────────────────────────────────────────────────────────────────┘
                             │
              ┌──────────────┼──────────────┬───────────────┐
              ▼              ▼              ▼               ▼
        URLhaus feed   OpenPhish feed  ThreatFox API   VirusTotal API v3
        (malware URLs) (phishing URLs) (threat IOCs)   (multi-engine scan)
                             │
                             ▼
                    Supabase (Postgres, optional)
                 community blocklist · reports · scan_logs
```

`popup.html`/`popup.js` is a third surface — the toolbar popup — talking to
`background.js` over the same `chrome.runtime.sendMessage` channel as
`content.js`.

---

## 3. File-by-file reference

| File | Lines | Role |
|---|---|---|
| `manifest.json` | 32 | MV3 manifest: permissions, entry points, icons |
| `background.js` | 795 | Service worker: blocklists, scan pipeline, VT client, Supabase client, message router |
| `content.js` | 515 | Injected per-frame: click interception, badges, overlay UI, host banner |
| `content.css` | 414 | In-page UI styling (monochrome design system) |
| `model.js` | 177 | Zero-dependency JS inference engine (TF-IDF + logistic regression) |
| `model/linkguard_model_v1.json` | — | Exported model artifact: 57,750-entry vocabulary + weights, 1.7 MB |
| `popup.html` | 458 | Toolbar popup markup + embedded styles |
| `popup.js` | 166 | Popup logic: tabs, stats, settings, model status |
| `supabase/schema.sql` | — | Postgres schema for the (currently UI-hidden) community backend |
| `supabase/functions/sync-blocklists/index.ts` | — | Deno edge function: daily feed → `urls` table sync |
| `linkguard-model/` | — | Training pipeline, dataset audits, parity tests (see §8) |
| `tools/gen_icons.py` | — | Icon generator (PIL) |
| `tools/package.sh` | — | Zips runtime files into `dist/clikk-v{version}.zip` |
| `store/` | — | Chrome Web Store submission kit: listing copy, screenshots, promo tiles |

---

## 4. manifest.json

```json
{
  "manifest_version": 3,
  "name": "Clikk",
  "version": "0.7.0",
  "permissions": ["storage", "scripting", "tabs", "webNavigation", "alarms"],
  "host_permissions": [
    "<all_urls>",
    "https://www.virustotal.com/*",
    "https://urlhaus.abuse.ch/*",
    "https://openphish.com/*",
    "https://threatfox-api.abuse.ch/*"
  ],
  "background": { "service_worker": "background.js" },
  "content_scripts": [{
    "matches": ["<all_urls>"],
    "js": ["content.js"],
    "css": ["content.css"],
    "run_at": "document_idle"
  }],
  "action": { "default_title": "Clikk", "default_popup": "popup.html" },
  "icons": { "16": "...", "48": "...", "128": "..." }
}
```

Permission rationale (also in `store/LISTING.md` for the Chrome Web Store
reviewer):

| Permission | Why |
|---|---|
| `storage` | Persist settings (VT key, model toggle, consent flag) |
| `scripting` | Inject `content.js`/`content.css` into frames the static content-script declaration missed (late iframes, SPA navigations) |
| `tabs` | Read tab URL/status to know when to inject and to key per-tab stats |
| `webNavigation` | Detect SPA history-state navigation and new sub-frames, to re-run the scan/injection logic |
| `alarms` | Daily blocklist refresh without a persistent background page (MV3 has none) |
| `<all_urls>` (host) | The content script must run on any site the user visits — link safety can't be scoped to a fixed domain list. Triggers Chrome Web Store's in-depth review. |
| `virustotal.com`, `urlhaus.abuse.ch`, `openphish.com`, `threatfox-api.abuse.ch` (host) | Direct API calls from the service worker to these specific origins only |

A previously-present `https://*.hf.space/*` permission (for a planned remote
model API) was removed in v0.7.0 — the code path (`LG_MODEL_URL`) exists but
is disabled, and Chrome Web Store review penalizes permissions the code
doesn't use.

---

## 5. background.js — service worker

### 5.1 Module-level state

```js
const CACHE_TTL_MS = 60 * 60 * 1000;          // verdict cache: 1 hour
const LIST_REFRESH_MS = 24 * 60 * 60 * 1000;  // blocklist refresh: 24 hours
const LG_MODEL_URL = "";                       // remote model channel — disabled
const LG_CONFIDENCE_THRESHOLD = 0.90;          // model autonomy cutoff

const urlCache = new Map();        // url -> { verdict, reason, source, confidence?, shallow?, ts }
let urlhausSet, openphishSet, threatfoxSet, communitySet;  // in-memory, loaded from IndexedDB
let listsLoaded = false;
let listsLoadingPromise = null;    // single-flight guard
const tabStats = new Map();        // tabId -> { total, scanned, safe, suspicious, dangerous, unknown }
```

Everything here lives only for the service worker's lifetime — MV3 workers
are killed and respawned by Chrome, so nothing is assumed to persist except
what's explicitly written to `chrome.storage.local` or IndexedDB.

### 5.2 IndexedDB blocklist store

Database name: `linkguard`, version `2`. Object stores: `urlhaus`, `openphish`,
`threatfox`, `community`, `meta`. Each blocklist store holds URLs as *keys*
(value is always `1`) for O(1) `.has()`-equivalent lookup via `getAllKeys()`
into an in-memory `Set` — IndexedDB itself is only the persistence layer;
actual lookups during a scan hit the in-memory Sets, not the database.

`openDB()` / `dbGetAllKeys()` / `dbGet()` / `dbPut()` / `dbPutBatch()` are thin
Promise wrappers around the IndexedDB callback API. `dbPutBatch` clears the
store then bulk-inserts — used for the daily feed refresh (full replace, not
incremental merge).

### 5.3 Blocklist sources & refresh

| Source | Endpoint | Format | Notes |
|---|---|---|---|
| URLhaus | `GET https://urlhaus.abuse.ch/downloads/text_recent/` | newline-delimited URLs | malware distribution URLs, no key needed |
| OpenPhish | `GET https://openphish.com/feed.txt` | newline-delimited URLs | phishing feed, refreshed by OpenPhish every 12h, no key needed |
| ThreatFox | `POST https://threatfox-api.abuse.ch/api/v1/` `{query:"get_iocs", days:7}` | JSON, filtered to `ioc_type === "url"` | threat IOCs, no key needed |
| Community | Supabase `urls` table, `verdict in (dangerous, suspicious)` | JSON rows | requires `supabaseUrl`/`supabaseAnonKey` configured; empty otherwise |

`initLists()` runs on `chrome.runtime.onInstalled` and `onStartup`: loads
IndexedDB into memory immediately (fast, works offline), then checks
`meta.lastRefresh` — if older than 24h (or absent), fires `refreshLists()`
**without awaiting it**, so the extension is usable immediately while feeds
update in the background. A `chrome.alarms` entry (`refreshLists`, period
1440 min) re-triggers this daily even if the worker was asleep.

Each fetch function independently try/catches and `console.warn`s on failure
(never `console.error` — see §11 on why) — one feed being down doesn't block
the others (`Promise.all` in `refreshLists()`).

### 5.4 Supabase integration (currently hidden from UI, code inert)

Three functions, all no-ops if `supabaseUrl`/`supabaseAnonKey` aren't set:

- `fetchCommunityBlocklist()` — pulls dangerous/suspicious URLs into the
  `community` IndexedDB store, capped at 50,000 rows
- `reportUrlToSupabase(url, verdictAtTime)` — fire-and-forget POST to
  `reports` table when the user clicks "Report this link"
- `logScanToSupabase(url, verdict, reason)` — telemetry, **hard-gated**:
  returns immediately unless `verdict` is dangerous/suspicious **and**
  `shareThreatsEnabled === true` in storage (default `false`). Never logs
  safe/unknown verdicts even with consent — privacy by minimization.

Since the popup no longer exposes fields to enter Supabase credentials
(hidden in v0.7.0 "make it perfect later"), these paths are dead code in
practice: no credentials means no network calls at all. Kept in place so a
future release can re-enable the UI without re-plumbing the backend.

### 5.5 The scan pipeline — `scanUrl(url, includeVT, force)`

This is the core function. Full order of operations:

```
scanUrl(url, includeVT, force = false)
│
├─ await ensureListsLoaded()          # single-flight IndexedDB load
├─ if force: urlCache.delete(url)     # "Scan again" button bypasses cache
│
├─ 1. CACHE CHECK
│      cached = urlCache.get(url)
│      hit if: exists AND age < 1hr AND NOT (cached.shallow AND includeVT)
│      → the shallow guard is critical: a hover pre-scan (includeVT=false)
│        writes a "shallow" cache entry; a later CLICK scan (includeVT=true)
│        must not treat that shallow entry as authoritative, or the model
│        and VirusTotal would never run for any link the user hovered first
│
├─ 2. LOCAL BLOCKLISTS  (checkLocalLists)
│      urlhaus / openphish / threatfox / community, checked against both
│      the raw url and normalizeUrl(url) (trailing-slash-stripped form)
│      → any hit = "dangerous", cached permanently (until TTL), returned
│
├─ 3. HEURISTICS  (runHeuristics)
│      India-scam regexes (kyc-update, pan-verify, sbi-secure, paytm-reward,
│      lottery-winner, otp-verify, ...) tested against hostname + pathname
│      sketchy TLD list (.tk .ml .ga .cf .gq .xyz .top .buzz .click)
│      subdomain depth > 4 labels
│      → any hit = "suspicious", cached, returned
│      → no hit = "safe" heuristic result, NOT returned yet (falls through)
│
├─ [if includeVT === false: this IS the hover pre-scan]
│      cache the safe heuristic result with shallow:true, return it
│      (local-only — never calls the model or VirusTotal)
│
├─ 4. ON-DEVICE MODEL  (checkWithLocalModel — see §6)
│      only if modelEnabled !== false (default enabled)
│      confidence = max(p, 1-p)
│      → confidence ≥ 0.90: TRUST THE MODEL ALONE, skip VirusTotal entirely
│                            verdict = p≥0.5 ? "dangerous" : "safe"
│      → confidence < 0.90: hold a 3-way verdict as `modelFallback`
│                            (used only if there's no VT key later)
│
├─ 4b. REMOTE MODEL API  (checkWithAIModel — disabled, LG_MODEL_URL is "")
│      secondary channel for a future Android app; same threshold logic
│
├─ 5. VIRUSTOTAL  (checkVirusTotal — only if vtApiKey is configured)
│      tries a cached report first (GET, free), submits+polls only if none
│      → 2+ engines malicious: "dangerous"
│      → 1 engine malicious or any "suspicious": "suspicious"
│      → 429 rate limit: "unknown", explicit message
│
└─ FALLBACK CHAIN if no VT key configured:
       modelFallback (3-way verdict from step 4) →
       remote AI verdict (if step 4b ran) →
       "unknown" ("AI model disabled or unavailable...")
```

Every branch returns (and, except for the shallow pre-scan, caches) an object
shaped `{ verdict, reason, source, confidence? }` — see §7 for the contract.

### 5.6 Structured result contract

```ts
type Verdict = "safe" | "suspicious" | "dangerous" | "unknown";
type Source = "urlhaus" | "openphish" | "threatfox" | "community"
            | "heuristic" | "model" | "remote-ai" | "virustotal"
            | "trusted" | "none";

interface ScanResult {
  verdict: Verdict;
  reason: string | null;
  source: Source;
  confidence?: number;   // 0..1, present only for model/remote-ai results
}
```

This was a deliberate redesign in v0.6.0: earlier versions returned only a
prose `reason` string and the UI parsed it to decide styling. Structured
fields mean the UI never has to guess what produced a verdict, and the
`source` field drives a **whitelist lookup** (`SOURCE_LABELS` in
`content.js`) rather than ever being written into `innerHTML` directly.

### 5.7 `chrome.runtime.onMessage` router

All content-script/popup communication goes through one listener in
`background.js`, dispatched on `request.action`:

| Action | Direction | Purpose |
|---|---|---|
| `ping` | content ↔ background | liveness check before injecting/messaging |
| `getSettings` | popup → bg | read all settings keys |
| `saveSettings` | popup → bg | write only the keys present in the request (see §5.8) |
| `preScanUrl` | content → bg | hover pre-scan, local-only (`includeVT=false`) |
| `preScanBatch` | content → bg | page-load batch pre-scan, ≤300 URLs, returns only flagged ones |
| `checkHost` | content → bg | is the current page's host itself safe? local-only |
| `scanUrl` | content → bg | full click-time scan, `includeVT=true`, updates tab stats + fires telemetry |
| `reportUrl` | content → bg | user-initiated report: cache-bust, add to in-memory+IndexedDB community set, POST to Supabase |
| `reportPageLinks` | content → bg | record total link count for the popup's stats tile |
| `getTabStats` | popup → bg | per-tab counters for the active tab |
| `refreshLists` | popup → bg | manual blocklist refresh |
| `getListStats` | popup → bg | current in-memory Set sizes |
| `getModelStatus` | popup → bg | `{ready, enabled, meta, threshold}` for the dashboard model card |

Handlers that need to respond asynchronously return `true` (keeps the message
channel open for `sendResponse` after the listener returns).

### 5.8 Settings persistence — allowlist-of-present-keys

```js
const SETTING_KEYS = ["vtApiKey", "modelEnabled", "shareThreatsEnabled",
                       "supabaseUrl", "supabaseAnonKey"];
const toSave = {};
for (const key of SETTING_KEYS) {
  if (request[key] !== undefined) toSave[key] = request[key];
}
chrome.storage.local.set(toSave, ...);
```

Only keys **present in the incoming message** are written. This matters
because the popup UI no longer sends `supabaseUrl`/`supabaseAnonKey` (fields
removed from the visible Settings tab) — with a naive "write the whole
settings object" approach, saving would silently wipe those keys to
`undefined`/blank on every save. The allowlist-of-present-keys pattern makes
"the UI doesn't show a field" and "the value is erased" two independent
things.

### 5.9 Injection strategy

The static `content_scripts` manifest entry covers the common case
(`document_idle`, all frames matching `<all_urls>`), but three situations
need manual re-injection via `chrome.scripting`:

1. `chrome.runtime.onInstalled` — inject into every already-open `http(s)` tab (so reloading the unpacked extension doesn't require the user to refresh every tab)
2. `chrome.tabs.onUpdated` (status `complete`) — covers full page navigations
3. `chrome.webNavigation.onHistoryStateUpdated` (frame 0) and `onCompleted` (sub-frames) — covers SPA route changes and iframes that load after the initial injection

`ensureInjectedAllFrames()` first pings the tab; if that fails (no content
script there yet), it injects both the JS and CSS via `chrome.scripting`.

---

## 6. model.js — on-device inference engine

Pure JavaScript, **zero dependencies**, dual-environment: loaded via
`importScripts("model.js")` inside the service worker, and via
`require()`/`module.exports` in Node.js for the parity test suite (§8.4).
This file does no I/O — `init()` receives already-parsed JSON so the exact
same code runs in both environments.

### 6.1 What the model is

`TfidfVectorizer(analyzer="char_wb", ngram_range=(3,5)) + LogisticRegression`,
trained in Python/scikit-learn, exported to a JSON artifact:

```json
{
  "meta": {
    "format": "linkguard-tfidf-logreg-v1",
    "version": "1.0.0",
    "sklearn": "1.9.0",
    "vocab_size": 57750,
    "metrics": {
      "grouped_split_accuracy": 0.986,
      "false_alarm_rate": 0.003,
      "miss_rate": 0.025
    },
    "sha256": "d05cd6ea2ec5f3568d79ef496fb57d82b7a5c66247baa9d8a0300196c3c6055e"
  },
  "config": {
    "analyzer": "char_wb", "ngram_min": 3, "ngram_max": 5,
    "lowercase": true, "strip_scheme": true,
    "thresholds": { "safe_below": 0.3, "dangerous_above": 0.7 },
    "confidence_threshold": 0.9
  },
  "intercept": <float>,
  "ngrams": { "<chunk string>": [<idf float>, <weight float>], ... }  // 57,750 entries
}
```

File size: **1.7 MB**. Loaded lazily and once per service-worker lifetime via
a single-flight promise (`ensureModelLoaded()`), fetched from
`chrome.runtime.getURL("model/linkguard_model_v1.json")`.

### 6.2 Inference, step by step

```
classify(url)
  text = stripScheme(url)                 # everything after the first "://"
  p = predictProba(text)
    chunks = charWbNgrams(text.toLowerCase())
    for each chunk IN VOCABULARY: count occurrences
    for each counted chunk:
        tfidf = count * idf[chunk]
        sumOfSquares += tfidf²             # for L2 norm
        weightedSum  += tfidf * weight[chunk]
    norm = sqrt(sumOfSquares)
    score = (sumOfSquares > 0 ? weightedSum / norm : 0) + intercept
    p = sigmoid(score) = 1 / (1 + e^-score)

  verdict = p < 0.30 ? "safe" : p > 0.70 ? "dangerous" : "suspicious"
  confidence = max(p, 1 - p)
  return { p, confidence, verdict }
```

`charWbNgrams` is an exact port of scikit-learn's `_char_wb_ngrams` internal
method, including three non-obvious details that had to match exactly for
bit-parity:

1. **Code-point slicing, not UTF-16 code-unit slicing** — `Array.from(str)`
   is used instead of raw string indexing, so a character outside the Basic
   Multilingual Plane (e.g. certain emoji) counts as one character to match
   Python's string model, not two.
2. **Python's whitespace class** — Python's `str.split()`/`\s` recognizes a
   slightly different set of characters than JavaScript's `\s` (e.g.
   `\x1c`–`\x1f`, `\x85`). `PYTHON_WHITESPACE` spells the set out explicitly.
3. **Short-word truncation behavior** — scikit-learn always emits the first
   n-gram window even if the padded word is shorter than the window, then
   skips all larger n-gram sizes for that word once the window stops sliding
   (`if offset == 0: break`). The JS port reproduces this exactly.

### 6.3 Design decisions baked into the model

- **"Suspicious" is a post-hoc probability band, never a training label.**
  The model is trained strictly 2-class (safe/dangerous). Thresholds
  (0.30/0.70) are applied to the probability *after* inference. This avoids
  forcing the model to learn a fuzzy middle class it can't cleanly separate.
- **Total ignorance fails safe.** A URL made entirely of character chunks
  absent from the vocabulary produces `weightedSum = 0`, `sumOfSquares = 0`,
  so `score = intercept` alone. With the trained intercept this lands at
  p ≈ 0.559 — inside the suspicious band. The model was never assembled to
  guarantee this outcome; it falls out of the trained bias term, and it
  happens to be exactly the safe failure mode: "never seen this before" maps
  to "be careful," not to a confident answer either way.
- **The 90% confidence threshold governs autonomy, not correctness.** Below
  it, the model's opinion isn't discarded — it's held as `modelFallback` in
  case there's no VirusTotal key to hand off to.

---

## 7. content.js — in-page behavior

Injected into every frame (`document_idle`). Guards against double-injection
via `window.__LINKGUARD_LOADED__`.

### 7.1 Messaging safety wrapper

```js
function sendToBackground(message, callback) {
  try {
    if (!chrome.runtime?.id) { callback?.(null); return; }
    rawSendMessage(message, (response) => {
      const failed = chrome.runtime.lastError;   // must be read to avoid console noise
      callback?.(failed ? null : response);
    });
  } catch { callback?.(null); }
}
```

When the extension reloads/updates while a tab is open, that tab's old
content script keeps running with a now-dead `chrome.runtime` reference. Any
raw `sendMessage` call throws `"Extension context invalidated"`. Every one of
the eight `sendMessage` call sites in `content.js` goes through this wrapper
instead, which checks `chrome.runtime.id` first, wraps in try/catch, and
always reads `lastError` (which is required — Chrome otherwise logs an
"Unchecked runtime.lastError" warning even when the callback ignores it).

### 7.2 Trusted domain list

~50 hardcoded domains (matched against hostname or any subdomain): Google
family, Microsoft, Apple, GitHub/StackOverflow/Mozilla/Wikipedia, India
government domains (`gov.in`, `nic.in`, `rbi.org.in`, `uidai.gov.in`, etc.),
India banks (SBI, HDFC, ICICI, Axis, Kotak, PNB, BoB, Canara), India payments
(Paytm, PhonePe, Razorpay, Cashfree, BillDesk, CCAvenue), major social/commerce
platforms, and CDN hosts (Cloudflare, jsDelivr, cdnjs). Links to these get an
instant green badge with **no scan at all** — no cache lookup, no message to
the background.

### 7.3 Host safety check (runs before any link handlers attach)

```js
if (isTrusted(location.hostname)) {
  currentHostStatus = "trusted";
} else {
  sendToBackground({ action: "checkHost", url: location.href }, (result) => {
    currentHostStatus = result?.verdict;   // "safe" | "suspicious" | "dangerous" | "unknown"
    maybeShowHostBanner(result);
  });
}
```

`currentHostStatus` then governs same-origin link treatment: on a
trusted/safe host, same-origin navigation is left completely alone (it's
internal navigation on a page already vetted). On a suspicious/dangerous/
unknown host, **same-origin links are scanned too** — a phishing page's
internal links are exactly as untrustworthy as its external ones.

### 7.4 Click interception — window-level capture listener

```js
window.addEventListener("click", (e) => {
  const a = findAnchorInEvent(e);   // walks e.composedPath() for the first <a>
  ...
  e.preventDefault();
  e.stopImmediatePropagation();     // beats the page's OWN click handlers too
  e.stopPropagation();
  ...
}, true);   // capture phase
```

This is registered as the very first thing the script does, at the `window`
level, in the **capture** phase. Two protection gaps this specifically
closes, discovered during development:

1. **Per-anchor listeners attach too late.** Attaching a `click` handler to
   each `<a>` individually takes a `MutationObserver` debounce (300–600ms)
   to catch newly-rendered links — a fast click, or a link injected by the
   page's own JS right before the click, would navigate unguarded.
2. **Sites navigate from their own click handlers.** Many pages call
   `location.href = ...` or `element.click()` from JS listeners that run in
   the bubble phase or even before a late-attached per-anchor listener fires.
   A single delegated **capture-phase** listener at the `window` sees the
   event before the page's own handlers get a chance to run, and
   `stopImmediatePropagation()` prevents them from running at all once
   Clikk decides to intervene.

Pass-through conditions (link allowed to navigate immediately, no overlay):
same-origin on a trusted/safe/still-checking host; cross-origin to a trusted
domain; already resolved `safe` this session (`a.__lg_verdict === "safe"`).
Everything else is blocked and routed to either the cached verdict (if
`a.__lg_result` already exists from a hover pre-scan or batch pre-scan) or
the "Scan this link?" prompt.

### 7.5 Badges + hover pre-scan (cosmetic layer)

`attachLinkHandlers(a)` runs once per anchor (guarded by `a.__lg_attached`,
with stale-badge cleanup for anchors that arrived via `cloneNode()`, which
copies DOM children — including old badges — but not JS properties). It
implements three filters:

1. **Same-origin** — skipped entirely if the host itself is
   trusted/safe; otherwise falls through to filter 3
2. **Trusted destination** (cross-origin) — instant green badge, no
   scan, no click interception logic needed (the click handler above
   also independently allows it)
3. **Unknown cross-origin, or same-origin on a bad host** — neutral badge +
   `mouseover` listener that fires `preScanUrl` (local-only: blocklists +
   heuristics, no model, no VirusTotal). A local-only "safe" result is
   **not** treated as authoritative (a full click-time scan still needs to
   run); a local "suspicious"/"dangerous" hit *is* authoritative and
   immediately recolors the badge.

No per-anchor click listener is ever attached — the window-level capture
interceptor (§7.4) is the sole gatekeeper for navigation.

### 7.6 Page-load batch pre-scan

`preScanNewLinks()` collects every attached-but-unjudged link, groups
duplicate hrefs (so a URL appearing 20 times on a page is scanned once), and
sends up to 300 of them in one `preScanBatch` message. The background scans
each locally (no VT, no model) and returns only the ones that came back
suspicious/dangerous. This means dangerous links are already red **before**
the user hovers or clicks — a v0.6.0 addition; earlier versions only badged
on hover, so a bad link a user clicked without hovering first got no visual
warning until the overlay opened.

A `MutationObserver` on `document.body` (debounced 600ms) re-runs both
`attachLinkHandlers` and `preScanNewLinks` for content added after the
initial load (infinite scroll, SPA route changes, ads).

### 7.7 Scan overlay states

One shared shell (`buildOverlay()`: backdrop + empty `.lg-card`), three
states rendered into it:

- **Prompt** (`showScanOverlay`) — "Scan this link?" with Scan/Skip buttons.
  Shown only for links with no prior result.
- **Scanning** (`showScanning`) — spinner + truncated URL, sends
  `{action:"scanUrl", url, force}` and waits.
- **Verdict** (`showVerdict`) — disc glyph (✓ / ! / ✕ / ?) tinted by verdict,
  title, reason (HTML-escaped), source chip (whitelist-rendered, §7.8),
  confidence meter (only if `confidence` is a finite number, clamped to
  [0,1] and rounded *before* templating), truncated URL, Cancel/Proceed
  buttons, and a report row with "↻ Scan again" (non-safe verdicts only,
  bypasses the cache via `force: true`) and "⚑ Report this link".

The full result object is stashed on the link element
(`linkEl.__lg_result = result`) so a repeat click on the same link skips
straight to the verdict card without re-prompting.

### 7.8 XSS discipline

Three independent guards, because verdict data ultimately originates from
external threat feeds and could theoretically contain hostile strings:

1. `escapeHtml()` (via a detached `<div>`'s `textContent`/`innerHTML` round
   trip) wraps every `reason` string and every URL before templating.
2. `source` is never interpolated directly — `SOURCE_LABELS` is a **fixed
   whitelist** object; only a matching value's hardcoded label string is
   rendered, and an unrecognized/missing source renders no chip at all.
3. `confidence` is type-checked (`typeof === "number" && isFinite`), clamped
   to `[0, 1]`, and rounded to an integer percentage before it touches a
   template string.

### 7.9 Host safety banner

`maybeShowHostBanner(result)` — shown only in the top frame (`window ===
window.top`, so cross-origin iframes never spawn their own banners), only for
suspicious/dangerous host verdicts, and only once per hostname per browser
session (`sessionStorage` key `lg-host-dismissed:<host>`, wrapped in try/catch
since `sessionStorage` access can throw in some contexts). Fixed top-center
positioning, z-index below the scan overlay's.

---

## 8. The ML pipeline (`linkguard-model/`)

### 8.1 Dataset

~26,000 URLs assembled from:
- **URLhaus, OpenPhish, ThreatFox** — malware/phishing URLs (primary danger source)
- A curated safe-URL set

Capped per registrable domain during assembly so no single domain dominates
either class: **930 distinct safe domains, 6,380 distinct malicious domains**
in the final training set.

### 8.2 A rejected dataset — forensics, not opinion

A widely-used public Kaggle malicious-URLs dataset was evaluated and
rejected. Its labels, cross-checked against trusted threat feeds, disagree in
an almost perfectly symmetric pattern: 48,009 URLs it labels "phishing" that
the feeds call benign, and 47,903 labeled "benign" that the feeds call
phishing — ~99.99% of the overlap, in both directions simultaneously. That
symmetry is the signature of a label swap introduced during dataset assembly,
not of noisy-but-honest labeling (which would show one-directional bias).
Details and the failed first model trained partly on this data are preserved
in `linkguard-model/archive/`.

### 8.3 Training & evaluation

- `TfidfVectorizer(analyzer="char_wb", ngram_range=(3,5))` → `LogisticRegression`
- **Evaluation split: `GroupShuffleSplit`, seed 42, test size 0.20, grouped by
  registrable domain** — no domain appears on both sides of the split, so a
  memorized domain can't inflate the score
- Test set: **5,249 URLs**
- Results: **98.6% accuracy**, **0.3% false-positive rate** (8 of 2,630 safe
  URLs misclassified), **2.5% miss rate**

An earlier attempt fine-tuned **SecureBERT** (a security-domain transformer)
on non-grouped data and scored implausibly well. Diagnosis showed the model
had learned to recognize which *domains* appeared in which class rather than
what makes a URL structurally suspicious — classic shortcut learning. Tested
against unseen domains, its performance collapsed. That attempt, and the
diagnostics that caught it, are archived rather than deleted.

### 8.4 Export & cross-language parity verification

Training artifact (`model_final.joblib`) → exported to
`model/linkguard_model_v1.json` by `linkguard-model/train/export_model_json.py`,
which **asserts every fitted parameter** during export — a divergent retrain
fails the export step loudly rather than silently shipping stale weights.

Two independent gates verify the JavaScript port is faithful to the Python
model:

1. **Golden-vector test** (`linkguard-model/deploy/parity_test.mjs`) — 100
   sampled URLs, Python-computed probabilities must match the JS output
   within `1e-6`.
2. **Exhaustive replay** (`linkguard-model/deploy/full_parity_test.mjs`) —
   the **entire 5,249-URL held-out test set** is pushed through both the
   Python model and the JS port. Result: identical predictions on all 5,249,
   identical confusion matrix, **maximum probability difference 2×10⁻⁸**,
   zero verdict-band flips. This is what makes "the JS engine gets 98.6%
   accuracy" a proven fact rather than an assumption — every example in the
   evaluation set produces the same output in both implementations.

Measured latency: **~200 µs per URL** for inference; ~250ms one-time JSON
parse + Map construction on first load per service-worker lifetime.

### 8.5 Directory layout

```
linkguard-model/
  data/          dataset assembly scripts, shape/contamination audits,
                 README.md documenting where to download large raw sources
  train/         training script, grouped evaluation, JSON export
  deploy/        parity_test.mjs, full_parity_test.mjs, golden/full vectors
  archive/       the rejected SecureBERT attempt + its diagnostics
```

Large raw datasets (PhiUSIIL CSV, Phishing.Database dumps — parked for a
future v2 retrain) are **not committed**; `linkguard-model/data/README.md`
lists download sources instead.

---

## 9. popup.html / popup.js — toolbar UI

Three tabs via a segmented control: **Dashboard**, **Settings**, **Help**.
Version badge is filled at runtime from `chrome.runtime.getManifest().version`
— never hardcoded, so the popup can't drift out of sync with the manifest.

- **Dashboard** — per-tab stats grid (total links / scanned / safe /
  suspicious / dangerous / unknown, populated via `getTabStats`), an
  **on-device model status card** (`getModelStatus` → version, vocab size in
  "k features", Active/Disabled state), and a protection summary (total
  blocklist entries formatted as "k", VirusTotal configured/not-set).
- **Settings** — VirusTotal API key field, on-device model enable/disable
  toggle, manual "Refresh lists" button with live blocklist size pills. (The
  Supabase URL/anon-key fields and the text-explainer toggle that existed in
  earlier versions were removed from the UI in v0.7.0/v0.6.0 respectively;
  their storage keys and backend code remain intact and inert.)
- **Help** — static pipeline explanation (cache → blocklists → heuristics →
  community → on-device AI → VirusTotal), written for a non-technical reader.

`saveSettings` from the popup sends only `{ vtApiKey, modelEnabled }` — see
§5.8 for why the background's allowlist-of-present-keys pattern makes this
safe rather than destructive.

---

## 10. Supabase backend (schema present, UI hidden)

Three tables (`supabase/schema.sql`):

```sql
urls        (url, verdict, source, reported_at, region, confirmed)
reports     (url, reporter_id, context, verdict_at_time, ts)
scan_logs   (url, verdict, source, user_id, device, ts)   -- ML training data
```

- Row-Level Security: public read on `urls`; public insert on `reports` and
  `scan_logs`; service-role-only write on `urls`
- Trigger `promote_report_to_blocklist()` (`SECURITY DEFINER`) — every new
  row in `reports` auto-promotes into `urls`
- `scan_logs` only ever receives dangerous/suspicious verdicts, and only with
  explicit `shareThreatsEnabled` consent from the extension (§5.4) — designed
  as a future ML training-data pipeline, not general telemetry
- `supabase/functions/sync-blocklists/index.ts` — a Deno edge function that
  fetches URLhaus/OpenPhish/ThreatFox and upserts into `urls`; intended
  schedule `0 2 * * *` via the Supabase dashboard (one remaining manual step,
  not yet automated)

Currently dormant end-to-end: the popup UI to configure `supabaseUrl`/
`supabaseAnonKey` was removed, so with no credentials present none of this
code makes a network call. "Make it perfect later" — parked deliberately
rather than half-shipped to users.

---

## 11. Design decisions & their rationale

| Decision | Why |
|---|---|
| No Google Safe Browsing | Removed due to payment/API restrictions |
| Click-time scanning only, no auto-block | User stays in control; the extension advises, it doesn't override |
| VirusTotal only at click time, never on hover | Preserves free-tier quota (4 req/min, 500/day) |
| Local lists checked before VirusTotal | Cuts VT calls substantially — most verdicts resolve before ever reaching the network |
| IndexedDB for blocklists (not `chrome.storage`) | ~20 MB of URLs, works fully offline, O(1) `Set` lookup after load |
| Same-origin trust is conditional on host safety | A phishing page's own internal links are not automatically trustworthy |
| Safe links remembered per session (`a.__lg_verdict`) | No re-scanning a link the user already saw resolve safe |
| Structured `{verdict, reason, source, confidence}` responses | UI never parses prose to infer styling; enables the source-chip whitelist and confidence meter safely |
| Shallow-cache flag on pre-scan results | Prevents hover pre-scans from silently poisoning the cache against the model/VirusTotal ever running |
| Window-level capture-phase click interception | Closes the timing gap between page load and per-anchor listener attachment, and beats sites' own click handlers |
| `console.warn` instead of `console.error` throughout | Chrome's extensions error page only collects `console.error`; using it for expected/handled failures (feed timeout, no VT key) created false "extension has errors" signals for the user |
| `sendToBackground` guard wrapper on every message | Old content scripts left running after an extension reload/update must fail silently, not throw "Extension context invalidated" |
| Consent-gated telemetry, default off | `shareThreatsEnabled` must be explicitly turned on; no UI for it currently exists, so it is off in practice for every user |
| No login/accounts in the extension | Auth belongs on a future website, not the extension itself |
| Report action confirmed before UI updates | "Reported" only shows after the background actually responds `{ok:true}` |
| Monochrome UI, color reserved for verdicts | Black/white/gray design system (`--lg-*` tokens); green/amber/red are the *only* color in the product, so a warning is visually unmistakable |

---

## 12. Build & packaging

```bash
python3 tools/gen_icons.py     # regenerate icons/*.png from vector geometry
bash tools/package.sh          # → dist/clikk-v{version}.zip (runtime files only)
python3 store/make_promo.py    # → store/assets/promo_{small,marquee}_*.png
python3 store/crop_screenshots.py   # → store/assets/screenshots/*.png (1280×800)
```

`tools/package.sh` zips exactly the 11 runtime files the extension needs
(manifest, background.js, content.js, content.css, model.js, popup.html,
popup.js, 3 icon sizes, the model JSON) — no dev tooling, no training data, no
`.git`, keeping the store upload minimal (~1.8 MB).

Dev install: `chrome://extensions` → Developer mode → **Load unpacked** →
select the repo root.

---

## 13. Verification & testing

| What | How | Result |
|---|---|---|
| Python↔JS model parity (sampled) | `node linkguard-model/deploy/parity_test.mjs` | 100/100 within 1e-6 |
| Python↔JS model parity (exhaustive) | `node linkguard-model/deploy/full_parity_test.mjs` | 5,249/5,249 exact, max diff 2×10⁻⁸ |
| Dataset integrity | `linkguard-model/data/audit_new_sources.py` | shape-balance + contamination checks before any new source is accepted |
| Syntax sanity | `node --check background.js/popup.js/content.js` | no syntax errors |
| Manual QA | load unpacked → scan flow, badges, popup tabs, host banner, rescan, report | verified pre-submission |

---

## 14. Current limitations / known gaps

- Model v2 (broader dataset — Phishing.Database + PhiUSIIL phishing subset,
  shape-balanced safe URLs) is designed and audited but not yet trained/shipped
- Supabase community backend is schema-complete but UI-dormant
- No Android app yet (Phase 4 in the project roadmap) — the remote model API
  channel (`LG_MODEL_URL`) exists specifically to serve that future client
- `clikk.app` (an unrelated Norwegian link-management product) is a known
  naming collision, accepted for the Chrome Web Store launch; to be revisited
  before any Play Store submission
