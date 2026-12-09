# HookHunter AI – Chrome Extension Implementation Report

## 1. Abstract & Introduction

The **HookHunter AI Chrome Extension** (`AI-Based Phishing URL Detection`, v`1.0.0`) is a **Manifest V3** browser security component built to protect users against web-based phishing attacks in real time. Rather than analyzing a webpage only after it has finished loading, the extension intercepts top-level browser navigations before the target website connects, queries the local HookHunter AI FastAPI backend (`http://127.0.0.1:8000`) for a Machine Learning and Threat Intelligence risk score, and enforces risk-based user intervention.

In addition to proactive navigation blocking, the extension includes an on-demand toolbar popup inspector and an integrated cybercrime reporting workflow that persists user-submitted reports directly to the central SQLite database (`backend/phishing.db`) for review in the Admin Dashboard.

---

## 2. Objectives

1. **Pre-Navigation Protection:** Intercept HTTP and HTTPS URLs before page resources load using Chrome's `webNavigation.onBeforeNavigate` API.
2. **Consistent Risk Classification:** Enforce the same 0–100 safety score boundaries (`Safe`: 90–100, `Suspicious`: 50–89, `Dangerous`: 0–49) used by the FastAPI backend and web dashboard.
3. **Low-Latency Caching & Whitelisting:** Cache verified safe URLs in memory and persist explicit user domain bypasses in `chrome.storage.local` to prevent repetitive checks.
4. **Actionable Security Warnings:** Present severity-tailored interstitial screens with clear guidance, safe navigation exit options, and explicit confirmation gates before proceeding to risky websites.
5. **Closed-Loop Cybercrime Reporting:** Enable users to report false negatives or malicious sites directly from the toolbar popup or the warning interstitial.

---

## 3. Technology Stack & Manifest V3 Configuration

The extension is built with standard **HTML5**, **CSS3**, and **Vanilla JavaScript (ES6+)** targeting **Chrome Extensions Manifest V3** (`chrome-extension/manifest.json`).

### 3.1 Manifest Metadata & Components
- **Manifest Version:** `3`
- **Name:** `AI-Based Phishing URL Detection`
- **Version:** `1.0.0`
- **Action Popup:** `popup.html`
- **Background Service Worker:** `background.js`
- **Icons:** `icons/icon16.png`, `icons/icon48.png`, `icons/icon128.png`

### 3.2 Permissions & Security Justification

| Permission / Host Pattern | Purpose in Implementation |
| :--- | :--- |
| `webNavigation` | Registers `chrome.webNavigation.onBeforeNavigate` in `background.js` to intercept top-level navigations (`frameId === 0`) before the browser loads the destination. |
| `tabs` | Allows `background.js` to redirect intercepted tabs to `warning.html` (`chrome.tabs.update`) and close unsafe tabs (`chrome.tabs.remove`), and allows `popup.js` to query the active tab. |
| `activeTab` | Grants temporary access to the active tab context when the user opens the toolbar popup. |
| `storage` | Persists user-approved domain bypasses (`bypassed_hosts`) in `chrome.storage.local`. |
| `notifications` | Declared in `manifest.json` for browser notification support. |
| `http://127.0.0.1:8000/*` | Permits `fetch()` requests from the extension to the local FastAPI ML & Reporting server. |
| `http://*/*`, `https://*/*` | Permits inspection of standard HTTP and HTTPS web navigations. |

---

## 4. System Architecture & Diagrams

### 4.1 Component Architecture

```mermaid
flowchart LR
    subgraph Chrome["Google Chrome (Manifest V3)"]
        Nav["webNavigation.onBeforeNavigate"]
        BG["Service Worker<br/>(background.js)"]
        Cache["In-Memory Cache<br/>(predictionCache)"]
        Store["chrome.storage.local<br/>(bypassed_hosts)"]
        Warn["Interstitial Page<br/>(warning.html / warning.js)"]
        Popup["Toolbar Popup<br/>(popup.html / popup.js)"]
    end

    subgraph Backend["FastAPI Backend (127.0.0.1:8000)"]
        Predict["POST /predict<br/>(Threat Intel + Random Forest)"]
        Report["POST /report<br/>(Incident Persistence)"]
        DB[("SQLite DB<br/>(phishing.db)")]
    end

    Nav --> BG
    BG <--> Cache
    BG <--> Store
    BG -->|Redirect risky/uncached| Warn
    Warn -->|checkUrl / cacheSafe / bypassUrl| BG
    Popup -->|checkUrl / reportUrl| BG
    Warn -->|reportUrl| BG
    BG -->|JSON URL Check| Predict
    BG -->|JSON Report Payload| Report
    Report --> DB
```

### 4.2 Pre-Navigation Interception Sequence

```mermaid
sequenceDiagram
    actor User
    participant Browser as Chrome Tab
    participant SW as background.js
    participant Warn as warning.html / warning.js
    participant API as FastAPI (127.0.0.1:8000)

    User->>Browser: Navigates to https://example-site.com
    Browser->>SW: onBeforeNavigate (frameId === 0)
    SW->>SW: Validate HTTP/HTTPS & exclude extension origin
    SW->>SW: Check chrome.storage.local (bypassed_hosts)
    alt Host is bypassed OR URL cached with score >= 90
        SW-->>Browser: Allow navigation immediately
    else Unchecked or previously flagged URL
        SW->>Browser: Redirect tab to warning.html?url=...
        Warn->>SW: sendMessage({ action: "checkUrl", url })
        SW->>API: POST /predict { content: url, type: "url" }
        API-->>SW: { result, score, type, explanation }
        SW-->>Warn: Cache & return { success: true, score, status }
        alt score >= 90 (Safe)
            Warn->>SW: sendMessage({ action: "cacheSafe", url, score })
            Warn->>Browser: window.location.replace(targetUrl)
        else 50 <= score < 90 (Suspicious)
            Warn-->>User: Display Amber Warning (Go Back / Report / Continue Anyway)
        else score < 50 (Dangerous)
            Warn-->>User: Display Red Block Screen (DO NOT checklist / Report / Risk Link)
        end
    end
```

---

## 5. Detailed Module Implementation

### 5.1 Background Service Worker (`chrome-extension/background.js`)

The service worker coordinates navigation interception, caching, whitelisting, and backend HTTP communication:

- **URL Helpers:**
  - `getHostname(url)`: Extracts `new URL(url).hostname` for domain-level bypass checks.
  - `isValidUrl(url)`: Ensures only `http:` and `https:` URLs are analyzed (ignoring internal `chrome://` or `about:` pages).
- **Pre-Navigation Guard (`chrome.webNavigation.onBeforeNavigate`):**
  - Ignores subframes (`details.frameId !== 0`), invalid protocols, and URLs belonging to the extension's own origin (`chrome.runtime.getURL('')`).
  - Checks `bypassed_hosts` in `chrome.storage.local` via `checkIsBypassed(hostname)`.
  - Checks `predictionCache[url]`; if previously verified with `score >= 90`, allows normal loading.
  - Otherwise updates the tab URL to `warning.html?url=${encodeURIComponent(url)}`.
- **Backend Prediction Fetch (`fetchPrediction(url)`):**
  - Sends a `POST` request to `http://127.0.0.1:8000/predict` with `{ content: url, type: "url" }`.
  - Returns `{ error: 'offline' }` if the backend server is unreachable or returns a non-OK status.
- **Runtime Message Handlers (`chrome.runtime.onMessage`):**
  - `checkUrl`: Serves from `predictionCache[url]` unless `request.forceFresh` is `true`; otherwise fetches a new prediction and stores `{ success, score, status, timestamp }`.
  - `cacheSafe`: Explicitly stores `{ success: true, score, status: 'Safe', timestamp }` in `predictionCache` before `warning.js` redirects to a safe URL.
  - `bypassUrl`: Adds the URL's hostname to `bypassed_hosts` in `chrome.storage.local`.
  - `checkBypassed`: Queries whether the URL's hostname exists in `bypassed_hosts`.
  - `closeTab`: Closes the sender tab using `chrome.tabs.remove(sender.tab.id)`.
  - `reportUrl`: Posts structured cybercrime report fields to `POST http://127.0.0.1:8000/report`.

---

### 5.2 Pre-Navigation Interstitial Page (`chrome-extension/warning.html` & `warning.js`)

The warning page prevents premature exposure to phishing pages while keeping safe browsing seamless:

1. **Parameter Extraction & Loading State:**
   - Parses `?url=` via `URLSearchParams`. If missing, displays an `Invalid Parameters` error.
   - Shows a spinning loader (`#loaderSection`) displaying the URL under evaluation while awaiting `checkUrl`.
2. **Classification Handling:**
   - **Safe (`score >= 90`):** Sends `cacheSafe` to `background.js` and redirects immediately using `window.location.replace(targetUrl)`.
   - **Suspicious (`50 <= score < 90`, `showSuspiciousWarning`):** Renders an amber alert (`SUSPICIOUS WEBSITE`), displays `Safety Score: <score>/100`, explains that suspicious URL patterns were detected, and provides **Go Back to Safety**, **Report Website**, and **Continue Anyway** (protected by a `confirm()` dialog).
   - **Dangerous (`score < 50`, `showDangerousBlock`):** Renders a red alert (`DANGEROUS WEBSITE DETECTED`), displays a **DO NOT** checklist (passwords, banking details, OTP/security pins, credit/debit card details, unknown downloads, personal info), and prioritizes **Go Back to Safety** and **Report to Cyber Crime**. Proceeding requires clicking a secondary `continue at your own risk` link (`#riskLink`) and confirming a critical warning dialog.
3. **Resilience & Error States:**
   - **Backend Offline (`handleServerOffline`):** Displays `CONNECTION ERROR` with instructions to start the FastAPI server (`cd backend` / `uvicorn main:app --reload`) and offers **Go Back to Safety** or **Proceed Anyway (Bypass Check)**.
   - **API Error (`showApiError`):** Displays `VERIFICATION ERROR` with options to go back, report, or continue.
4. **Safe Navigation Exit (`goBack`):**
   - Navigates back via `window.history.back()` if an external `document.referrer` exists; otherwise requests `closeTab` from `background.js` (with fallback to `https://www.google.com`).

---

### 5.3 Browser Toolbar Popup (`chrome-extension/popup.html` & `popup.js`)

The toolbar popup (`380px` minimum width, dark glassmorphic card layout) provides manual inspection and reporting for the current tab:

- **Active Tab Detection:** Queries `chrome.tabs.query({ active: true, currentWindow: true })` on `DOMContentLoaded` and triggers `checkSafety(activeUrl)`.
- **Unsupported URL Handling:** Displays `N/A` and an `UNSUPPORTED` badge for non-HTTP/HTTPS tabs (such as `chrome://extensions`), disabling the **Check Website** button while keeping backend status marked `Connected`.
- **Live Score & Status Indicator:** Updates `#scoreVal`, `#badgeVal` (`SAFE`, `SUSPICIOUS`, `DANGEROUS`, `OFFLINE`, or `API ERROR`), and the footer dot (`#statusDot` / `#statusText`: `Connected` or `Disconnected`).
- **Force Fresh Scan:** Clicking **Check Website** invokes `checkSafety(activeUrl, true)`, bypassing `predictionCache` to re-run backend inference.
- **Offline Guidance:** Reveals `#offlineWarning` with FastAPI launch instructions whenever the backend cannot be reached.

---

### 5.4 Integrated Cybercrime Reporting Modal (`popup.html`/`popup.js` & `warning.html`/`warning.js`)

Both interfaces embed a matching **Submit Report Details** modal (`#reporterModal`):

- **Auto-Filled Fields:**
  - `modalThreatType`: Defaults to `'url'` (`Web URL`, `Email Content`, `SMS Message`).
  - `modalContent`: Pre-filled with the active tab URL (`popup.js`) or intercepted `targetUrl` (`warning.js`).
  - `modalReason`: Pre-filled with `'False negative website check'` (popup) or `'False negative website block warning'` (warning page).
  - `modalDescription`: Pre-filled with the reported URL and its returned Safety Score.
- **Client-Side Validation:**
  - Full Name: non-empty.
  - Email Address: validated against `/^[^\s@]+@[^\s@]+\.[^\s@]+$/`.
  - Phone Number: strips spaces/dashes/parentheses/`+` and verifies 10–15 digits.
  - Content, Reason, and Description: all required non-empty.
- **Submission Payload (`POST /report` via `background.js`):**
  - Sends `content`, `type`, `name`, `email`, `phone`, `reason`, `description`, and `reporter_info` (`'Chrome Extension Toolbar Popup'` or `'Chrome Extension Interstitial Warning'`).
  - Displays an inline confirmation message (`Website reported successfully.`), clears inputs, and auto-closes the modal after `1.5` seconds.

---

### 5.5 Styling & Shadow DOM Script (`styles.css` & `content.js`)

- **Shared Theme (`chrome-extension/styles.css`):** Implements a dark cybersecurity theme (`--bg-color: #0f172a`, translucent glass cards with `backdrop-filter: blur(16px)`, and background image `background.png`) with semantic color tokens:
  - **Safe:** `#34d399` (`--safe-color`)
  - **Suspicious:** `#fbbf24` (`--suspicious-color`)
  - **Dangerous:** `#f87171` (`--dangerous-color`)
- **Shadow DOM Overlay (`chrome-extension/content.js`):** The repository also contains `content.js`, which constructs an isolated full-viewport Shadow DOM overlay (`#phishing-detector-warning-overlay`, `attachShadow({ mode: 'open' })`, `z-index: 2147483647`) with `Go Back` and `Continue` actions. In the current `manifest.json`, `content.js` is not registered under `content_scripts`, because navigation protection is handled pre-load via `webNavigation.onBeforeNavigate` and `warning.html`.

---

## 6. Risk Classification & Behavior Matrix

| Safety Score | Classification | UI Color | Extension Behavior |
| :--- | :--- | :--- | :--- |
| **90 – 100** | **SAFE** | Green (`#34d399`) | Caches URL in `predictionCache`; automatically redirects to target URL. |
| **50 – 89** | **SUSPICIOUS** | Amber (`#fbbf24`) | Halts navigation; displays warning interstitial with **Go Back to Safety**, **Report Website**, and **Continue Anyway** (confirmation required). |
| **0 – 49** | **DANGEROUS** | Red (`#f87171`) | Blocks navigation; shows **DO NOT** credential precautions, **Go Back to Safety**, **Report to Cyber Crime**, and explicit risk-override link. |

---

## 7. Backend API Contract

### 7.1 URL Safety Prediction (`POST /predict`)
- **Request:**
  ```json
  {
    "content": "https://example.com",
    "type": "url"
  }
  ```
- **Response (`PredictResponse`):**
  ```json
  {
    "result": "Safe",
    "score": 95,
    "type": "url",
    "explanation": "..."
  }
  ```

### 7.2 Cybercrime Report Submission (`POST /report`)
- **Request (`ReportRequest`):**
  ```json
  {
    "content": "https://suspicious-example.com",
    "type": "url",
    "name": "John Doe",
    "phone": "+1234567890",
    "email": "john@example.com",
    "reason": "False negative website check",
    "description": "User reported classification discrepancy...",
    "reporter_info": "Chrome Extension Toolbar Popup"
  }
  ```
- **Persistence:** Stored in the `reports` table in `backend/phishing.db` with default status `"pending"` and surfaced in the Admin Dashboard.

---

## 8. Verification & Test Scenarios

The following functional scenarios cover end-to-end validation of the Chrome Extension module:

| Test ID | Scenario | Expected Behavior |
| :--- | :--- | :--- |
| **EXT-01** | Navigate to a safe URL (`score >= 90`) | `warning.html` evaluates URL, sends `cacheSafe`, and redirects transparently; subsequent visits bypass the interstitial via `predictionCache`. |
| **EXT-02** | Navigate to a suspicious URL (`50 <= score < 90`) | Navigation stops at `warning.html` showing the amber warning; clicking **Continue Anyway** prompts confirmation, saves hostname to `bypassed_hosts`, and loads the site. |
| **EXT-03** | Navigate to a dangerous URL (`score < 50`, e.g., `evil-link.com`) | Navigation blocks at `warning.html` with the red alert and **DO NOT** checklist; **Go Back to Safety** returns to the previous page or closes the tab. |
| **EXT-04** | Open toolbar popup on an active tab | Displays active URL, numeric Safety Score, classification badge, and `Connected` status; **Check Website** forces a fresh `POST /predict` call. |
| **EXT-05** | Open toolbar popup on `chrome://extensions/` | Displays `UNSUPPORTED` badge and disables **Check Website**. |
| **EXT-06** | Submit report from popup or warning page | Client-side validation enforces valid email/phone and required fields; `POST /report` persists the report with extension `reporter_info` in SQLite. |
| **EXT-07** | Browse while FastAPI backend is stopped | `warning.html` displays `CONNECTION ERROR` with startup commands and bypass fallback; `popup.html` shows `OFFLINE` and `Disconnected`. |

---

## 9. Limitations & Future Enhancements

1. **In-Memory Cache Volatility:** `predictionCache` in `background.js` resides in the Manifest V3 service worker memory, so cached safe URLs clear when the service worker becomes idle or restarts. Moving the cache to `chrome.storage.session` or `chrome.storage.local` with a TTL would preserve cache hits across worker restarts.
2. **Localhost Backend Binding:** `BACKEND_URL` is configured to `http://127.0.0.1:8000`, requiring the local FastAPI server to be running; deploying the backend to a remote HTTPS server would enable standalone cloud protection.
3. **Subframe & Dynamic Link Scanning:** `onBeforeNavigate` intentionally checks only top-level navigations (`frameId === 0`); integrating `content.js` or link-hover inspection could warn users before clicking suspicious hyperlinks inside emails or web pages.
4. **Domain-Level Bypass Management UI:** Currently, hosts added to `bypassed_hosts` remain whitelisted in `chrome.storage.local` until extension storage is cleared; adding a whitelist manager inside the popup would allow users to revoke bypasses easily.

