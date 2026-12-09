# HookHunter AI – Multi-Modal Phishing Detection and Cybercrime Reporting System

HookHunter AI is a state-of-the-art, multi-modal cybersecurity solution designed to detect phishing threats across three core vectors: Web URLs, Email Content, and SMS Messages. By combining a local Machine Learning pipeline with rule-based characteristic scanners, an automated incident reporting workflow, and a proactive Google Chrome Extension (Manifest V3), HookHunter AI acts as an end-to-end defense network to protect users and log cybercrime activities.

---

## 📖 Project Overview

Phishing attacks have evolved beyond simple fake links to sophisticated multi-channel schemes. HookHunter AI addresses this challenge by providing a unified detection engine that evaluates safety risks across Web URLs, email messages, and cellular texts. The project delivers a dual-layer ecosystem:
1. **Interactive Scanner & Reporting Hub**: A frontend web dashboard allowing users to scan inputs, view analysis, and file detailed cybercrime reports.
2. **Pre-Navigation Extension**: A browser-integrated extension that acts as a real-time web traffic filter, querying the backend before letting the user navigate to potential threat vectors.
3. **Incident Management Console**: A dashboard for security administrators to inspect incidents, view threat stats, and coordinate response actions.

---

## ⚠️ Problem Statement

Modern phishing campaigns leverage multiple vectors simultaneously:
* **Web URL spoofing** redirects victims to typosquatting domains.
* **Deceptive Emails** create false urgency to compromise account credentials.
* **Smishing (SMS Phishing)** uses OTP / payment request codes to bypass multi-factor authentication.

Traditional solutions target these vectors in isolation, leading to fragmented security visibility. There is a critical need for a centralized, multi-modal classifier that analyzes, scores, and logs suspicious threats uniformly.

---

## 🎯 Objectives

* **Multi-Modal Analysis**: Support Web URL, Email Content, and SMS Message checks under a single detection engine.
* **Accurate ML Inference**: Utilize TF-IDF vectorization and Random Forest classification to assess content features.
* **Consistent Safety Scaling**: Enforce identical risk rating scales across the backend API, frontend user interface, and Chrome Extension.
* **Simulated Threat Aggregation**: Integrate local scanners with simulated global registries (VirusTotal API mockups) and mock cybercrime authority transfers.
* **Unified Reporting Database**: Enable user reporting of false negatives to a SQLite storage database, managed directly through an administrative interface.

---

## 🛠️ Technology Stack

* **FastAPI Backend**: A high-performance Python ASGI framework powering the endpoint APIs.
* **SQLite & SQLAlchemy ORM**: Lightweight database storage for incidents and admin configurations.
* **Scikit-learn (Python)**: Drives the Natural Language Processing (NLP) TF-IDF feature extractor and Random Forest Classifier.
* **Vanilla HTML, CSS, JavaScript (Frontend)**: Highly styled, responsive, glassmorphic layout for maximum visual aesthetics and performance.
* **Google Chrome Extension (Manifest V3)**: Utilizes background service workers and content scripts to intercept network requests.
* **Chart.js**: Aggregates and renders threat reports by categories dynamically.

---

## 📊 Safety Score Classification

To maintain perfect alignment, the backend, frontend, extension, and documentation utilize one consistent classification threshold system:

| Score Range | Status | UI Color Code | Action taken by Chrome Extension |
| :--- | :--- | :--- | :--- |
| **90 – 100** | **SAFE** | Green (`--safe-color`) | Allows normal browsing; caches URL. |
| **50 – 89** | **SUSPICIOUS** | Yellow (`--suspicious-color`) | Intercepts navigation; displays warn overlay. |
| **0 – 49** | **DANGEROUS** | Red (`--dangerous-color`) | Blocks navigation; displays block overlay. |

---

## ⚙️ System Architecture

```text
       ┌────────────────────────────────────────────────────────┐
       │               User Input Selection                    │
       │     [Web URL]    [Email Content]    [SMS Message]      │
       └──────────────────────────┬─────────────────────────────┘
                                  ▼
                    POST /predict Endpoint Request
                                  │
      ┌───────────────────────────┴─────────────────────────────┐
      │             Backend Preprocessing & Validation          │
      │   - Verify input length (< 50k chars) & format correctness │
      └───────────────────────────┬─────────────────────────────┘
                                  ▼
      ┌─────────────────────────────────────────────────────────┐
      │               Dual Inference Engines                    │
      │  1. Rule-Based Characteristic Analysis                  │
      │  2. NLP Scikit-learn TF-IDF + Random Forest Pipeline    │
      └───────────────────────────┬─────────────────────────────┘
                                  ▼
                        Safety Score (0-100)
                                  │
         ┌────────────────────────┼────────────────────────┐
         ▼                        ▼                        ▼
   SAFE (90-100)          SUSPICIOUS (50-89)       DANGEROUS (0-49)
         │                        │                        │
    Pass Traffic           Warn Interstitial        Block & Redirect
         │                        └────────┬───────────────┘
         ▼                                 ▼
    Normal Browsing            Submit Report Modal ➔ POST /report
                                           │
                                           ▼
                                SQLite Database (`phishing.db`)
                                           │
                                           ▼
                                 Admin Control Panel
                       (Resolve / Forward Simulation Stats)
```

---

## 🛡️ Key Features

### 1. Three Input Modes
The frontend provides a tabbed selector separating Web URL, Email, and SMS inputs:
* **Web URL**: Single-line text input field.
* **Email Content**: Expandable textarea suitable for pasting complete email messages.
* **SMS Message**: Textarea box designed for smishing messages.

### 2. Input-Specific Analysis (Explanation Panel)
Each classification returned includes a descriptive "Analysis Explanation" box highlighting matching rule indicators:
* **URL Indicators**: Non-HTTPS protocols (`http://`), domain length checks (> 50 chars), subdomains/dots (>3), hyphens in the hostname, `@` symbol usage, and IP addresses.
* **Email Indicators**: Phishing keywords (`compromised`, `declined`), urgent language (`urgent`, `immediately`), unencrypted/shortened links (`bit.ly`, `t.co`), verification requests, and high capitalization ratios (>25%).
* **SMS Indicators**: Smishing keywords (`won`, `lottery`, `cash`), urgent codes, unsolicited links, OTP/bank requests, and account status alerts (`locked`, `unauthorized`).

### 3. Cybercrime Reporting System
Users can click **Report Threat** directly from their scanning results. The overlay collects:
* Full Name, Email, and Phone Number.
* Threat Type (pre-filled based on current tab selection).
* Reported Content (pre-filled automatically with input content).
* Reason and Description.

### 4. Admin Dashboard
Administrators can securely log in using a database-verified PIN. The dashboard provides:
* **Statistics**: Real-time card count aggregates: Total Reports, URL Reports, Email Reports, SMS Reports, Pending Reports, and Resolved Reports.
* **Categorized Charts**: Doughnut charts displaying threat vectors separately.
* **Threat Ledger**: Table detailing all collected user reporting fields.
* **Incident Resolution**: Options to mark a report as **Resolved** or initiate simulated forwarding.

### 5. Chrome Extension for URL Protection
An packed browser-integrated extension that monitors traffic:
* **Pre-Navigation Interception**: Uses `webNavigation.onBeforeNavigate` to block potential links before page components download.
* **Shadow DOM Overlay**: Uses a custom styling shield that covers pages containing suspicious scores, preventing credential hijacking.
* **Toolbar Reporting**: Users can click the extension icon to view the active tab score and submit reports directly.

---

## 🧪 Machine Learning Evaluation

The Random Forest model is trained on a stratified 80/20 train/test split of the synthetic seed dataset. The evaluation metrics measured on the test split are logged in [`evaluation_results.json`](file:///c:/Users/LENOVO/Desktop/majorproject/fullworkcode/antiproject/backend/evaluation_results.json):

```json
{
    "overall": {
        "accuracy": 0.5714,
        "precision": 0.0,
        "recall": 0.0,
        "f1_score": 0.0,
        "confusion_matrix": [[4, 0], [3, 0]]
    },
    "url": {
        "accuracy": 0.6667,
        "precision": 0.0,
        "recall": 0.0,
        "f1_score": 0.0,
        "confusion_matrix": [[2, 0], [1, 0]]
    },
    "email": {
        "accuracy": 0.5000,
        "precision": 0.0,
        "recall": 0.0,
        "f1_score": 0.0,
        "confusion_matrix": [[1, 0], [1, 0]]
    },
    "sms": {
        "accuracy": 0.5000,
        "precision": 0.0,
        "recall": 0.0,
        "f1_score": 0.0,
        "confusion_matrix": [[1, 0], [1, 0]]
    }
}
```

### ⚠️ Dataset Limitations & Future Scope
The current seed dataset contains **34 samples** (14 URL, 10 Email, 10 SMS). While the train/test metrics are calculated split-stratified, this dataset is too small for meaningful research evaluation.
* **Future Scope**: HookHunter AI is designed with standard TF-IDF pipelines, meaning a larger CSV dataset (e.g., Kaggle phishing datasets) can be imported into `train_model.py` to retrain the pipeline for high production-level recall rates.

---

## 🔍 Simulation Labeling Declarations

* **Threat Intelligence Simulation**: Global threat scans (VirusTotal domain checks) are **simulated**. If no `VIRUSTOTAL_API_KEY` is present in the `.env` file, the backend falls back to mock domains (`evil-link.com`, `paypal-security-update-urgent.com`) to demonstrate protection flows without real API consumption.
* **Cybercrime Forwarding - Simulation**: Pressing "Forward" inside the Admin Dashboard triggers a **simulated** cyber crime report transfer. The server logs the secure data payload and reports success to the UI without querying government databases.

---

## 🚀 Setup & Execution Guide

### 1. Prerequisites
Ensure you have Python 3.9+ and Chrome installed.

### 2. Backend Installation & Run
1. Navigate to the backend directory and install packages:
   ```bash
   cd backend
   pip install -r requirements.txt
   ```
2. Train the model:
   ```bash
   python train_model.py
   ```
3. Run the server:
   ```bash
   uvicorn main:app --host 127.0.0.1 --port 8000
   ```

### 3. Frontend Deployment
Open [`index.html`](file:///c:/Users/LENOVO/Desktop/majorproject/fullworkcode/antiproject/frontend/index.html) in your browser.

### 4. Chrome Extension Installation
1. Open Google Chrome and go to `chrome://extensions/`.
2. Toggle **Developer mode** to ON in the top-right.
3. Click **Load unpacked** in the top-left and select the project's `chrome-extension/` directory.

---

## 📡 API Endpoints

### Predictions
* `POST /predict`: Predict input safety.
  * Request Body: `{"content": "...", "type": "url"}` (types: `url`, `email`, `sms`)
  * Response: `{"result": "Safe", "score": 95, "type": "url", "explanation": "..."}`

### Incident Reporting
* `POST /report`: Submit a threat incident.
  * Request: `{"content": "...", "type": "url", "name": "...", "email": "...", "phone": "...", "reason": "...", "description": "..."}`
  * Response: `{"id": 1, ...}`
* `GET /reports`: Retrieve all threat reports.
* `GET /reports/stats`: Retrieve stats count totals.
* `PUT /reports/resolve`: Resolve a pending threat report.
* `POST /reports/forward`: Forward threat details to cyber authorities (Simulated).

### Admin PIN Registry
* `POST /admin/register-pin`: Register email and PIN code.
* `POST /admin/login-pin`: Log in using the registered PIN.
