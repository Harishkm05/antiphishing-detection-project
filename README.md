# HookHunter - AI-Based Phishing URL Detection System

HookHunter is a modern, full-stack web application designed to detect and flag phishing URLs, malicious email content, and fraudulent SMS messages. It combines local Machine Learning models with global Threat Intelligence checks to classify inputs as Safe, Suspicious, or Dangerous, and includes an administrative portal to manage flagged submissions.

---

## Description
Phishing remains one of the most prevalent cyber threats today. HookHunter addresses this by providing an interface for users to verify suspicious links or messages. If a user disagrees with the classification, they can report it. These reports are handled securely by administrators who can review, resolve, or forward threats directly to simulated cybercrime response centers.

---

## Features
- **Multi-Mode Detection**: Dedicated detection pipelines for Web URLs, Email content, and SMS text.
- **Hybrid Detection Engine**:
  - **Live Threat Intel**: Fast checking against global registries (e.g., VirusTotal integration).
  - **Local Machine Learning**: Scikit-Learn Random Forest Pipeline trained on NLP text features for deep inference.
- **Reporting Mechanism**: Allows users to report false classifications with optional contact info.
- **Secure Administrator Panel**:
  - Registered admin accounts with SHA-256 hashed credentials.
  - PIN-based login mechanism for administrators.
- **Threat Resolution Dashboard**: Admins can view real-time statistics, review reported entries, mark them as resolved, or forward serious incidents directly to Cyber Crime teams.

---

## Technology Stack
### Backend
- **Framework**: FastAPI (Python)
- **Database ORM**: SQLAlchemy (SQLite backend)
- **Machine Learning**: Scikit-Learn (Random Forest model) & Joblib for pipeline serialization
- **Server**: Uvicorn
- **Security**: SHA-256 password hashing & Passlib
- **Environment**: Python-dotenv

### Frontend
- **Structure**: Semantic HTML5
- **Styling**: Vanilla CSS3 (custom dark glassmorphic design, custom styling, responsive layout)
- **Interactions**: Vanilla JavaScript (Fetch API, dynamic UI updates, tab switching, and modal controls)

---

## Folder Structure
```text
phishing-detection-project/
├── backend/
│   ├── database.py             # SQLite database connection setup
│   ├── hookhunter_model.pkl    # Pre-trained Scikit-Learn pipeline
│   ├── main.py                 # FastAPI server and application routing
│   ├── models.py               # SQLAlchemy database models (Admin, Report, PinAdmin)
│   ├── requirements.txt        # Backend dependencies
│   ├── schemas.py              # Pydantic data schemas
│   └── train_model.py          # Script to train and save the ML model
├── frontend/
│   ├── admin.html              # Admin dashboard UI
│   ├── admin.js                # Javascript for admin dashboard functionality
│   ├── admin_login.html        # Admin login page (PIN & Credential-based)
│   ├── admin_login.js          # Authentication logic
│   ├── admin_register.html     # Admin registration page
│   ├── admin_register.js       # Admin registration logic
│   ├── app.js                  # Frontend prediction logic & user report submissions
│   ├── background.png          # UI background asset
│   ├── index.html              # Main user landing page & detection UI
│   └── styles.css              # Custom styled sheets
├── .gitignore                  # Git ignore rules
├── LICENSE                     # MIT License
└── README.md                   # Project documentation
```

---

## Installation Steps

### Prerequisites
- Python 3.8 or higher installed on your system.

### 1. Clone the Repository
```bash
git clone https://github.com/Harishkm05/phishing-detection-project.git
cd phishing-detection-project
```

### 2. Setup Virtual Environment
```bash
python -m venv .venv
# On Windows:
.venv\Scripts\activate
# On macOS/Linux:
source .venv/bin/activate
```

### 3. Install Dependencies
```bash
pip install -r backend/requirements.txt
```

### 4. Environment Variables
Create a `.env` file in the `backend/` directory or root directory to configure external API keys if necessary:
```env
VIRUSTOTAL_API_KEY=your_virustotal_api_key_here
FAST2SMS_API_KEY=your_fast2sms_api_key_here
```

---

## How to Run

### 1. Train the ML Model (Optional)
If `hookhunter_model.pkl` is missing or you want to retrain the model on your dataset, run:
```bash
python backend/train_model.py
```

### 2. Start the Backend API
Run the FastAPI backend using Uvicorn:
```bash
python backend/main.py
```
Or run manually with Uvicorn:
```bash
uvicorn backend.main:app --reload --port 10000
```
The API documentation will be available at `http://127.0.0.1:10000/docs`.

### 3. Run the Frontend
Since the frontend consists of static files, you can launch `frontend/index.html` directly in your web browser, or serve it using any simple HTTP server:
```bash
# Using Python to host static files
cd frontend
python -m http.server 8000
```
Navigate to `http://localhost:8000` in your web browser.

---

## API Endpoints

### Inference & User Reports
- **`POST /predict`**
  - **Description**: Classifies content (URL, Email, SMS) as Safe, Suspicious, or Dangerous.
  - **Request Body**: `PredictRequest` (content: str, type: str)
  - **Response**: `PredictResponse` (result: str, score: int)

- **`POST /report`**
  - **Description**: Submits a false classification report.
  - **Request Body**: `ReportRequest` (content: str, type: str, reporter_info: str)
  - **Response**: `ReportResponse`

### Admin Management
- **`GET /reports`**
  - **Description**: Retrieves all submitted false classification reports.
  - **Response**: List of `ReportResponse` objects.

- **`GET /reports/stats`**
  - **Description**: Retrieves statistics of total, pending, and resolved reports.
  - **Response**: `StatsResponse` (total, pending, resolved)

- **`PUT /reports/resolve`**
  - **Description**: Marks a specific report as resolved.
  - **Request Body**: `ResolveRequest` (id: int)

- **`POST /reports/forward`**
  - **Description**: Simulates forwarding a threat to Cyber Crime authorities.
  - **Request Body**: `ForwardRequest` (id: int)

### Admin Auth
- **`POST /admin/register`**
  - **Description**: Registers a new administrator.
  - **Request Body**: `RegisterRequest` (username, password)

- **`POST /admin/login`**
  - **Description**: Auths admin using credentials.
  - **Request Body**: `LoginRequest` (username, password)

- **`POST /admin/register-pin`**
  - **Description**: Registers or updates an admin email & PIN passcode.
  - **Request Body**: `RegisterPINRequest` (email, pin)

- **`POST /admin/login-pin`**
  - **Description**: Logs in an admin via PIN passcode.
  - **Request Body**: `LoginPINRequest` (pin)

---

## Future Scope
- **Real OTP Integration**: Incorporate physical SMS gateways or email services for multi-factor PIN verification.
- **Online Learning Pipeline**: Dynamically update/retrain the local Scikit-Learn classifier when reports are confirmed/resolved by an admin.
- **Browser Extension**: Build a browser extension that directly calls `/predict` to warn users in real-time before visiting a malicious webpage.
- **Deep Learning**: Upgrade classifier performance on text (emails/SMS) by training transformer models (like BERT) or LSTM networks.

---

## Author
**Harish km** (GitHub: [Harishkm05](https://github.com/Harishkm05))
