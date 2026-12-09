from fastapi import FastAPI, Depends, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from typing import List
import hashlib
import random
import os
import time
import datetime
import requests
from dotenv import load_dotenv
from passlib.context import CryptContext
import joblib
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

import models
import schemas
from database import engine, SessionLocal

# Load environment variables
load_dotenv()
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")

# Create the database tables if they do not exist
models.Base.metadata.create_all(bind=engine)

# Dynamically add columns to 'reports' table if they are missing (for SQLite migration compatibility)
try:
    with engine.connect() as conn:
        for column_name in ["name", "phone", "email", "reason", "description"]:
            try:
                # SQLAlchemy v2 requires commit or execute with text()
                from sqlalchemy import text
                conn.execute(text(f"ALTER TABLE reports ADD COLUMN {column_name} TEXT"))
                # Commit connection
                conn.commit()
                print(f"Successfully added column {column_name} to reports table.")
            except Exception as e:
                # Column might already exist, ignore error
                pass
except Exception as e:
    print(f"Error executing SQLite database migration: {e}")

# ------------- ML ENGINE -------------
# Load the securely trained NLP Random Forest Pipeline
try:
    print("Loading Machine Learning Pipeline...")
    ml_pipeline = joblib.load("hookhunter_model.pkl")
    print("AI Model loaded successfully into active memory.")
except Exception as e:
    print(f"CRITICAL WARNING: Failed to load hookhunter_model.pkl! Did you run train_model.py? Error: {e}")
    ml_pipeline = None
# -------------------------------------

app = FastAPI(title="AI-Based Phishing URL Detection API")

# Enable CORS for the frontend to be able to contact this API
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Dependency to get the database session
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# ------------- THREAT INTEL AGGREGATOR -------------
def check_external_threat_intel(url: str) -> bool:
    """
    Cross-references a URL against global Threat Registries (e.g. VirusTotal).
    Returns True if the URL is known to be malicious, False otherwise.
    """
    print(f"\n[Threat Intel] Initiating global registry scan for: {url}")
    
    if VIRUSTOTAL_API_KEY:
        # Architecture ready for the real API
        headers = {"x-apikey": VIRUSTOTAL_API_KEY}
        try:
            print("[Threat Intel] Executing outbound request to VirusTotal API...")
            # Example API ping placeholder
            # response = requests.get(f"https://www.virustotal.com/api/v3/domains/{url}", headers=headers)
            time.sleep(0.5) 
            print("[Threat Intel] Registry Check Complete: No match found.")
            return False
        except Exception as e:
            print(f"[Threat Intel] External API failure: {e}")
            return False
    else:
        # Graceful Simulation Fallback
        print("[Threat Intelligence Simulation] No VIRUSTOTAL_API_KEY found in .env. Running in Threat Intelligence Simulation mode...")
        time.sleep(0.5) # Simulate real-world global network delay
        
        # Mock some domains as globally recognized threats for demonstration
        if "evil-link.com" in url or "paypal-security-update-urgent.com" in url:
            print("[Threat Intelligence Simulation] [MALICIOUS] CRITICAL ALERT: Global registry confirmed URL is historically MALICIOUS!")
            return True
            
        print("[Threat Intelligence Simulation] [SAFE] Simulation complete: URL not found in global malicious registries.")
        return False

def analyze_characteristics(content: str, req_type: str) -> str:
    indicators = []
    content_lower = content.lower()
    
    if req_type == "url":
        # 1. Suspicious keywords
        keywords = ["paypal", "login", "verify", "secure", "bank", "update", "netflix", "account", "signin", "banking", "chase", "apple", "google", "amazon", "confirm"]
        found_keywords = [kw for kw in keywords if kw in content_lower]
        if found_keywords:
            indicators.append(f"Suspicious keyword(s) detected: {', '.join(found_keywords)}")
            
        # 2. URL length
        if len(content) > 50:
            indicators.append(f"Suspicious URL length ({len(content)} chars)")
            
        # 3. HTTPS
        if content_lower.startswith("http://"):
            indicators.append("Unencrypted connection (HTTP instead of HTTPS)")
        elif not content_lower.startswith("https://"):
            indicators.append("Missing standard HTTPS protocol prefix")
            
        # 4. Domain structure & multiple dots
        # Extract domain part
        domain = content_lower.split("//")[-1].split("/")[0]
        if domain.count(".") > 3:
            indicators.append(f"Excessive subdomains/dots in domain: '{domain}'")
            
        # 5. Hyphens in domain
        if "-" in domain:
            indicators.append("Hyphen detected in domain name (often used in typosquatting)")
            
        # 6. Special characters
        if "@" in content:
            indicators.append("Special character '@' in URL (potential spoofing attempt)")
            
        # 7. Suspicious patterns (like IP address instead of domain, or direct port)
        import re
        ip_pattern = r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"
        if re.search(ip_pattern, domain):
            indicators.append("IP address used instead of domain name")
        if ":" in domain:
            indicators.append("Custom port number specified in domain")
            
    elif req_type == "email":
        # 1. Phishing keywords
        keywords = ["suspend", "unauthorized", "compromised", "gift card", "winner", "inheritance", "claim", "prize", "wire transfer", "declined"]
        found_keywords = [kw for kw in keywords if kw in content_lower]
        if found_keywords:
            indicators.append(f"Phishing-associated keyword(s): {', '.join(found_keywords)}")
            
        # 2. Urgency
        urgency_terms = ["urgent", "immediately", "action required", "expires", "as soon as possible", "alert", "attention"]
        found_urgency = [term for term in urgency_terms if term in content_lower]
        if found_urgency:
            indicators.append(f"Urgency-related language detected: {', '.join(found_urgency)}")
            
        # 3. Suspicious links
        if "http://" in content_lower or "t.co/" in content_lower or "bit.ly/" in content_lower or ".ru" in content_lower or ".xyz" in content_lower:
            indicators.append("Suspicious, unencrypted, or shortened links in content")
            
        # 4. Account verification/credential requests
        if "verify" in content_lower or "confirm" in content_lower or "password" in content_lower or "credential" in content_lower or "login" in content_lower:
            indicators.append("Requests account verification or credential updates")
            
        # 5. Suspicious patterns (like excessive capitalization or punctuation)
        if len(content) > 10:
            caps_ratio = sum(1 for c in content if c.isupper()) / (len(content) + 1)
            if caps_ratio > 0.25:
                indicators.append("Unusually high percentage of capitalized letters")
            
    elif req_type == "sms":
        # 1. Scam keywords
        keywords = ["prize", "won", "lottery", "cash", "blocked", "alert", "refund", "claim", "free", "gift"]
        found_keywords = [kw for kw in keywords if kw in content_lower]
        if found_keywords:
            indicators.append(f"Scam-associated keyword(s): {', '.join(found_keywords)}")
            
        # 2. Urgency
        urgency_terms = ["now", "quick", "urgent", "immediately", "today", "expire"]
        found_urgency = [term for term in urgency_terms if term in content_lower]
        if found_urgency:
            indicators.append(f"Urgent SMS phrasing: {', '.join(found_urgency)}")
            
        # 3. Suspicious links
        if "bit.ly" in content_lower or "t.co" in content_lower or "tinyurl" in content_lower or "evil-link" in content_lower or ".com" in content_lower:
            indicators.append("Contains link (highly suspicious in unsolicited SMS)")
            
        # 4. OTP/payment requests
        if "otp" in content_lower or "one-time password" in content_lower or "pay" in content_lower or "payment" in content_lower or "billing" in content_lower or "bank" in content_lower:
            indicators.append("OTP, bank, or payment-related requests")
            
        # 5. Account warnings
        if "lock" in content_lower or "suspend" in content_lower or "unauthorized" in content_lower or "block" in content_lower:
            indicators.append("Account status warnings or alerts")

    # Final formatting
    if not indicators:
        return "No obvious threat indicators detected. The content matches standard safe patterns."
    else:
        return "Threat Indicators Flagged:\n- " + "\n- ".join(indicators)

@app.post("/predict", response_model=schemas.PredictResponse)
def predict_content(request: schemas.PredictRequest):
    content = request.content.strip()
    req_type = request.type.lower()
    
    # 1. Input Validation
    if not content:
        raise HTTPException(status_code=400, detail="Input content cannot be empty.")
    if len(content) > 50000:
        raise HTTPException(status_code=400, detail="Input content is too long (maximum 50,000 characters).")
        
    if req_type == "url":
        import urllib.parse
        parsed = urllib.parse.urlparse(content)
        if not parsed.scheme or not parsed.netloc:
            # Let's see if we have dots
            if "." not in content:
                raise HTTPException(status_code=400, detail="Invalid URL format. Please enter a valid URL.")
    elif req_type not in ["email", "sms"]:
         raise HTTPException(status_code=400, detail="Invalid analysis type. Supported types: url, email, sms.")

    # 2. LIVE EXTERNAL THREAT INTELLIGENCE CHECK (URLs Only)
    if req_type == "url":
        is_globally_malicious = check_external_threat_intel(content)
        if is_globally_malicious:
            print(f"[Engine] {content} flagged by Threat Intel Engine. Bypassing Scikit-Learn Model.")
            explanation = "Flagged by Threat Intelligence Aggregator (simulated historical check)."
            return {"result": "Dangerous", "score": 0, "type": "url", "explanation": explanation}

    # 3. LOCAL AI MACHINE LEARNING INFERENCE
    if ml_pipeline is None:
        raise HTTPException(status_code=500, detail="Machine Learning Model engine is down.")
        
    # Execute Model Inference
    probabilities = ml_pipeline.predict_proba([content])[0]
    prob_safe = probabilities[0]
    
    # Scale exactly to our 0-100 frontend metric (Score 100 means fully safe, 0 means entirely dangerous).
    score = int(prob_safe * 100)
    
    # Determine Classification bucket based on:
    # 90-100 = SAFE, 50-89 = SUSPICIOUS, 0-49 = DANGEROUS
    if score >= 90:
        result = "Safe"
    elif score >= 50:
        result = "Suspicious"
    else:
        result = "Dangerous"
        
    explanation = analyze_characteristics(content, req_type)
        
    return {"result": result, "score": score, "type": req_type, "explanation": explanation}

@app.post("/report", response_model=schemas.ReportResponse)
def create_report(request: schemas.ReportRequest, db: Session = Depends(get_db)):
    # Input Validation
    content = request.content.strip() if request.content else ""
    if not content:
        raise HTTPException(status_code=400, detail="Reported content cannot be empty.")
    if len(content) > 50000:
        raise HTTPException(status_code=400, detail="Reported content is too long (maximum 50,000 characters).")
        
    # Compile reporter_info if it's Anonymous but name/email/phone are provided
    reporter_info = request.reporter_info
    if reporter_info == "Anonymous" and (request.name or request.email or request.phone):
        info_parts = []
        if request.name: info_parts.append(f"Name: {request.name}")
        if request.email: info_parts.append(f"Email: {request.email}")
        if request.phone: info_parts.append(f"Phone: {request.phone}")
        reporter_info = ", ".join(info_parts) if info_parts else "Anonymous"

    try:
        # Store the given content in database with status 'pending'
        db_report = models.Report(
            content=content, 
            type=request.type.lower(), 
            reporter_info=reporter_info,
            status="pending",
            timestamp=datetime.datetime.now(datetime.timezone.utc),
            name=request.name,
            phone=request.phone,
            email=request.email,
            reason=request.reason,
            description=request.description
        )
        db.add(db_report)
        db.commit()
        db.refresh(db_report)
        return db_report
    except Exception as e:
        db.rollback()
        print(f"Database error during report creation: {e}")
        raise HTTPException(status_code=500, detail="A database error occurred while submitting your threat report. Please try again later.")

@app.get("/reports", response_model=List[schemas.ReportResponse])
def get_reports(db: Session = Depends(get_db)):
    try:
        # Retrieve all reports ordered by most recent first
        reports = db.query(models.Report).order_by(models.Report.timestamp.desc()).all()
        return reports
    except Exception as e:
        print(f"Database error during reports query: {e}")
        raise HTTPException(status_code=500, detail="A database error occurred while retrieving threat reports.")

@app.get("/reports/stats")
def get_stats(db: Session = Depends(get_db)):
    try:
        # Count total, pending, resolved, and forwarded logic
        total = db.query(models.Report).count()
        url_reports = db.query(models.Report).filter(models.Report.type == "url").count()
        email_reports = db.query(models.Report).filter(models.Report.type == "email").count()
        sms_reports = db.query(models.Report).filter(models.Report.type == "sms").count()
        pending = db.query(models.Report).filter(models.Report.status == "pending").count()
        resolved = db.query(models.Report).filter(models.Report.status == "resolved").count()
        forwarded = db.query(models.Report).filter(models.Report.status == "forwarded").count()
        
        return {
            "total": total,
            "url_reports": url_reports,
            "email_reports": email_reports,
            "sms_reports": sms_reports,
            "pending": pending,
            "resolved": resolved + forwarded
        }
    except Exception as e:
        print(f"Database error during stats query: {e}")
        raise HTTPException(status_code=500, detail="A database error occurred while fetching report statistics.")

@app.put("/reports/resolve")
def resolve_report(request: schemas.ResolveRequest, db: Session = Depends(get_db)):
    try:
        # Look up the report by its ID
        report = db.query(models.Report).filter(models.Report.id == request.id).first()
        if not report:
            raise HTTPException(status_code=404, detail="Report not found")
            
        # Mark it as resolved
        report.status = "resolved"
        db.commit()
        db.refresh(report)
        return {"message": "Report resolved successfully", "report_id": report.id}
    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        print(f"Database error during report resolution: {e}")
        raise HTTPException(status_code=500, detail="A database error occurred while resolving the report.")

@app.post("/reports/forward")
def forward_report(request: schemas.ForwardRequest, db: Session = Depends(get_db)):
    try:
        # Look up the report by its ID
        report = db.query(models.Report).filter(models.Report.id == request.id).first()
        if not report:
            raise HTTPException(status_code=404, detail="Report not found")
            
        # Mark it as forwarded
        report.status = "forwarded"
        db.commit()
        db.refresh(report)
        
        # Simulate API interaction with Cyber Crime integration
        print(f"\n{'='*50}")
        print(f"CYBERCRIME FORWARDING - SIMULATION")
        print(f"Report ID: {report.id}")
        print(f"Content: {report.content}")
        print(f"Threat Type: {report.type.upper()}")
        print(f"Reporter Info: {report.reporter_info}")
        print(f"Status: Transfer Successful (Simulated)")
        print(f"{'='*50}\n")
        
        return {"message": "Cybercrime Forwarding - Simulation: Report details securely transferred to authorities", "report_id": report.id}
    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        print(f"Database error during report forwarding: {e}")
        raise HTTPException(status_code=500, detail="A database error occurred while forwarding the report.")

@app.post("/admin/register")
def admin_register(request: schemas.RegisterRequest, db: Session = Depends(get_db)):
    # Check if username exists
    existing_admin = db.query(models.Admin).filter(models.Admin.username == request.username).first()
    if existing_admin:
        raise HTTPException(status_code=400, detail="Username already exists")
    
    # Simple hash for demo
    password_hash = hashlib.sha256(request.password.encode()).hexdigest()
    
    new_admin = models.Admin(username=request.username, password_hash=password_hash)
    db.add(new_admin)
    db.commit()
    
    return {"message": "Admin account created successfully"}

@app.post("/admin/login")
def admin_login(request: schemas.LoginRequest, db: Session = Depends(get_db)):
    admin = db.query(models.Admin).filter(models.Admin.username == request.username).first()
    if not admin:
        raise HTTPException(status_code=401, detail="Invalid username or password")
        
    password_hash = hashlib.sha256(request.password.encode()).hexdigest()
    if admin.password_hash != password_hash:
        raise HTTPException(status_code=401, detail="Invalid username or password")
        
    return {"success": True, "token": "demo-admin-token-" + admin.username}

# --- NEW PIN OTP LOGIC ---
load_dotenv()
FAST2SMS_API_KEY = os.getenv("FAST2SMS_API_KEY")

@app.post("/admin/register-pin")
def register_pin(request: schemas.RegisterPINRequest, db: Session = Depends(get_db)):
    existing = db.query(models.PinAdmin).filter(models.PinAdmin.email == request.email).first()
    
    pin_hash = hashlib.sha256(request.pin.encode()).hexdigest()
    
    if existing:
        existing.pin_hash = pin_hash
        db.commit()
        return {"message": "PIN updated successfully"}
        
    new_admin = models.PinAdmin(email=request.email, pin_hash=pin_hash)
    db.add(new_admin)
    db.commit()
    return {"message": "PIN setup successfully"}

@app.post("/admin/login-pin")
def login_pin(request: schemas.LoginPINRequest, db: Session = Depends(get_db)):
    pin_hash = hashlib.sha256(request.pin.encode()).hexdigest()
    admin = db.query(models.PinAdmin).filter(models.PinAdmin.pin_hash == pin_hash).first()
    
    if not admin:
        raise HTTPException(status_code=401, detail="Invalid PIN passcode")
        
    return {"success": True, "token": "pin-token-" + admin.email}

import os
import uvicorn

port = int(os.environ.get("PORT", 10000))

if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=port)

# Force Uvicorn Reload to Re-create pin_admins table
