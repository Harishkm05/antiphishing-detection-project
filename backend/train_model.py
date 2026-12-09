import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
import joblib
import json

# 1. Create a Synthetic Seed Dataset
# Label 0: Safe, Label 1: Suspicious/Dangerous (Phishing)
data = [
    # Safe URLs
    ("https://google.com", "url", 0),
    ("https://github.com/microsoft/vscode", "url", 0),
    ("http://localhost:8000", "url", 0),
    ("www.amazon.com/shop", "url", 0),
    ("https://en.wikipedia.org/wiki/Phishing", "url", 0),
    ("https://developer.mozilla.org/en-US/docs/Web", "url", 0),
    ("https://stackoverflow.com/questions/123/how-to", "url", 0),
    
    # Phishing URLs
    ("http://paypal-security-update-urgent.com", "url", 1),
    ("http://apple-id-verify.account-update.xyz", "url", 1),
    ("http://chase-bank-verify-login.123x.com", "url", 1),
    ("http://tinyurl.com/z4xx9", "url", 1),
    ("http://192.168.1.5/login.php", "url", 1),
    ("http://auth-netflix-account-suspend.ru", "url", 1),
    ("http://secure-verify-update.co.uk.secure-verify-update-user.com", "url", 1),

    # Safe Emails
    ("Hey John, are we still meeting for lunch today at 1PM?", "email", 0),
    ("Attached is the Q3 financial report for your review. Thanks, Sarah.", "email", 0),
    ("Your Amazon package has been delivered to your front door.", "email", 0),
    ("Happy birthday mom! See you this weekend.", "email", 0),
    ("Don't forget the team meeting is rescheduled to 3 PM.", "email", 0),

    # Phishing Emails
    ("URGENT: Your account has been suspended due to suspicious activity. Click here to verify your identity immediately.", "email", 1),
    ("Dear Customer, kindly open the attached invoice to prevent your wire transfer from failing.", "email", 1),
    ("Congratulations! You are the winner of a $1000 gift card. Claim your prize now before it expires.", "email", 1),
    ("IT ALERT: Mandatory password reset required. Please login here to update your credentials.", "email", 1),
    ("Your payment was declined. Please update your billing info immediately at the secure link provided.", "email", 1),

    # Safe SMS
    ("Hey how are you?", "sms", 0),
    ("Call me when you get home", "sms", 0),
    ("Your pizza is out for delivery", "sms", 0),
    ("Don't forget to buy milk", "sms", 0),
    ("I am running 5 minutes late.", "sms", 0),

    # Phishing SMS
    ("Bank Alert: Unauthorized login attempt. Visit bit.ly/bank-secure to secure your funds now.", "sms", 1),
    ("USPS: Package pending delivery due to missing address. Update here: t.co/usps-fix", "sms", 1),
    ("Refund successful! You received $500. Click here to claim into your account.", "sms", 1),
    ("Netflix: Payment failed. Please update your billing information immediately at netf1ix.login-support.com", "sms", 1),
    ("Your account is locked. Please tap the link to restore access: evil-link.com/auth", "sms", 1),
]

df = pd.DataFrame(data, columns=["content", "type", "label"])

# 2. ML Pipeline Evaluation (80/20 Stratified Split)
print("Evaluating the ML pipeline using 80/20 stratified train/test split...")

# Stratify by both type and label
df['stratify_col'] = df['type'].astype(str) + "_" + df['label'].astype(str)

X = df['content']
y = df['label']
types = df['type']

X_train, X_test, y_train, y_test, type_train, type_test = train_test_split(
    X, y, types,
    test_size=0.20,
    random_state=42,
    stratify=df['stratify_col']
)

# Build a temporary pipeline for evaluation
eval_pipeline = Pipeline([
    ('tfidf', TfidfVectorizer(ngram_range=(1, 2), stop_words='english')),
    ('clf', RandomForestClassifier(n_estimators=100, random_state=42))
])

# Train on 80% split
eval_pipeline.fit(X_train, y_train)

# Predict on 20% test split
y_pred = eval_pipeline.predict(X_test)

# Helper function to compute metrics
def compute_metrics(y_true, y_pred_val):
    acc = accuracy_score(y_true, y_pred_val)
    prec = precision_score(y_true, y_pred_val, zero_division=0)
    rec = recall_score(y_true, y_pred_val, zero_division=0)
    f1 = f1_score(y_true, y_pred_val, zero_division=0)
    cm = confusion_matrix(y_true, y_pred_val, labels=[0, 1]).tolist()
    return {
        "accuracy": float(acc),
        "precision": float(prec),
        "recall": float(rec),
        "f1_score": float(f1),
        "confusion_matrix": cm
    }

# Compute overall metrics
overall_results = compute_metrics(y_test, y_pred)

# Compute per-type metrics
category_results = {}
for category in ["url", "email", "sms"]:
    idx = (type_test == category)
    if idx.sum() > 0:
        category_results[category] = compute_metrics(y_test[idx], y_pred[idx])
    else:
        category_results[category] = {
            "accuracy": 0.0, "precision": 0.0, "recall": 0.0, "f1_score": 0.0,
            "confusion_matrix": [[0, 0], [0, 0]]
        }

# Save results to JSON file
evaluation_results = {
    "overall": overall_results,
    "url": category_results["url"],
    "email": category_results["email"],
    "sms": category_results["sms"],
    "notice": "NOTICE: The seed dataset contains 34 samples (14 URL, 10 Email, 10 SMS). While these metrics are computed using an 80/20 stratified split, this dataset size is too small for a statistically meaningful research evaluation."
}

with open("evaluation_results.json", "w") as f:
    json.dump(evaluation_results, f, indent=4)
print("Evaluation results saved to evaluation_results.json.")

# Print results to the console
print("\n" + "="*50)
print("HOOKHUNTER AI MODEL EVALUATION (80/20 STRATIFIED SPLIT)")
print("="*50)
print(f"NOTICE: The dataset contains only {len(df)} samples total.")
print("This size is too small for a statistically meaningful research evaluation.")
print("The metrics below represent the performance on the 20% test split.")
print("-"*50)
print("OVERALL PERFORMANCE:")
print(f"  - Accuracy:  {overall_results['accuracy'] * 100:.2f}%")
print(f"  - Precision: {overall_results['precision'] * 100:.2f}%")
print(f"  - Recall:    {overall_results['recall'] * 100:.2f}%")
print(f"  - F1-Score:  {overall_results['f1_score'] * 100:.2f}%")
print(f"  - Confusion Matrix: {overall_results['confusion_matrix']}")
print("-"*50)
for category in ["url", "email", "sms"]:
    metrics = category_results[category]
    print(f"{category.upper()} PERFORMANCE:")
    print(f"  - Accuracy:  {metrics['accuracy'] * 100:.2f}%")
    print(f"  - Precision: {metrics['precision'] * 100:.2f}%")
    print(f"  - Recall:    {metrics['recall'] * 100:.2f}%")
    print(f"  - F1-Score:  {metrics['f1_score'] * 100:.2f}%")
    print(f"  - Confusion Matrix: {metrics['confusion_matrix']}")
    print("-"*50)
print("="*50 + "\n")

# 3. Train final model on 100% of the dataset
print("Training final production HookHunter AI model on all data...")
production_pipeline = Pipeline([
    ('tfidf', TfidfVectorizer(ngram_range=(1, 2), stop_words='english')),
    ('clf', RandomForestClassifier(n_estimators=100, random_state=42))
])
production_pipeline.fit(X, y)

# 4. Export the production model as serialized binary
model_path = "hookhunter_model.pkl"
joblib.dump(production_pipeline, model_path)
print(f"Production Model saved to {model_path}.")
print("Model pipeline successfully saved to active workspace.")
