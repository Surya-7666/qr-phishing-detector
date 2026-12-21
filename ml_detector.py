import math
import os
import pickle
import re
from urllib.parse import urlparse
import numpy as np
from sklearn.ensemble import RandomForestClassifier

MODEL_PATH = "phishing_rf_model.pkl"

SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".buzz",
    ".club", ".online", ".site", ".work", ".click", ".loan", ".win", ".icu", ".info", ".biz"
}

BRAND_TOKENS = [
    "facebook", "fb", "insta", "instagram", "whatsapp", "google", "gmail",
    "paypal", "apple", "icloud", "microsoft", "office365", "outlook", "netflix",
    "amazon", "flipkart", "sbi", "hdfc", "icici", "axis", "kotak",
    "paytm", "phonepe", "gpay", "bhim", "npci", "uidai", "irctc"
]

OFFICIAL_DOMAINS = {
    "facebook.com", "fb.com", "instagram.com", "whatsapp.com", "google.com",
    "gmail.com", "paypal.com", "apple.com", "microsoft.com", "live.com",
    "outlook.com", "netflix.com", "amazon.in", "amazon.com", "flipkart.com",
    "onlinesbi.sbi", "sbi.co.in", "hdfcbank.com", "icicibank.com", "axisbank.com",
    "kotak.com", "paytm.com", "phonepe.com", "npci.org.in", "uidai.gov.in",
    "irctc.co.in", "github.com", "psncet.ac.in", "annauniv.edu"
}

CREDENTIAL_KEYWORDS = [
    "login", "logins", "signin", "sign-in", "verify", "verification", "update",
    "kyc", "secure", "security", "account", "banking", "wallet", "password",
    "otp", "confirm", "suspend", "claim", "free", "refund", "reward", "auth"
]


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq = {ch: text.count(ch) / len(text) for ch in set(text)}
    return -sum(p * math.log2(p) for p in freq.values())


def get_root_domain(domain: str) -> str:
    parts = [p for p in domain.split(".") if p]
    if len(parts) >= 3 and parts[-2] in {"co", "ac", "gov", "org", "edu", "net"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return domain


def extract_url_features(url: str) -> list[float]:
    """Extract 18 lexical, structural, and brand-impersonation features from a URL."""
    normalized = url.strip() if url.strip().startswith(("http://", "https://")) else f"http://{url.strip()}"
    parsed = urlparse(normalized)
    domain = parsed.netloc.lower().split(":")[0]
    if "@" in domain:
        domain = domain.split("@")[-1]
    root_domain = get_root_domain(domain)
    path_and_query = f"{parsed.path}?{parsed.query}".lower()
    full_lower = normalized.lower()

    url_len = len(normalized)
    domain_len = len(domain)
    dot_count = domain.count(".")
    hyphen_count = domain.count("-")
    at_count = parsed.netloc.count("@")
    digit_count = sum(c.isdigit() for c in domain)
    digit_ratio = digit_count / max(1, domain_len)

    has_https = 1.0 if parsed.scheme.lower() == "https" else 0.0
    has_ip = 1.0 if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain) else 0.0
    has_punycode = 1.0 if "xn--" in domain else 0.0
    has_susp_tld = 1.0 if any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS) else 0.0

    # Key distinction: credential words inside the DOMAIN NAME itself (e.g., fblogins.net)
    domain_cred_kw = sum(1 for kw in CREDENTIAL_KEYWORDS if kw in domain)
    path_cred_kw = sum(1 for kw in CREDENTIAL_KEYWORDS if kw in path_and_query)

    # Key distinction: brand token inside an UNOFFICIAL domain (e.g., fblogins.net vs facebook.com)
    is_official = 1.0 if root_domain in OFFICIAL_DOMAINS else 0.0
    brand_in_unofficial_domain = 0.0
    if not is_official:
        if any(b in domain for b in BRAND_TOKENS):
            brand_in_unofficial_domain = 1.0

    # Combined brand + credential trap inside the domain name (catches fblogins.net, sbi-kyc.com, etc.)
    brand_plus_cred_in_domain = 1.0 if (brand_in_unofficial_domain == 1.0 and domain_cred_kw > 0) else 0.0

    subdomain_depth = max(0, dot_count - 1)
    entropy = shannon_entropy(domain)

    return [
        url_len,
        domain_len,
        dot_count,
        hyphen_count,
        at_count,
        digit_count,
        digit_ratio,
        has_https,
        has_ip,
        has_punycode,
        has_susp_tld,
        domain_cred_kw,
        path_cred_kw,
        is_official,
        brand_in_unofficial_domain,
        brand_plus_cred_in_domain,
        subdomain_depth,
        entropy,
    ]


def load_model():
    if os.path.exists(MODEL_PATH):
        with open(MODEL_PATH, "rb") as f:
            return pickle.load(f)
    # Fallback minimal bootstrap if train_dataset.py hasn't been run yet
    from train_dataset import build_and_train
    return build_and_train(fetch_live_feeds=False)


MODEL_BUNDLE = load_model()


def predict_url_ml(url: str) -> dict:
    features = np.array([extract_url_features(url)])
    clf: RandomForestClassifier = MODEL_BUNDLE["model"]
    proba = clf.predict_proba(features)[0][1]
    prob_pct = round(float(proba) * 100, 1)

    return {
        "ml_probability": prob_pct,
        "ml_verdict": "PHISHING" if prob_pct >= 50.0 else "LEGITIMATE",
        "model_name": f"Random Forest ({MODEL_BUNDLE.get('dataset_size', 200)} URLs, 18 Features)",
        "model_accuracy": MODEL_BUNDLE["accuracy"],
    }