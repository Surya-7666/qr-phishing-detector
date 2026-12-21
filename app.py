import datetime
import hashlib
import json
import os
import re
import socket
import sqlite3
import ssl
from urllib.parse import urlparse, parse_qs, unquote

import cv2
import numpy as np
import requests
from bs4 import BeautifulSoup
from flask import Flask, render_template, request, jsonify, abort

try:
    import whois as python_whois
except ImportError:
    python_whois = None

from ml_detector import predict_url_ml, MODEL_BUNDLE, OFFICIAL_DOMAINS, get_root_domain

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # 10 MB
DB_PATH = "qr_shield.db"
VIRUSTOTAL_API_KEY = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()

TRUSTED_UPI_HANDLES = {
    "okaxis", "okicici", "oksbi", "okhdfcbank", "ybl", "ibl", "axl",
    "paytm", "ptyes", "ptaxis", "pthdfcbank", "upi", "apl", "fbl",
    "sbi", "icici", "hdfcbank", "axisbank", "kotak", "indus",
    "barodampay", "cnrb", "unionbank", "idbi", "federal", "rbl",
    "yesbank", "airtel", "jio", "freecharge", "mobikwik", "amazonpay",
    "naviaxis", "sliceaxis"
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "is.gd",
    "cutt.ly", "shorturl.at", "ow.ly", "tiny.cc", "buff.ly", "rebrand.ly"
}

SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".buzz",
    ".club", ".online", ".site", ".work", ".click", ".loan", ".win", ".icu"
}

BRAND_KEYWORDS = [
    "facebook", "fb", "insta", "instagram", "whatsapp", "gmail",
    "paypal", "google", "sbi", "hdfc", "icici", "axis", "paytm",
    "phonepe", "gpay", "amazon", "flipkart", "microsoft", "apple",
    "netflix", "uidai", "irctc", "npci", "bhim"
]

DOMAIN_CREDENTIAL_KEYWORDS = [
    "login", "logins", "signin", "verify", "kyc", "secure", "account", "auth"
]

PHISHING_URL_KEYWORDS = [
    "login", "logins", "signin", "verify", "update", "kyc", "secure", "account",
    "banking", "wallet", "password", "otp", "confirm", "suspend", "claim", "free"
]

SCAM_UPI_KEYWORDS = [
    "refund", "cashback", "claim", "prize", "lottery", "kyc",
    "verify", "urgent", "support", "reward", "winner", "bonus"
]

MERCHANT_WORDS = [
    "store", "mart", "shop", "traders", "enterprises", "medical",
    "pharmacy", "hotel", "cafe", "restaurant", "fuels", "petrol", "mall"
]


# ---------------------------------------------------------------------------
# SQLite Database Initialization (Scan History + Community Scam Vault)
# ---------------------------------------------------------------------------
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            payload_type TEXT NOT NULL,
            raw_data TEXT NOT NULL,
            target_entity TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            ml_probability REAL,
            risk_level TEXT NOT NULL,
            report_json TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS scam_vault (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            indicator TEXT UNIQUE NOT NULL,
            indicator_type TEXT NOT NULL,
            reason TEXT NOT NULL,
            report_count INTEGER NOT NULL DEFAULT 1,
            reported_at TEXT NOT NULL
        );
        """
    )
    conn.commit()
    conn.close()


init_db()


def ist_now_str() -> str:
    ist = datetime.timezone(datetime.timedelta(hours=5, minutes=30))
    return datetime.datetime.now(ist).strftime("%Y-%m-%d %I:%M:%S %p IST")


def check_community_vault(indicator: str):
    if not indicator:
        return None
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM scam_vault WHERE LOWER(indicator) = LOWER(?)", (indicator.strip(),)
    ).fetchone()
    conn.close()
    return dict(row) if row else None


# ---------------------------------------------------------------------------
# OpenCV QR Decoding & Sticker Tampering Forensics
# ---------------------------------------------------------------------------
def levenshtein_distance(s1: str, s2: str) -> int:
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)
    prev_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        curr_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = prev_row[j + 1] + 1
            deletions = curr_row[j] + 1
            substitutions = prev_row[j] + (c1 != c2)
            curr_row.append(min(insertions, deletions, substitutions))
        prev_row = curr_row
    return prev_row[-1]


def check_physical_sticker_tampering(img: np.ndarray, points) -> dict:
    if points is None:
        return {"tampered_suspected": False, "note": "Standard QR framing detected."}

    pts = points.reshape(-1, 2).astype(np.int32)
    x, y, w, h = cv2.boundingRect(pts)
    img_h, img_w = img.shape[:2]

    pad_x, pad_y = int(w * 0.22), int(h * 0.22)
    x1, y1 = max(0, x - pad_x), max(0, y - pad_y)
    x2, y2 = min(img_w, x + w + pad_x), min(img_h, y + h + pad_y)

    roi = img[y1:y2, x1:x2]
    if roi.size == 0:
        return {"tampered_suspected": False, "note": "Standard QR framing detected."}

    gray = cv2.cvtColor(roi, cv2.COLOR_BGR2GRAY)
    edges = cv2.Canny(gray, 80, 200)
    contours, _ = cv2.findContours(edges, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)

    qr_area = float(w * h)
    outer_rect_count = 0
    for cnt in contours:
        area = cv2.contourArea(cnt)
        if qr_area * 1.15 < area < qr_area * 2.4:
            peri = cv2.arcLength(cnt, True)
            approx = cv2.approxPolyDP(cnt, 0.03 * peri, True)
            if len(approx) == 4:
                outer_rect_count += 1

    if outer_rect_count >= 1:
        return {
            "tampered_suspected": True,
            "note": "Secondary outer rectangular border detected around QR — verify physically that a fake sticker was not pasted over an original standee."
        }
    return {"tampered_suspected": False, "note": "No secondary sticker overlay edge detected."}


def decode_qr_from_bytes(image_bytes: bytes):
    np_arr = np.frombuffer(image_bytes, np.uint8)
    img = cv2.imdecode(np_arr, cv2.IMREAD_COLOR)
    if img is None:
        return None, None

    detector = cv2.QRCodeDetector()

    data, points, _ = detector.detectAndDecode(img)
    if data:
        return data.strip(), check_physical_sticker_tampering(img, points)

    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    _, thresh = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    data, points, _ = detector.detectAndDecode(thresh)
    if data:
        return data.strip(), check_physical_sticker_tampering(img, points)

    h, w = gray.shape
    if min(h, w) < 450:
        upscaled = cv2.resize(gray, (w * 2, h * 2), interpolation=cv2.INTER_CUBIC)
        data, points, _ = detector.detectAndDecode(upscaled)
        if data:
            return data.strip(), check_physical_sticker_tampering(img, points)

    return None, None


# ---------------------------------------------------------------------------
# Zero-Click HTML Form, SSL Certificate, WHOIS Age & Threat Feed
# ---------------------------------------------------------------------------
def inspect_ssl_certificate(domain: str) -> dict:
    if not domain or re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain):
        return {"status": "No Domain SSL", "issuer": "N/A", "risk_bump": 0, "finding": None}

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=3.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                issuer_dict = dict(x[0] for x in cert.get("issuer", []))
                issuer = issuer_dict.get("organizationName") or issuer_dict.get("commonName") or "Verified CA"
                not_after = cert.get("notAfter", "")
                return {
                    "status": f"Valid TLS ({issuer})",
                    "issuer": issuer,
                    "expires": not_after,
                    "risk_bump": 0,
                    "finding": None,
                }
    except ssl.SSLCertVerificationError:
        return {
            "status": "Invalid / Self-Signed SSL",
            "issuer": "Untrusted",
            "risk_bump": 35,
            "finding": "SSL Certificate verification failed (self-signed or domain mismatch) — strong phishing indicator."
        }
    except Exception:
        return {
            "status": "Unavailable / Unreachable",
            "issuer": "N/A",
            "risk_bump": 0,
            "finding": None,
        }


def inspect_domain_age_whois(domain: str) -> dict:
    if not domain or re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain):
        return {"age_label": "Raw IP (No Registration)", "risk_bump": 0, "finding": None}

    root_domain = get_root_domain(domain)
    creation_date = None

    if python_whois is not None:
        try:
            w = python_whois.whois(root_domain)
            cd = w.creation_date
            if isinstance(cd, list):
                cd = cd[0]
            if isinstance(cd, datetime.datetime):
                creation_date = cd.replace(tzinfo=None)
        except Exception:
            pass

    if creation_date is None:
        try:
            r = requests.get(f"https://rdap.org/domain/{root_domain}", timeout=3.0)
            if r.status_code == 200:
                events = r.json().get("events", [])
                for ev in events:
                    if ev.get("eventAction") == "registration":
                        dt_str = ev.get("eventDate", "")[:19]
                        creation_date = datetime.datetime.strptime(dt_str, "%Y-%m-%dT%H:%M:%S")
                        break
        except Exception:
            pass

    if creation_date is None:
        return {"age_label": "Private / Unavailable", "risk_bump": 0, "finding": None}

    now_utc = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    age_days = max(0, (now_utc - creation_date).days)
    if age_days < 30:
        return {
            "age_label": f"{age_days} days old (NEW DOMAIN)",
            "risk_bump": 30,
            "finding": f"Newly registered domain ({age_days} days old) — throwaway domains under 30 days are heavily used in phishing."
        }
    years = round(age_days / 365.25, 1)
    return {
        "age_label": f"{age_days} days (~{years} yrs)",
        "risk_bump": 0,
        "finding": None,
    }


def zero_click_html_and_threat_scan(url: str) -> dict:
    form_status = "No credential forms detected"
    page_title = "Not fetched"
    risk_bump = 0
    findings = []

    try:
        resp = requests.get(
            url,
            timeout=3.5,
            headers={"User-Agent": "Mozilla/5.0 QR-Shield-Sandbox/2.0"},
            allow_redirects=True,
        )
        content_type = resp.headers.get("Content-Type", "")
        if "text/html" in content_type:
            soup = BeautifulSoup(resp.text[:150000], "html.parser")
            if soup.title and soup.title.string:
                page_title = soup.title.string.strip()[:70]

            pw_inputs = soup.find_all("input", {"type": lambda t: t and t.lower() == "password"})
            sensitive_inputs = []
            for inp in soup.find_all("input"):
                attrs = " ".join([
                    str(inp.get("name", "")),
                    str(inp.get("id", "")),
                    str(inp.get("placeholder", "")),
                ]).lower()
                if any(k in attrs for k in ["otp", "pin", "cvv", "card", "aadhaar", "pan", "password"]):
                    sensitive_inputs.append(attrs.strip()[:25])

            if pw_inputs or sensitive_inputs:
                risk_bump += 25
                form_status = f"Credential Form Detected ({len(pw_inputs)} password, {len(sensitive_inputs)} sensitive fields)"
                findings.append(
                    "Zero-Click Sandbox Alert: Destination webpage contains password/OTP/card input fields."
                )
            else:
                form_status = "Clean (No password/OTP fields)"
    except Exception:
        form_status = "Unreachable / Offline host"

    vt_status = "Local Engine + Community Vault Active"
    if VIRUSTOTAL_API_KEY:
        try:
            import base64
            url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
            vt_resp = requests.get(
                f"https://www.virustotal.com/api/v3/urls/{url_id}",
                headers={"x-apikey": VIRUSTOTAL_API_KEY},
                timeout=3.5,
            )
            if vt_resp.status_code == 200:
                stats = vt_resp.json()["data"]["attributes"]["last_analysis_stats"]
                malicious = stats.get("malicious", 0)
                vt_status = f"VirusTotal: {malicious} vendor flag(s)"
                if malicious > 0:
                    risk_bump += 45
                    findings.append(f"VirusTotal Threat Feed Alert: {malicious} security vendor(s) flagged this URL as malicious.")
        except Exception:
            vt_status = "VirusTotal timeout (Fallback active)"

    return {
        "page_title": page_title,
        "html_form_scan": form_status,
        "threat_feed": vt_status,
        "risk_bump": risk_bump,
        "findings": findings,
    }


def unroll_redirects(url: str) -> tuple[str, list[str]]:
    chain = [url]
    try:
        resp = requests.get(
            url,
            allow_redirects=True,
            timeout=3.5,
            headers={"User-Agent": "Mozilla/5.0 QR-Shield/2.0"},
            stream=True,
        )
        chain = [r.url for r in resp.history] + [resp.url]
        resp.close()
        return resp.url, chain
    except Exception:
        return url, chain


# ---------------------------------------------------------------------------
# URL, UPI & Plain-Text Analyzers
# ---------------------------------------------------------------------------
def classify_score(score: int) -> str:
    if score >= 50:
        return "DANGEROUS"
    if score >= 20:
        return "SUSPICIOUS"
    return "SAFE"


def analyze_url(raw_url: str) -> dict:
    heuristic_score = 0
    findings = []

    normalized = raw_url if raw_url.startswith(("http://", "https://")) else f"http://{raw_url}"
    parsed_initial = urlparse(normalized)
    initial_domain = parsed_initial.netloc.lower().split(":")[0]

    final_url = normalized
    redirect_chain = [normalized]
    if initial_domain in URL_SHORTENERS:
        heuristic_score += 25
        findings.append(f"URL shortener detected ({initial_domain}) — hides the true destination.")
        final_url, redirect_chain = unroll_redirects(normalized)
        if len(redirect_chain) > 1:
            findings.append(f"Redirected across {len(redirect_chain) - 1} hop(s) to: {final_url}")

    parsed = urlparse(final_url)
    scheme = parsed.scheme.lower()
    domain = parsed.netloc.lower().split(":")[0]
    if "@" in domain:
        domain = domain.split("@")[-1]
    root_domain = get_root_domain(domain)
    is_official_site = root_domain in OFFICIAL_DOMAINS
    full_lower = final_url.lower()

    # Community Blacklist Vault Check
    vault_hit = check_community_vault(domain)
    community_flagged = False
    if vault_hit:
        community_flagged = True
        heuristic_score += 55
        findings.insert(
            0,
            f"COMMUNITY BLACKLISTED DOMAIN: Flagged {vault_hit['report_count']} time(s) by users ({vault_hit['reason']})."
        )

    if scheme != "https":
        heuristic_score += 25
        findings.append("Unencrypted HTTP connection (missing HTTPS/TLS security).")

    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain):
        heuristic_score += 45
        findings.append("Uses a raw IP address instead of a registered domain name.")

    if "@" in parsed.netloc:
        heuristic_score += 45
        findings.append("Contains '@' symbol in URL authority — classic technique to mask real domain.")

    if "xn--" in domain:
        heuristic_score += 40
        findings.append("Internationalized Punycode ('xn--') domain detected — possible homograph attack.")

    for tld in SUSPICIOUS_TLDS:
        if domain.endswith(tld):
            heuristic_score += 25
            findings.append(f"High-risk top-level domain ({tld}) commonly abused in phishing campaigns.")
            break

    dot_count = domain.count(".")
    if dot_count >= 3:
        heuristic_score += 20
        findings.append(f"Excessive subdomain nesting ({dot_count} dots) often used to imitate official portals.")

    if not is_official_site:
        domain_labels = [p for p in re.split(r"[.-]", domain) if p not in {"www", "com", "in", "org", "net", "co"}]
        for label in domain_labels:
            for brand in BRAND_KEYWORDS:
                if label == brand:
                    continue
                dist = levenshtein_distance(label, brand)
                if (len(brand) >= 4 and dist == 1) or (brand in label and label != brand):
                    heuristic_score += 35
                    findings.append(f"Domain segment '{label}' closely mimics trusted brand '{brand}'.")
                    break

        domain_cred_hits = [kw for kw in DOMAIN_CREDENTIAL_KEYWORDS if kw in domain]
        if domain_cred_hits:
            heuristic_score += 35
            findings.append(
                f"Credential action keyword ({', '.join(domain_cred_hits)}) embedded directly inside the domain name."
            )

        matched_kw = [kw for kw in PHISHING_URL_KEYWORDS if kw in full_lower]
        if matched_kw:
            heuristic_score += min(25, len(matched_kw) * 10)
            findings.append(f"Contains sensitive action keywords: {', '.join(matched_kw[:4])}.")

    # Deep Inspections (SSL, WHOIS Domain Age, Zero-Click HTML Form & Threat Feed)
    ssl_info = inspect_ssl_certificate(domain) if scheme == "https" else {
        "status": "None (HTTP)", "issuer": "None", "risk_bump": 0, "finding": None
    }
    whois_info = inspect_domain_age_whois(domain)
    sandbox_info = zero_click_html_and_threat_scan(final_url)

    heuristic_score += ssl_info["risk_bump"] + whois_info["risk_bump"] + sandbox_info["risk_bump"]
    if ssl_info["finding"]:
        findings.append(ssl_info["finding"])
    if whois_info["finding"]:
        findings.append(whois_info["finding"])
    if not is_official_site:
        findings.extend(sandbox_info["findings"])

    # Hybrid Machine Learning Classification (Random Forest)
    ml_result = predict_url_ml(final_url)
    ml_prob = ml_result["ml_probability"]
    ml_score_int = int(round(ml_prob))

    blended = int(round(max(heuristic_score, ml_score_int, (heuristic_score * 0.6) + (ml_prob * 0.4))))
    final_score = min(100, blended)

    if not findings:
        findings.append("Uses HTTPS with a clean domain structure and low ML phishing probability.")

    return {
        "payload_type": "WEBSITE_URL",
        "risk_score": final_score,
        "risk_level": classify_score(final_score),
        "target_entity": domain or raw_url,
        "community_flagged": community_flagged,
        "ml_analysis": ml_result,
        "deep_inspection": {
            "ssl_certificate": ssl_info["status"],
            "domain_age_whois": whois_info["age_label"],
            "zero_click_html_scan": sandbox_info["html_form_scan"],
            "page_title": sandbox_info["page_title"],
            "threat_intelligence": sandbox_info["threat_feed"],
        },
        "details": {
            "initial_url": raw_url,
            "final_url": final_url,
            "domain": domain,
            "protocol": scheme.upper(),
            "redirect_hops": len(redirect_chain) - 1,
        },
        "findings": findings,
    }


def analyze_upi(raw_data: str) -> dict:
    score = 0
    findings = []

    parsed = urlparse(raw_data)
    params = parse_qs(parsed.query)

    upi_id = unquote(params.get("pa", [""])[0]).strip()
    payee_name = unquote(params.get("pn", ["Not specified"])[0]).strip()
    amount = unquote(params.get("am", ["Not specified"])[0]).strip()
    currency = unquote(params.get("cu", ["INR"])[0]).strip()
    note = unquote(params.get("tn", ["None"])[0]).strip()
    merchant_code = unquote(params.get("mc", ["None"])[0]).strip()

    vault_hit = check_community_vault(upi_id)
    community_flagged = False
    if vault_hit:
        community_flagged = True
        score += 60
        findings.insert(
            0,
            f"COMMUNITY BLACKLISTED UPI ID: Reported {vault_hit['report_count']} time(s) as fraud ({vault_hit['reason']})."
        )

    if "@" not in upi_id:
        score += 50
        findings.append("Malformed UPI ID (missing '@' bank handle).")
    else:
        handle = upi_id.split("@")[-1].lower()
        if handle not in TRUSTED_UPI_HANDLES:
            score += 30
            findings.append(f"Unrecognized UPI PSP handle '@{handle}' — verify before authorizing payment.")

    combined_text = f"{upi_id} {payee_name} {note}".lower()
    scam_hits = [kw for kw in SCAM_UPI_KEYWORDS if kw in combined_text]
    if scam_hits:
        score += 45
        findings.append(
            f"Refund/Cashback Scam Alert ({', '.join(scam_hits)}): scanning a UPI QR sends money OUT of your account, never receives money."
        )

    if amount != "Not specified" and amount != "":
        score += 20
        findings.append(f"Locked payment amount ({currency} {amount}) embedded in QR — verify before entering UPI PIN.")

    if any(word in payee_name.lower() for word in MERCHANT_WORDS) and merchant_code == "None":
        score += 20
        findings.append("Payee name claims to be a store/business, but Merchant Category Code (mc) is missing (personal UPI handle).")

    score = min(100, score)
    if not findings:
        findings.append("Valid UPI payment structure. Confirm Payee Name matches the recipient before entering your UPI PIN.")

    return {
        "payload_type": "UPI_PAYMENT",
        "risk_score": score,
        "risk_level": classify_score(score),
        "target_entity": upi_id or "Unknown UPI",
        "community_flagged": community_flagged,
        "ml_analysis": None,
        "deep_inspection": {
            "upi_handle_status": "Verified PSP Handle" if ("@" in upi_id and upi_id.split("@")[-1].lower() in TRUSTED_UPI_HANDLES) else "Unverified / Unknown Handle",
            "merchant_category_code": merchant_code if merchant_code != "None" else "Absent (Personal Account)",
            "community_vault": "FLAGGED SCAM ID" if community_flagged else "Clean (No prior user reports)",
        },
        "details": {
            "upi_id": upi_id or "Missing",
            "payee_name": payee_name,
            "amount": f"{currency} {amount}" if amount != "Not specified" else "User-entered",
            "transaction_note": note,
            "merchant_code": merchant_code,
        },
        "findings": findings,
    }


def analyze_plain_text(raw_data: str) -> dict:
    score = 0
    findings = []

    url_match = re.search(r"(https?://\S+|www\.\S+)", raw_data, re.IGNORECASE)
    if url_match:
        result = analyze_url(url_match.group(0))
        result["findings"].insert(0, "Embedded URL extracted from plain-text QR payload.")
        return result

    if raw_data.lower().startswith(("smsto:", "sms:", "tel:")):
        score += 30
        findings.append("Triggers a phone call or SMS message — verify recipient number before sending.")
    else:
        findings.append("Plain text QR payload with no executable link or payment URI.")

    return {
        "payload_type": "TEXT_PAYLOAD",
        "risk_score": score,
        "risk_level": classify_score(score),
        "target_entity": "Plain Text",
        "community_flagged": False,
        "ml_analysis": None,
        "deep_inspection": {
            "payload_format": "Static Text / Non-URI",
            "character_count": str(len(raw_data)),
        },
        "details": {
            "content_length": f"{len(raw_data)} characters",
        },
        "findings": findings,
    }


def process_qr_image_bytes(image_bytes: bytes) -> dict:
    """Reusable pipeline called by Web UI, Chrome Extension, and Telegram Bot."""
    raw_data, tamper_info = decode_qr_from_bytes(image_bytes)
    if not raw_data:
        return {"success": False, "error": "No readable QR code detected. Try a clearer, well-lit image."}

    lower_data = raw_data.lower()
    if lower_data.startswith("upi://"):
        analysis = analyze_upi(raw_data)
    elif lower_data.startswith(("http://", "https://", "www.")):
        analysis = analyze_url(raw_data)
    else:
        analysis = analyze_plain_text(raw_data)

    if tamper_info and tamper_info.get("tampered_suspected"):
        analysis["risk_score"] = min(100, analysis["risk_score"] + 15)
        analysis["risk_level"] = classify_score(analysis["risk_score"])
        analysis["findings"].append(tamper_info["note"])

    sha256_hash = hashlib.sha256(raw_data.encode("utf-8")).hexdigest()
    timestamp = ist_now_str()
    ml_prob = analysis["ml_analysis"]["ml_probability"] if analysis["ml_analysis"] else None

    result_payload = {
        "success": True,
        "timestamp": timestamp,
        "sha256": sha256_hash,
        "raw_data": raw_data,
        "tamper_check": tamper_info,
        **analysis,
    }

    conn = get_db()
    cur = conn.execute(
        """
        INSERT INTO scans (timestamp, sha256, payload_type, raw_data, target_entity, risk_score, ml_probability, risk_level, report_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            timestamp,
            sha256_hash,
            analysis["payload_type"],
            raw_data,
            analysis["target_entity"],
            analysis["risk_score"],
            ml_prob,
            analysis["risk_level"],
            json.dumps(result_payload),
        ),
    )
    scan_id = cur.lastrowid
    conn.commit()
    conn.close()

    result_payload["scan_id"] = scan_id
    return result_payload


# ---------------------------------------------------------------------------
# Flask Routes
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    return render_template("index.html", ml_accuracy=MODEL_BUNDLE["accuracy"])


@app.route("/scan", methods=["POST"])
def scan_qr():
    if "qr_image" not in request.files:
        return jsonify({"success": False, "error": "No QR image uploaded."}), 400
    file = request.files["qr_image"]
    if not file or file.filename == "":
        return jsonify({"success": False, "error": "Please select an image file."}), 400

    result = process_qr_image_bytes(file.read())
    status_code = 200 if result.get("success") else 422
    return jsonify(result), status_code


@app.route("/api/dashboard", methods=["GET"])
def api_dashboard():
    conn = get_db()
    total_scans = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
    threats_blocked = conn.execute(
        "SELECT COUNT(*) FROM scans WHERE risk_level IN ('DANGEROUS', 'SUSPICIOUS')"
    ).fetchone()[0]
    vault_count = conn.execute("SELECT COUNT(*) FROM scam_vault").fetchone()[0]

    recent_rows = conn.execute(
        "SELECT id, timestamp, payload_type, target_entity, risk_score, risk_level FROM scans ORDER BY id DESC LIMIT 10"
    ).fetchall()
    vault_rows = conn.execute(
        "SELECT indicator, indicator_type, reason, report_count, reported_at FROM scam_vault ORDER BY id DESC LIMIT 10"
    ).fetchall()
    conn.close()

    return jsonify({
        "stats": {
            "total_scans": total_scans,
            "threats_blocked": threats_blocked,
            "vault_count": vault_count,
            "ml_accuracy": MODEL_BUNDLE["accuracy"],
        },
        "recent_scans": [dict(r) for r in recent_rows],
        "scam_vault": [dict(v) for v in vault_rows],
    })


@app.route("/api/report", methods=["POST"])
def api_report_scam():
    data = request.get_json(silent=True) or {}
    indicator = str(data.get("indicator", "")).strip()
    indicator_type = str(data.get("indicator_type", "UNKNOWN")).strip()
    reason = str(data.get("reason", "Reported by user as fraudulent QR")).strip()

    if not indicator or indicator == "Plain Text":
        return jsonify({"success": False, "error": "No valid UPI ID or domain to blacklist."}), 400

    conn = get_db()
    existing = conn.execute(
        "SELECT id, report_count FROM scam_vault WHERE LOWER(indicator) = LOWER(?)", (indicator,)
    ).fetchone()

    if existing:
        conn.execute(
            "UPDATE scam_vault SET report_count = report_count + 1, reported_at = ? WHERE id = ?",
            (ist_now_str(), existing["id"]),
        )
    else:
        conn.execute(
            "INSERT INTO scam_vault (indicator, indicator_type, reason, report_count, reported_at) VALUES (?, ?, ?, 1, ?)",
            (indicator, indicator_type, reason, ist_now_str()),
        )
    conn.commit()
    conn.close()
    return jsonify({"success": True, "message": f"'{indicator}' added to Community Scam Blacklist."})


@app.route("/forensic-report/<int:scan_id>")
def forensic_report(scan_id: int):
    conn = get_db()
    row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    conn.close()
    if not row:
        abort(404)

    report_data = json.loads(row["report_json"])
    report_data["scan_id"] = row["id"]
    return render_template("forensic_report.html", report=report_data)


if __name__ == "__main__":
    app.run(debug=True, port=5000)