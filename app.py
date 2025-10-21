# app.py - DefenSys AI URL & Document Scanner (PDFiD removed)
import streamlit as st
import pandas as pd
import re
import pickle
import os
import sqlite3
import hashlib
import socket
import ssl
import datetime
import json
from urllib.parse import urlparse
import tempfile
import requests

# Optional imports
try:
    import pyclamd
except Exception:
    pyclamd = None

try:
    from oletools.olevba import VBA_Parser
except Exception:
    VBA_Parser = None

MODEL_FILE = "rf_model.pkl"
DB_FILE = "scan_history.db"

# ===== Feature extractor (ML) =====
def extract_features(url):
    return {
        "url_length": len(url),
        "digit_count": sum(c.isdigit() for c in url),
        "special_count": len(re.findall(r"\W", url)),
        "has_ip": 1 if re.match(r"^(?:\d{1,3}\.){3}\d{1,3}", url) else 0,
        "domain_age": None
    }

# ===== Train ML model if not present =====
def train_model():
    data = pd.DataFrame({
        "url": [
            "https://www.google.com",
            "https://www.microsoft.com",
            "https://paypal.com.security-check.com",
            "http://192.168.0.1/login",
            "https://login.bankofamerica.com.verify-session.org",
            "http://45.155.205.100/secureupdate"
        ],
        "label": [
            "safe", "safe",
            "suspicious",
            "malicious",
            "suspicious",
            "malicious"
        ]
    })
    X = data["url"].apply(lambda u: pd.Series(extract_features(u))).fillna(0)
    y = data["label"]
    from sklearn.ensemble import RandomForestClassifier
    model = RandomForestClassifier(n_estimators=200, random_state=42)
    model.fit(X, y)
    with open(MODEL_FILE, "wb") as f:
        pickle.dump(model, f)

if not os.path.exists(MODEL_FILE):
    train_model()

with open(MODEL_FILE, "rb") as f:
    model = pickle.load(f)

# ===== SQLite DB =====
def init_db():
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT,
            verdict TEXT,
            confidence REAL,
            indicators TEXT,
            timestamp TEXT
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS ip_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT,
            ip TEXT,
            timestamp TEXT
        )
    """)
    conn.commit()
    conn.close()

def log_scan(url, verdict, confidence, indicators):
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute("INSERT INTO scans (url, verdict, confidence, indicators, timestamp) VALUES (?, ?, ?, ?, ?)",
              (url, verdict, float(confidence), json.dumps(indicators), datetime.datetime.utcnow().isoformat()))
    conn.commit()
    conn.close()

def fetch_scans(limit=10):
    conn = sqlite3.connect(DB_FILE)
    df = pd.read_sql_query("SELECT url, verdict, confidence, indicators, timestamp FROM scans ORDER BY id DESC LIMIT ?", conn, params=(limit,))
    conn.close()
    if not df.empty:
        df['indicators'] = df['indicators'].apply(lambda j: json.dumps(json.loads(j), indent=2) if j else "")
    return df

init_db()

# ===== TLS certificate info =====
def get_cert_info(host, port=443, timeout=5):
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
        subject = dict(x[0] for x in cert.get('subject', ())) if cert.get('subject') else {}
        san = cert.get('subjectAltName', ())
        issuer = dict(x[0] for x in cert.get('issuer', ())) if cert.get('issuer') else {}
        not_after = cert.get('notAfter')
        expiry = None
        if not_after:
            try:
                expiry = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
            except Exception:
                try:
                    expiry = datetime.datetime.strptime(not_after, "%Y%m%d%H%M%SZ")
                except Exception:
                    expiry = not_after
        return {'subject': subject,'issuer': issuer,'san': san,'expiry': expiry}
    except Exception as e:
        return {"error": str(e)}

# ===== Document detection =====
def detect_document(url_or_path):
    try:
        if os.path.exists(url_or_path):
            ext = url_or_path.split('.')[-1].lower()
            if ext in ['pdf', 'doc', 'docx', 'xls', 'xlsx', 'zip']:
                return ext
            return "unknown"
        else:
            r = requests.head(url_or_path, allow_redirects=True, timeout=5)
            content_type = r.headers.get("Content-Type", "").lower()
            if "pdf" in content_type:
                return "pdf"
            elif "word" in content_type or "msword" in content_type:
                return "word"
            elif "excel" in content_type or "spreadsheetml" in content_type:
                return "excel"
            elif "zip" in content_type:
                return "zip"
            else:
                return "unknown"
    except Exception as e:
        return f"error: {e}"

# ===== Malware scan via ClamAV =====
def scan_file_virus(path_or_url):
    if pyclamd is None:
        return {"error": "pyclamd not installed"}
    try:
        if os.path.exists(path_or_url):
            tmp_path = path_or_url
        else:
            with tempfile.NamedTemporaryFile(delete=False) as tmp:
                r = requests.get(path_or_url, stream=True, timeout=10)
                for chunk in r.iter_content(chunk_size=8192):
                    tmp.write(chunk)
                tmp_path = tmp.name
        cd = pyclamd.ClamdNetworkSocket()
        result = cd.scan_file(tmp_path)
        if tmp_path != path_or_url:
            os.remove(tmp_path)
        return result or "clean"
    except Exception as e:
        return {"error": str(e)}

# ===== Macros detection =====
def detect_macros(file_path):
    if VBA_Parser is None:
        return "oletools not installed"
    try:
        vbaparser = VBA_Parser(file_path)
        macros = []
        if vbaparser.detect_vba_macros():
            for (_, _, _, code) in vbaparser.extract_macros():
                macros.append(code)
        return "Yes" if macros else "No"
    except Exception as e:
        return f"error: {e}"

# ===== IP Resolution & Change Detection =====
def resolve_ip(url):
    try:
        host = urlparse(url).hostname
        if host:
            return socket.gethostbyname(host)
    except Exception:
        return None

def check_ip_change(url, current_ip):
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute("SELECT ip FROM ip_history WHERE url=? ORDER BY id DESC LIMIT 5", (url,))
    rows = c.fetchall()
    conn.close()
    previous_ips = [r[0] for r in rows]
    changed = current_ip not in previous_ips if previous_ips else False
    return changed, previous_ips

def log_ip(url, ip):
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute("INSERT INTO ip_history (url, ip, timestamp) VALUES (?, ?, ?)", 
              (url, ip, datetime.datetime.utcnow().isoformat()))
    conn.commit()
    conn.close()

# ===== Simple scoring function =====
def compute_score(indicators):
    score = 0
    reasons = []
    if indicators.get('ml_label') == 'malicious':
        score += 70; reasons.append("ML predicted MALICIOUS")
    elif indicators.get('ml_label') == 'suspicious':
        score += 30; reasons.append("ML predicted SUSPICIOUS")
    # Document/malware scoring
    doc_type = indicators.get('document_type')
    virus_scan = indicators.get('virus_scan')
    if doc_type and doc_type != "unknown":
        reasons.append(f"URL/File points to type: {doc_type}")
        if virus_scan != "clean":
            score += 100
            reasons.append(f"Virus/malware detected: {virus_scan}")
        else:
            score += 10
    # IP change scoring
    if indicators.get('ip_changed'):
        score += 30
        reasons.append(f"IP address changed frequently. Previous IPs: {indicators.get('previous_ips')}")
    # SSL grade scoring
    ssl_grade = indicators.get('ssl_grade')
    if ssl_grade and ssl_grade in ["F", "T", "M"]:
        score += 30
        reasons.append(f"Poor SSL grade: {ssl_grade}")
    return int(score), reasons

def extract_host(url):
    try:
        p = urlparse(url)
        return p.hostname
    except Exception:
        return None

# ===== Streamlit UI =====
st.set_page_config(page_title="DefenSys - AI URL & Document Scanner", page_icon="🔐", layout="centered")
st.title("🔐 DefenSys - AI URL & Document/Malware/SSL Scanner")
st.write("Scan URLs or upload PDF/Office docs for threats, malware, macros, IP changes, and SSL issues.")

url = st.text_input("Paste a URL to scan:")
uploaded_file = st.file_uploader("Or upload a PDF/Office file:", type=['pdf','doc','docx','xls','xlsx'])

if st.button("🚀 Scan Now"):
    indicators = {}

    # ML prediction for URL
    if url:
        feats = pd.DataFrame([extract_features(url)]).fillna(0)
        try:
            ml_label = model.predict(feats)[0]
            ml_conf = model.predict_proba(feats).max()
        except Exception:
            ml_label = "unknown"
            ml_conf = 0.0
        indicators['ml_label'] = ml_label
        indicators['ml_confidence'] = float(ml_conf)

        host = extract_host(url)
        # TLS info
        indicators['cert_info'] = get_cert_info(host) if host else {}
        # Document type
        doc_type = detect_document(url)
        indicators['document_type'] = doc_type
        # Virus scan
        virus_result = scan_file_virus(url) if doc_type != "unknown" else "n/a"
        indicators['virus_scan'] = virus_result
        # IP resolution
        current_ip = resolve_ip(url)
        indicators['current_ip'] = current_ip
        if current_ip:
            ip_changed, previous_ips = check_ip_change(url, current_ip)
            indicators['ip_changed'] = ip_changed
            indicators['previous_ips'] = previous_ips
            log_ip(url, current_ip)

    # File upload
    if uploaded_file:
        path = tempfile.NamedTemporaryFile(delete=False, suffix=uploaded_file.name).name
        uploaded_file.seek(0)
        with open(path, "wb") as f:
            f.write(uploaded_file.read())
        ext = uploaded_file.name.split('.')[-1].lower()
        indicators['document_type'] = ext
        # Macros
        if ext in ['doc','docx','xls','xlsx']:
            indicators['macros'] = detect_macros(path)
        # Virus
        indicators['virus_scan'] = scan_file_virus(path)

    # Compute score
    score, reasons = compute_score(indicators)
    indicators['score'] = score
    indicators['reasons'] = reasons

    # Verdict
    if score >= 100:
        verdict = "malicious"
    elif score >= 50:
        verdict = "suspicious"
    else:
        verdict = "safe"

    # Show results
    st.markdown(f"### Verdict: *{verdict.upper()}*")
    st.write(f"Score: {score}")
    st.write("Indicators / reasons:")
    for r in reasons:
        st.write(f"- {r}")
    if 'document_type' in indicators:
        st.write(f"Document type: {indicators['document_type']}")
    if 'virus_scan' in indicators:
        st.write(f"Virus scan: {indicators['virus_scan']}")
    if 'macros' in indicators:
        st.write(f"Macros detected: {indicators['macros']}")
    if indicators.get('ip_changed'):
        st.warning(f"⚠ IP changed! Previous IPs: {indicators.get('previous_ips')}")

    # Log scan
    log_scan(url or uploaded_file.name, verdict, indicators.get('ml_confidence', 0), indicators)

# Show recent scans
st.markdown("---")
st.subheader("📝 Recent Scans")
history = fetch_scans(limit=10)
if not history.empty:
    st.dataframe(history)
else:
    st.info("No scans yet.")