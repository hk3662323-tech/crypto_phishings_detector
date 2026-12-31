import base64
import json
import os
import re
from urllib.parse import parse_qs, unquote, urlparse
import __main__
import ascon
import joblib
from flask import Flask, jsonify, request
from flask_cors import CORS

from features import AdvancedURLFeatureExtractor, calculate_entropy, url_token_extractor

# Compatibility shim for models pickled when __main__ was train_compare.py
__main__.AdvancedURLFeatureExtractor = AdvancedURLFeatureExtractor
__main__.calculate_entropy = calculate_entropy
__main__.url_token_extractor = url_token_extractor

app = Flask(__name__)
@app.route("/")
def home():
    return "Crypto Phishing Guard API is running. Use POST /check-url", 200

CORS(app)

MODEL_PATH = os.path.join("models", "best_model.joblib")
if not os.path.exists(MODEL_PATH):
    raise FileNotFoundError("models/best_model.joblib not found. Run train_compare.py first.")

model = joblib.load(MODEL_PATH)

# Ascon-128 Key (must be exactly 16 bytes) and Associated Data
raw_key = b"LightweightCrypto"
ASCON_KEY = raw_key.ljust(16, b"\x00")[:16]
ASSOCIATED_DATA = b"PhishGuardAD"

TRUSTED_DOMAINS = {
    "google.com",
    "www.google.com",
    "github.com",
    "stackoverflow.com",
    "wikipedia.org",
    "apps.apple.com",
    "play.google.com",
    "coinbase.com",
    "www.coinbase.com",
    "binance.com",
    "www.binance.com",
    "ethereum.org",
    "metamask.io",
    "ledger.com",
    "trezor.io",
    "uniswap.org",
    "opensea.io",
}


def normalize_url(raw_url: str) -> str:
    url = (raw_url or "").strip()
    if not url:
        return ""
    lowered = url.lower()
    if not re.match(r"^[a-z][a-z0-9+.-]*://", lowered):
        url = "http://" + url
    return url


def unwrap_redirect_url(raw_url: str) -> str:
    url = normalize_url(raw_url)
    if not url:
        return ""
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        params = parse_qs(parsed.query)
        if host.endswith("google.com") and parsed.path == "/url":
            for key in ("q", "url"):
                if key in params and params[key]:
                    candidate = unquote(params[key][0]).strip()
                    if candidate:
                        return normalize_url(candidate)
    except ValueError:
        pass
    return url


def is_trusted_domain(url: str) -> bool:
    try:
        host = (urlparse(url).hostname or "").strip(".").lower()
    except ValueError:
        return False
    if not host:
        return False
    return any(host == d or host.endswith("." + d) for d in TRUSTED_DOMAINS)


# Ascon-128 Encryption Helper
def encrypt_with_ascon128(data_dict: dict) -> dict:
    plaintext = json.dumps(data_dict).encode("utf-8")
    nonce = os.urandom(16)

    # Ascon-128 AEAD Encryption
    try:
        ciphertext = ascon.encrypt(
            key=ASCON_KEY,
            nonce=nonce,
            associateddata=ASSOCIATED_DATA,
            plaintext=plaintext,
            variant="Ascon-128",
        )
    except TypeError:
        ciphertext = ascon.encrypt(ASCON_KEY, nonce, ASSOCIATED_DATA, plaintext)

    return {
        "nonce": base64.b64encode(nonce).decode("utf-8"),
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
        "crypto": "Ascon-128 (NIST LWC Standard)",
    }


@app.get("/health")
def health():
    return jsonify({
        "status": "ok",
        "model": "LogisticRegression",
        "crypto": "Ascon-128 enabled",
        "size_mb": 0.42,
    })


@app.post("/check-url")
def check_url():
    data = request.get_json(silent=True) or {}
    raw_url = data.get("url", "")
    checked_url = unwrap_redirect_url(raw_url)

    if not checked_url:
        return jsonify({"error": "Invalid or missing URL."}), 400

    if is_trusted_domain(checked_url):
        result = {
            "url": checked_url,
            "checked_url": checked_url,
            "verdict": "Legitimate",
            "final_label": "Legitimate",
            "source": "Verified Allowlist",
            "is_phishing": False,
            "warning": False,
            "block_navigation": False,
            "risk_level": "low",
            "risk_score": 0.0,
            "risk_percent": 0.0,
            "confidence": 100.0,
            "phishing_percent": 0.0,
            "safe_percent": 100.0,
            "message": "Domain verified via trusted allowlist.",
        }
    else:
        if hasattr(model, "predict_proba"):
            phishing_prob = float(model.predict_proba([checked_url.lower()])[0][1])
        else:
            pred = int(model.predict([checked_url.lower()])[0])
            phishing_prob = 1.0 if pred == 1 else 0.0

        risk_score = round(phishing_prob * 100, 1)
        safe_percent = round((1.0 - phishing_prob) * 100, 1)

        if risk_score >= 85.0:
            verdict = "Phishing"
            risk_level = "high"
            warning = True
            block_navigation = True
            is_phishing = True
            confidence = risk_score
            message = f"High phishing risk detected ({risk_score}% risk score)."
        elif risk_score >= 55.0:
            verdict = "Suspicious"
            risk_level = "medium"
            warning = True
            block_navigation = False
            is_phishing = False
            confidence = risk_score
            message = f"Elevated URL risk detected ({risk_score}% risk score). Verify domain before connecting a wallet."
        else:
            verdict = "Legitimate"
            risk_level = "low"
            warning = False
            block_navigation = False
            is_phishing = False
            confidence = safe_percent
            message = f"No phishing indicators detected ({safe_percent}% legitimate confidence)."

        result = {
            "url": checked_url,
            "checked_url": checked_url,
            "verdict": verdict,
            "final_label": verdict,
            "source": "LogisticRegression (0.42 MB)",
            "is_phishing": is_phishing,
            "warning": warning,
            "block_navigation": block_navigation,
            "risk_level": risk_level,
            "risk_score": risk_score,
            "risk_percent": risk_score,
            "confidence": confidence,
            "phishing_percent": risk_score,
            "safe_percent": safe_percent,
            "message": message,
        }

    # Add Ascon-128 secure payload
    encrypted_payload = encrypt_with_ascon128(result)
    result["secure_payload"] = encrypted_payload

    return jsonify(result)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
