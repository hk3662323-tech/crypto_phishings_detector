import math
import re
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse
import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin

TRACKING_PARAMS = {
    "gclid",
    "gbraid",
    "wbraid",
    "gad_source",
    "gad_campaignid",
    "fbclid",
    "msclkid",
    "ref",
    "source",
}


def calculate_entropy(s):
    if not s:
        return 0.0
    probabilities = [float(s.count(c)) / len(s) for c in set(s)]
    return -sum(p * math.log2(p) for p in probabilities)


def strip_tracking_params(url_str: str) -> str:
    raw = str(url_str).lower().strip()
    if not raw:
        return ""
    parsed = urlparse(raw if raw.startswith(("http://", "https://")) else "http://" + raw)
    filtered = [
        (k, v)
        for k, v in parse_qsl(parsed.query, keep_blank_values=True)
        if k.lower() not in TRACKING_PARAMS and not k.lower().startswith("utm_")
    ]
    return urlunparse(parsed._replace(query=urlencode(filtered)))


class AdvancedURLFeatureExtractor(BaseEstimator, TransformerMixin):
    def fit(self, X, y=None):
        return self

    def transform(self, X):
        features = []
        malicious_tlds = {
            ".xyz", ".top", ".cc", ".tk", ".ga", ".gq", ".cf",
            ".icu", ".bid", ".click", ".work", ".live", ".space",
        }
        crypto_phish_keywords = [
            "claim", "airdrop", "wallet", "seed", "phrase", "revok", "reward",
        ]
        auth_keywords = ["verif", "signin", "login", "secure"]
        local_hosts = {"localhost", "127.0.0.1", "::1"}

        for url in X:
            url_str = strip_tracking_params(url)
            parsed = urlparse(url_str if url_str.startswith(("http://", "https://")) else "http://" + url_str)

            host = parsed.netloc or parsed.path.split("/")[0]
            host_clean = host.split(":")[0].strip(".")
            path_query = f"{parsed.path} {parsed.query}".lower()

            url_len = min(len(url_str), 120)
            host_len = min(len(host_clean), 80)
            num_dots = host_clean.count(".")
            num_hyphens = host_clean.count("-")
            num_slashes = url_str.count("/")
            num_digits = sum(c.isdigit() for c in host_clean)
            digit_ratio = num_digits / max(1, host_len)

            entropy = calculate_entropy(host_clean)
            is_ip = 1.0 if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", host_clean) else 0.0
            is_local = 1.0 if host_clean in local_hosts else 0.0

            has_phish_kw_host = 1.0 if any(kw in host_clean for kw in (crypto_phish_keywords + auth_keywords)) else 0.0
            has_crypto_kw_path = 1.0 if any(kw in path_query for kw in crypto_phish_keywords) else 0.0
            has_auth_kw_path = 1.0 if any(kw in path_query for kw in auth_keywords) else 0.0

            parts = host_clean.split(".") if host_clean else []
            is_multi_subdomain = 1.0 if len(parts) > 3 else 0.0

            has_malicious_tld = 1.0 if any(host_clean.endswith(tld) for tld in malicious_tlds) else 0.0
            trusted_tld = 1.0 if host_clean.endswith((".gov", ".edu", ".google", ".mil")) else 0.0
            has_clean_tld = (
                1.0
                if (not is_local and host_clean.endswith((".com", ".org", ".net", ".io")) and num_hyphens == 0)
                else 0.0
            )

            features.append([
                url_len,
                host_len,
                num_dots,
                num_hyphens,
                num_slashes,
                digit_ratio,
                entropy,
                is_ip,
                has_phish_kw_host,
                has_crypto_kw_path,
                has_auth_kw_path,
                is_multi_subdomain,
                has_malicious_tld,
                trusted_tld,
                has_clean_tld,
            ])
        return np.array(features, dtype=float)


def url_token_extractor(url):
    tokens = []
    url_str = strip_tracking_params(url)
    parsed = urlparse(url_str if url_str.startswith(("http://", "https://")) else "http://" + url_str)

    host = parsed.netloc or parsed.path.split("/")[0]
    host_clean = host.split(":")[0].strip(".")

    for part in host_clean.split("."):
        if part and part not in ["www", "http", "https"]:
            tokens.append(f"host:{part}")

    for part in parsed.path.split("/"):
        clean_part = re.sub(r"[^a-z0-9]", "", part)
        if clean_part and len(clean_part) > 2:
            tokens.append(f"path:{clean_part}")

    return tokens