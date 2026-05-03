# detection/utils/regex.py

# =========================
# CREDENTIAL DETECTION
# =========================

# Strict credential patterns (assignment-based only)
CREDENTIAL_PATTERNS = [
    r'(?i)\b(?:password|passwd|pwd|username|user|login)\b\s*[:=]\s*["\']?([A-Za-z0-9._@/-]{4,})["\']?(?:\s*[#;,].*|$)',
    r'(?i)\b(?:password|passwd|pwd|username|user|login)\b\s*[:=]\s*<([A-Za-z0-9._@/-]{4,})>',
]

# Values to ignore (not real secrets)
CREDENTIAL_DENYLIST = {
    "true",
    "false",
    "none",
    "null",
    "root",
    "user",
    "pass",
    "password",
    "passwd",
    "username",
    "login",
    "dnsmasq",
    "wpakey",
    "default_user",
    "section:taboption(",
    "depends(",
    "http.getenv(",
    "http.formvalue(",
    "nixio.getpw",
    "ext:%s",
}

# =========================
# NETWORK DETECTION
# =========================

IP_PATTERN = r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"

DOMAIN_PATTERN = r"\b[a-zA-Z0-9.-]+\.[a-zA-Z]{2,6}\b"

URL_PATTERN = r"https?://[^\s/$.?#].[^\s]*"
