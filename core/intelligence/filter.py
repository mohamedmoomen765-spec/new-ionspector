#intelligence/filter.py
from typing import List
import os
import re


# -----------------------------
# PATH DEFINITIONS
# -----------------------------

RUNTIME_PATHS = [
    "/bin/",
    "/sbin/",
    "/usr/bin/",
    "/usr/sbin/",
    "/etc/init.d/",
]

NON_RUNTIME_PATHS = [
    "/usr/share/",
    "/usr/lib/opkg/",
    "/usr/lib/lua/",
    "/usr/lib/python",
    "/lib/opkg/",
]

SAFE_IP_PREFIXES = (
    "192.168.",
    "10.",
    "172."
)


# -----------------------------
# BINARY HEURISTICS
# -----------------------------

SAFE_BINARIES = [
    "busybox",
    "dropbear",
    "ssh",
    "scp",
    "dnsmasq",
    "uhttpd"
]

SUSPICIOUS_NAME_PATTERNS = [
    r"upx",
    r"packed",
    r"payload",
    r"backdoor",
    r"shell",
    r"inject",
    r"exec_\d+",
    r"[a-f0-9]{10,}"  # random-looking names
]

SUSPICIOUS_PATHS = [
    "/tmp/",
    "/var/run/",
    "/dev/shm/",
    "/proc/"
]


# -----------------------------
# HELPERS
# -----------------------------

def is_runtime_file(path: str) -> bool:
    return any(p in path for p in RUNTIME_PATHS)


def is_non_runtime_file(path: str) -> bool:
    return any(p in path for p in NON_RUNTIME_PATHS)


def is_fake_url(value: str) -> bool:
    return any(x in value for x in ["%", "*", "\\", "(", ")"])


def is_suspicious_binary(path: str) -> bool:
    name = os.path.basename(path).lower()

    # suspicious path
    if any(p in path for p in SUSPICIOUS_PATHS):
        return True

    # suspicious name
    for pattern in SUSPICIOUS_NAME_PATTERNS:
        if re.search(pattern, name):
            return True

    # hidden file
    if name.startswith("."):
        return True

    return False


def is_safe_binary(path: str) -> bool:
    name = os.path.basename(path).lower()
    return any(safe in name for safe in SAFE_BINARIES)


# -----------------------------
# MAIN FILTER
# -----------------------------

def filter_findings(findings: List[dict]) -> List[dict]:
    filtered = []

    for f in findings:
        f_type = f.get("type")
        value = str(f.get("value", "")).lower()
        source = f.get("source", "").lower()

        # -----------------------------
        # IGNORE NON-RUNTIME FILES
        # -----------------------------
        if is_non_runtime_file(source):
            continue

        if "/opkg/" in source or source.endswith(".control"):
            continue

        # -----------------------------
        # BINARIES (SMART FILTERING)
        # -----------------------------
        if f_type == "binary":

            name = os.path.basename(source).lower()

            # skip known safe system binaries
            if is_safe_binary(source):
                continue

            # suspicious → keep (high signal)
            # Use a copy to avoid mutating the original finding dict
            if is_suspicious_binary(source):
                f = {**f, "confidence": "HIGH"}
                filtered.append(f)
                continue

            continue

        # -----------------------------
        # NETWORK FILTERING
        # -----------------------------
        if f_type in ["ip", "domain", "url"]:

            if f_type == "ip" and value.startswith(SAFE_IP_PREFIXES):
                continue

            if f_type == "url" and is_fake_url(value):
                continue

            if not is_runtime_file(source):
                continue

            if f_type == "domain":
                parts = value.split(".")
                if len(parts) == 2 and parts[1] == "org":
                    continue

        # -----------------------------
        # ENTROPY
        # -----------------------------
        if f_type == "entropy":
            try:
                entropy_value = float(value.split(":")[-1].strip())
                if entropy_value < 7.9:
                    continue
            except Exception:
                continue

        # -----------------------------
        # PERMISSIONS
        # -----------------------------
        if f_type == "permission":
            if not is_runtime_file(source):
                continue

        # -----------------------------
        # CREDENTIALS
        # -----------------------------
        if f_type == "credential":
            if len(value) < 4:
                continue

        filtered.append(f)

    return filtered
