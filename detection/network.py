# detection/network.py

import re
from typing import List

from detection.base import build_finding
from detection.strings import extract_strings
from detection.utils.file_utils import get_all_files
from detection.utils.regex import IP_PATTERN, DOMAIN_PATTERN, URL_PATTERN


# File types to skip (they usually contain noise like frontend assets)
IGNORED_EXTENSIONS = (
    ".css", ".js", ".png", ".jpg", ".jpeg",
    ".gif", ".svg", ".woff", ".ttf"
)

# Only allow REAL internet TLDs to reduce false positives
VALID_TLDS = {
    "com", "net", "org", "io", "gov", "edu",
    "co", "uk", "de", "fr", "ru", "cn", "jp"
}


def is_valid_domain(domain: str) -> bool:
    """
    Validate if a detected domain is likely a real internet domain.
    Filters out config files, libraries, and local artifacts.
    """
    domain = domain.lower().strip()

    # Split domain into parts
    parts = domain.split('.')

    # Must have at least "name.tld"
    if len(parts) < 2:
        return False

    name, tld = parts[-2], parts[-1]

    # Allow only known real TLDs
    if tld not in VALID_TLDS:
        return False

    # Reject common file extensions (not real domains)
    if any(x in domain for x in [
        ".conf", ".so", ".pid", ".sock", ".log",
        ".sh", ".lua", ".txt"
    ]):
        return False

    # Reject strange or malformed names
    if not name.isalnum():
        return False

    if len(name) < 2:
        return False

    return True


def is_valid_ip(ip: str) -> bool:
    """
    Validate IP addresses.
    Filters out local/private and meaningless addresses (full RFC-1918 ranges).
    """
    # Ignore invalid or placeholder IPs
    if ip in {
        "0.0.0.0",
        "127.0.0.1",
        "127.0.0.0",
        "255.255.255.255",
        "255.255.255.0",
        "255.0.0.0"
    }:
        return False

    # Ignore loopback range
    if ip.startswith("127."):
        return False

    # Ignore private class A (10.0.0.0/8)
    if ip.startswith("10."):
        return False

    # Ignore private class C (192.168.0.0/16)
    if ip.startswith("192.168."):
        return False

    # Ignore private class B (172.16.0.0 – 172.31.255.255)
    parts = ip.split(".")
    if len(parts) == 4 and parts[0] == "172":
        try:
            second_octet = int(parts[1])
            if 16 <= second_octet <= 31:
                return False
        except ValueError:
            return False

    # Reject IPs with out-of-range octets
    try:
        if not all(0 <= int(p) <= 255 for p in parts):
            return False
    except ValueError:
        return False

    return True


def scan_network(root_path: str) -> List[dict]:
    """
    Scan firmware files for network-related artifacts:
    - URLs
    - IP addresses
    - Domains
    """
    findings = []

    # Iterate through all files in firmware
    for file_path in get_all_files(root_path):

        # Skip files that usually contain irrelevant data
        if file_path.endswith(IGNORED_EXTENSIONS):
            continue

        try:
            # Extract readable strings from file
            strings = extract_strings(file_path)

            # Analyze each extracted string
            for s in strings:

                # Detect URLs
                for url in re.findall(URL_PATTERN, s):
                    findings.append(
                        build_finding("url", url, file_path, "MEDIUM")
                    )

                # Detect IP addresses
                for ip in re.findall(IP_PATTERN, s):
                    if is_valid_ip(ip):
                        findings.append(
                            build_finding("ip", ip, file_path, "MEDIUM")
                        )

                # Detect domains
                for domain in re.findall(DOMAIN_PATTERN, s):
                    if is_valid_domain(domain):
                        findings.append(
                            build_finding("domain", domain, file_path, "LOW")
                        )

        except Exception:
            # Skip files that cause errors
            continue

    return findings
