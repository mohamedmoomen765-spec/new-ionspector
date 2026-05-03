# detection/scanner.py

import os
from typing import List

# Import all detection modules
from detection.credentials import scan_credentials
from detection.binaries import scan_binaries
from detection.network import scan_network
from detection.entropy import scan_entropy
from detection.permissions import scan_permissions
from detection.yara_scan import scan_yara


# Get project base directory (IoNspecter root)
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Path to YARA rules directory
RULES_DIR = os.path.join(BASE_DIR, "rules")


def deduplicate(findings: List[dict]) -> List[dict]:
    """
    Remove duplicate findings based on:
    (type, value, source)
    """
    seen = set()   # track unique keys
    unique = []    # store filtered findings

    for f in findings:
        # Create a unique identifier for each finding
        key = (f["type"], f["value"], f["source"])

        # Only keep if not seen before
        if key not in seen:
            seen.add(key)
            unique.append(f)

    return unique


def scan_filesystem(root_path: str) -> List[dict]:
    """
    Main detection entry point.
    Runs all detection modules and aggregates results.
    """
    findings = []

    # Run static detection modules
    findings.extend(scan_credentials(root_path))  # detect hardcoded secrets
    findings.extend(scan_binaries(root_path))     # detect ELF binaries
    findings.extend(scan_network(root_path))      # detect IPs, domains, URLs
    findings.extend(scan_entropy(root_path))      # detect high-entropy files
    findings.extend(scan_permissions(root_path))  # detect risky permissions

    # Run YARA rules (malware pattern detection)
    findings.extend(scan_yara(root_path, RULES_DIR))

    # Remove duplicate findings before returning
    return deduplicate(findings)
