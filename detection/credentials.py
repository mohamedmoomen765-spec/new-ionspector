# detection/credentials.py

import re
from typing import List

from detection.base import build_finding
from detection.strings import extract_strings
from detection.utils.file_utils import get_all_files
from detection.utils.regex import CREDENTIAL_PATTERNS, CREDENTIAL_DENYLIST


def _looks_like_real_secret(value: str) -> bool:
    """
    Filter out false positives and keep only likely real secrets.

    Rules:
    - no placeholders (e.g., <password>)
    - no code-like tokens
    - no very short values
    - no common default/test values
    """
    if not value:
        return False

    # Clean value (remove quotes and whitespace)
    value = value.strip().strip('"').strip("'")
    lower_value = value.lower()

    # Reject very short values
    if len(value) < 4:
        return False

    # Reject known non-secret values (e.g., admin, test, example)
    if lower_value in CREDENTIAL_DENYLIST:
        return False

    # Reject placeholders like <password>
    if value.startswith("<") or value.endswith(">"):
        return False

    # Reject values that look like code (functions, symbols, etc.)
    bad_chars = set("(){}[];%$\\<>")
    if any(ch in bad_chars for ch in value):
        return False

    # Reject values with very few letters/numbers (mostly symbols)
    alnum_count = sum(ch.isalnum() for ch in value)
    if alnum_count < 3:
        return False

    return True


def scan_credentials(root_path: str) -> List[dict]:
    """
    Scan firmware files for hardcoded credentials using string extraction.
    This function is conservative to reduce false positives.
    """
    findings = []

    # Loop through all files in firmware
    for file_path in get_all_files(root_path):
        try:
            # Extract readable strings from file
            strings = extract_strings(file_path)
        except Exception:
            # Skip files that cannot be processed
            continue

        # Check each extracted string
        for s in strings:

            # Apply each credential regex pattern
            for pattern in CREDENTIAL_PATTERNS:

                # Find all matches in the string
                for match in re.finditer(pattern, s, re.IGNORECASE):

                    # Extract detected credential value
                    value = match.group(1).strip()

                    # Filter out non-real secrets
                    if not _looks_like_real_secret(value):
                        continue

                    # Add valid credential finding
                    findings.append(
                        build_finding(
                            f_type="credential",   # type of finding
                            value=value,           # detected secret
                            source=file_path,      # file where it was found
                            confidence="HIGH"      # high confidence (filtered)
                        )
                    )

    return findings
