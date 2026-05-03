# detection/entropy.py

import math
import os
from typing import List

from detection.base import build_finding
from detection.utils.file_utils import get_all_files


# Ignore common non-malicious high-entropy files (like images/fonts)
IGNORED_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico",
    ".woff", ".woff2", ".ttf", ".svg"
}


def calculate_entropy(data: bytes) -> float:
    """
    Calculate Shannon entropy of a byte sequence.
    High entropy can indicate encryption, packing, or obfuscation.
    """
    if not data:
        return 0.0

    # Count occurrences of each byte value (0–255)
    byte_counts = [0] * 256
    for b in data:
        byte_counts[b] += 1

    entropy = 0.0
    length = len(data)

    # Apply entropy formula
    for count in byte_counts:
        if count == 0:
            continue
        p = count / length  # probability of this byte
        entropy -= p * math.log2(p)

    return entropy


def scan_entropy(root_path: str) -> List[dict]:
    """
    Scan files for high entropy content (possible packed/encrypted data).
    """
    findings = []

    # Iterate through all files in firmware
    for file_path in get_all_files(root_path):
        try:
            # Get file extension
            ext = os.path.splitext(file_path)[1].lower()

            # Skip known safe file types (images, fonts, etc.)
            if ext in IGNORED_EXTENSIONS:
                continue

            # Read first 4KB of file (enough for entropy estimation)
            with open(file_path, "rb") as f:
                data = f.read(4096)

            # Calculate entropy
            entropy = calculate_entropy(data)

            # If entropy is high, flag as suspicious
            if entropy > 7.7:
                findings.append(
                    build_finding(
                        f_type="entropy",                         # type of finding
                        value=f"High entropy: {entropy:.2f}",     # entropy value
                        source=file_path,                         # file path
                        confidence="MEDIUM"                       # medium confidence
                    )
                )

        except Exception:
            # Skip unreadable or problematic files
            continue

    return findings
