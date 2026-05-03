# detection/binaries.py

import os
from typing import List

from detection.base import build_finding
from detection.utils.file_utils import get_all_files


def is_elf(file_path: str) -> bool:
    """
    Check if a file is an ELF binary.
    ELF files start with a specific 4-byte header: \x7fELF
    """
    try:
        # Open file in binary mode
        with open(file_path, "rb") as f:
            # Read first 4 bytes and compare with ELF magic number
            return f.read(4) == b"\x7fELF"
    except Exception:
        # If file can't be read, treat it as not an ELF
        return False


def scan_binaries(root_path: str) -> List[dict]:
    """
    Detect ELF binaries and report their names.
    """
    findings = []

    # Iterate over all files in the extracted firmware
    for file_path in get_all_files(root_path):

        # Check if the file is an ELF binary
        if is_elf(file_path):

            # Add finding using standardized format
            findings.append(
                build_finding(
                    f_type="binary",                        # type of finding
                    value=os.path.basename(file_path),     # filename only (not full path)
                    source=file_path,                      # full path to file
                    confidence="HIGH"                      # high confidence (ELF detection is reliable)
                )
            )

    return findings
