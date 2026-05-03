# detection/permissions.py

import os
import stat
from typing import List

from detection.base import build_finding
from detection.utils.file_utils import get_all_files


def scan_permissions(root_path: str) -> List[dict]:
    """
    Detect suspicious file permissions:
    - World-writable files (anyone can modify)
    - SUID binaries (run with elevated privileges)
    """
    findings = []

    # Iterate through all files in firmware
    for file_path in get_all_files(root_path):
        try:
            # Get file metadata (permissions, owner, etc.)
            file_stat = os.stat(file_path)
            mode = file_stat.st_mode  # permission bits

            # Check if file is world-writable (others can write to it)
            if mode & stat.S_IWOTH:
                findings.append(
                    build_finding(
                        f_type="permission",              # type of finding
                        value="World-writable file",     # issue description
                        source=file_path,                # file path
                        confidence="MEDIUM"              # moderate risk
                    )
                )

            # Check if file has SUID bit set
            # SUID means the file runs with the owner's privileges (often root)
            if mode & stat.S_ISUID:
                findings.append(
                    build_finding(
                        f_type="permission",              # type of finding
                        value="SUID binary",              # high-risk behavior
                        source=file_path,                # file path
                        confidence="HIGH"                # high risk
                    )
                )

        except Exception:
            # Skip files that cannot be accessed
            continue

    return findings
