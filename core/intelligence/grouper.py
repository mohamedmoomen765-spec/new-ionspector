# core/intelligence/grouper.py

from typing import Dict, List


def group_findings(findings: List[dict]) -> Dict:
    """
    Group filtered findings by type. 
    """
    grouped = {
        "credentials": [],
        "network": [],
        "binaries": [],
        "entropy": [],
        "permissions": [],
        "yara": []
    }

    for f in findings:
        t = f["type"]

        if t == "credential":
            grouped["credentials"].append(f)

        elif t in ["ip", "domain", "url"]:
            grouped["network"].append(f)

        elif t == "binary":
            grouped["binaries"].append(f)

        elif t == "entropy":
            grouped["entropy"].append(f)

        elif t == "permission":
            grouped["permissions"].append(f)

        elif t == "yara_match":
            grouped["yara"].append(f)

    return grouped
