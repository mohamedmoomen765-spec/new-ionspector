# core/intelligence/engine.py

from core.intelligence.filter import filter_findings
from core.intelligence.grouper import group_findings
from core.intelligence.correlator import correlate


def run_intelligence(findings: list) -> dict:
    """
    Full intelligence pipeline. Entry point
    """

    print("[+] Running intelligence layer...")

    # Step 1: filter noise
    filtered = filter_findings(findings)
    print(f"[+] After filtering: {len(filtered)} findings")

    # Step 2: group
    grouped = group_findings(filtered)

    # Step 3: correlate behaviors
    behaviors = correlate(grouped)

    return {
        "filtered_findings": filtered,
        "grouped": grouped,
        "behaviors": behaviors
    }
