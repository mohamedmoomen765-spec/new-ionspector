# core/intelligence/correlator.py

from typing import Dict, List


def correlate(grouped: Dict) -> List[dict]:
    behaviors = []

    network = grouped["network"]
    credentials = grouped["credentials"]
    entropy = grouped["entropy"]
    yara = grouped["yara"]

    # -----------------------------
    # REAL BOTNET SIGNAL
    # -----------------------------
    # Only trigger if:
    # - external IPs/domains
    # - AND something suspicious (YARA or credentials)
    if network and (yara or credentials):
        behaviors.append({
            "type": "possible_c2_communication",
            "confidence": "MEDIUM",
            "evidence": [
                f"{len(network)} external network indicators",
                f"{len(yara)} yara matches",
                f"{len(credentials)} credentials"
            ]
        })

    # -----------------------------
    # HARD CODED CREDS (VALID)
    # -----------------------------
    if len(credentials) > 2:
        behaviors.append({
            "type": "hardcoded_credentials",
            "confidence": "HIGH",
            "evidence": [
                f"{len(credentials)} credential(s) found"
            ]
        })

    # -----------------------------
    # REAL PACKED SIGNAL
    # -----------------------------
    # Only suspicious if MANY high entropy files
    if len(entropy) > 10:
        behaviors.append({
            "type": "packed_or_obfuscated_payload",
            "confidence": "LOW",
            "evidence": [
                f"{len(entropy)} high entropy files"
            ]
        })

    # -----------------------------
    # STRONG MALWARE SIGNAL
    # -----------------------------
    if yara:
        behaviors.append({
            "type": "known_malware_detected",
            "confidence": "HIGH",
            "evidence": [
                f"{len(yara)} yara matches"
            ]
        })

    return behaviors
