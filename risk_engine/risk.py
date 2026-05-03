# risk_engine/risk.py

def compute_risk(intel: dict) -> dict:
    """
    Compute risk based on intelligence behaviors (NOT raw findings).
    """

    behaviors = intel.get("behaviors", [])

    if not behaviors:
        return {
            "score": 0.0,
            "level": "LOW"
        }

    score = 0

    for b in behaviors:
        if b["confidence"] == "HIGH":
            score += 3
        elif b["confidence"] == "MEDIUM":
            score += 2
        else:
            score += 1

    # Normalize
    if score >= 5:
        level = "HIGH"
    elif score >= 2:
        level = "MEDIUM"
    else:
        level = "LOW"

    return {
        "score": score,
        "level": level
    }
