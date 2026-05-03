from typing import Dict  # used for type hinting (function returns a dictionary)


def build_finding(f_type: str, value: str, source: str, confidence: str) -> Dict:
    """
    Standardized finding builder.
    This ensures all detection results follow the same format.
    """
    
    # Return a dictionary representing one detection result
    return {
        "type": f_type,          # what was detected (e.g., ip, domain, binary, yara_match)
        "value": value,          # the actual detected value (e.g., 192.168.1.1, wget, etc.)
        "source": source,        # file path where this was found
        "confidence": confidence # how reliable this detection is (LOW, MEDIUM, HIGH, INFO)
    }
