def normalize_finding(f):
    return {
        "type": str(f["type"]),
        "value": str(f["value"]),
        "source": str(f["source"]),
        "confidence": str(f["confidence"])
    }

