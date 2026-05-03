import json
from pathlib import Path

SCHEMA_PATH = Path(__file__).parent / "schema.json"
SCHEMA = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

# Required fields every finding must have
REQUIRED_FIELDS = {"type", "value", "source", "confidence"}


class ReportValidationError(Exception):
    pass


def validate_entry(entry: dict) -> bool:
    """
    Validate a finding against the schema without external dependencies.
    Checks that all required fields exist and are strings.
    """
    if not isinstance(entry, dict):
        raise ReportValidationError(f"Finding must be a dict, got {type(entry)}")

    missing = REQUIRED_FIELDS - entry.keys()
    if missing:
        raise ReportValidationError(f"Finding missing required fields: {missing}")

    for field in REQUIRED_FIELDS:
        if not isinstance(entry[field], str):
            raise ReportValidationError(
                f"Field '{field}' must be a string, got {type(entry[field])}"
            )

    return True


def generate_report(findings: list, risk: dict) -> dict:
    valid_findings = []

    for f in findings:
        try:
            validate_entry(f)
            valid_findings.append(f)
        except ReportValidationError as e:
            print(f"[WARNING] Skipping invalid finding: {f} | Error: {e}")

    return {
        "summary": {
            "total_findings": len(valid_findings),
        },
        "findings": valid_findings,
        "risk": risk
    }


def save_report(report: dict, output_path: str):
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
