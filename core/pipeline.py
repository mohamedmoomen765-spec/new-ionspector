#core/pipeline.py
import os

from core.intelligence.engine import run_intelligence
from extractor.extractor import FirmwareExtractor
from detection.scanner import scan_filesystem
from risk_engine.risk import compute_risk
from risk_engine.generator import generate_report, save_report


def run_pipeline(firmware_path: str, output_path: str = "reports/report.json"):
    """
    IoNspecter Core Pipeline

    Flow:
    Extract → Static Analysis → (Dynamic Placeholder) → Risk → Report
    """

    print("\n[1/5] Extracting firmware...")

    extractor = FirmwareExtractor(firmware_path)
    extracted_path = extractor.extract()

    if not os.path.exists(extracted_path):
        raise Exception("Extraction failed: path not found")

    print(f"[+] Extracted to: {extracted_path}")

    # -----------------------------
    # STATIC ANALYSIS
    # -----------------------------
    print("\n[2/5] Running static analysis...")

    findings = scan_filesystem(extracted_path)

    print(f"[+] Static findings: {len(findings)}")

    # -----------------------------
    # PLACEHOLDER: DYNAMIC ANALYSIS
    # -----------------------------
    print("\n[3/5] Dynamic analysis (placeholder)...")

    dynamic_findings = []
    # TODO later: integrate emulator/qemu here

    findings.extend(dynamic_findings)

    print(f"[+] Total findings (static + dynamic): {len(findings)}")

    # -----------------------------
    # RISK ENGINE
    # -----------------------------
    print("\n[4/5] Computing risk score...")

    intel = run_intelligence(findings)

    risk = compute_risk(intel)

    print(f"[+] Risk: {risk}")

    # -----------------------------
    # REPORT GENERATION
    # -----------------------------
    print("\n[5/5] Generating report...")

    report = generate_report(intel["filtered_findings"], risk)

    save_report(report, output_path)

    print(f"[+] Report saved: {output_path}")

    return {
    "intelligence": intel,
    "risk": risk
    }
