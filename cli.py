#/cli.py
import argparse
import json
import os
import shutil

from core.pipeline import run_pipeline


# -------------------------
# PATHS
# -------------------------
OUTPUT_DIR = "output"
REPORT_DIR = "reports"


# -------------------------
# CLEAN (per firmware)
# -------------------------
def clean_firmware_output(firmware_path: str):
    """
    Deletes only extracted output related to this firmware.
    """
    firmware_name = os.path.basename(firmware_path)

    if not os.path.exists(OUTPUT_DIR):
        return

    for item in os.listdir(OUTPUT_DIR):
        item_path = os.path.join(OUTPUT_DIR, item)

        if firmware_name in item:
            print(f"[*] Cleaning extracted: {item_path}")
            shutil.rmtree(item_path, ignore_errors=True)

    print("[+] Clean complete for firmware.")


# -------------------------
# PURGE (SAFE: NO PARENT DELETION)
# -------------------------
def purge_all(include_reports: bool = False):
    """
    Deletes ALL extracted content inside output/
    DOES NOT delete the output folder itself.
    Optionally deletes reports content.
    """

    # -------------------------
    # CLEAN OUTPUT CONTENT ONLY
    # -------------------------
    if os.path.exists(OUTPUT_DIR):
        print("[!] Purging extracted output contents...")

        for item in os.listdir(OUTPUT_DIR):
            item_path = os.path.join(OUTPUT_DIR, item)

            try:
                if os.path.isdir(item_path):
                    shutil.rmtree(item_path, ignore_errors=True)
                else:
                    os.remove(item_path)
            except Exception as e:
                print(f"[WARN] Failed to delete {item_path}: {e}")

    # -------------------------
    # OPTIONAL REPORTS CLEAN
    # -------------------------
    if include_reports and os.path.exists(REPORT_DIR):
        print("[!] Purging reports contents...")

        for item in os.listdir(REPORT_DIR):
            item_path = os.path.join(REPORT_DIR, item)

            try:
                if os.path.isdir(item_path):
                    shutil.rmtree(item_path, ignore_errors=True)
                else:
                    os.remove(item_path)
            except Exception as e:
                print(f"[WARN] Failed to delete {item_path}: {e}")

    print("[+] Purge complete (output folder preserved).")


# -------------------------
# CLI
# -------------------------
def main():
    parser = argparse.ArgumentParser(
        description="IoNspecter - IoT Firmware Malware Inspector"
    )

    parser.add_argument("--input", help="Path to firmware file")
    parser.add_argument("--output", default="reports/report.json")

    parser.add_argument("--clean", action="store_true",
                        help="Clean extracted output for given firmware")

    parser.add_argument("--purge", action="store_true",
                        help="Delete ALL extracted output (no input required)")

    parser.add_argument("--reports", action="store_true",
                        help="Include reports in purge")

    args = parser.parse_args()

    # -------------------------
    # PURGE MODE
    # -------------------------
    if args.purge:
        purge_all(include_reports=args.reports)
        return

    # -------------------------
    # CLEAN MODE
    # -------------------------
    if args.clean:
        if not args.input:
            print("[ERROR] --clean requires --input")
            return
        clean_firmware_output(args.input)
        return

    # -------------------------
    # ANALYSIS MODE
    # -------------------------
    if not args.input:
        print("[ERROR] Missing --input firmware path")
        return

    firmware_path = args.input
    output_path = args.output

    if not os.path.isfile(firmware_path):
        print(f"[ERROR] Firmware file not found: {firmware_path}")
        return

    print("\n[+] Starting IoNspecter pipeline...\n")

    try:
        result = run_pipeline(firmware_path, output_path)

        os.makedirs(os.path.dirname(output_path), exist_ok=True)

        with open(output_path, "w") as f:
            json.dump(result, f, indent=4)

        print("\n[+] Analysis completed successfully!")
        print(f"[+] Report saved to: {output_path}")

    except Exception as e:
        print(f"\n[ERROR] Pipeline failed: {e}")


if __name__ == "__main__":
    main()
