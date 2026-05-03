# detection/yara_scan.py

import os
import yara
from typing import List

from detection.base import build_finding
from detection.utils.file_utils import get_all_files


def load_rules(rules_dir: str):
    """
    Compile all YARA rules in a directory into a single ruleset.
    """
    rule_files = {}

    # Loop through all files in the rules directory
    for filename in os.listdir(rules_dir):

        # Only include .yar files (YARA rule files)
        if filename.endswith(".yar"):

            # Use filename (without extension) as rule identifier
            rule_name = os.path.splitext(filename)[0]

            # Map rule name to its full file path
            rule_files[rule_name] = os.path.join(rules_dir, filename)

    # Compile all rules into one YARA ruleset
    return yara.compile(filepaths=rule_files)


def scan_yara(root_path: str, rules_dir: str) -> List[dict]:
    """
    Scan firmware files using compiled YARA rules.
    Each file is checked against all rules.
    """
    findings = []

    # Convert rules directory to absolute path
    rules_dir = os.path.abspath(rules_dir)

    # Load and compile YARA rules
    rules = load_rules(rules_dir)

    # Iterate through all files in firmware
    for file_path in get_all_files(root_path):
        try:
            # Apply YARA rules to the file
            matches = rules.match(file_path)

            # For each rule match, create a finding
            for match in matches:
                findings.append(
                    build_finding(
                        f_type="yara_match",     # type of finding
                        value=match.rule,        # name of matched YARA rule
                        source=file_path,        # file where match occurred
                        confidence="HIGH"        # high confidence (rule-based detection)
                    )
                )

        except Exception:
            # Skip files that cause errors during scanning
            continue

    return findings
