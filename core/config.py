#/config.py
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


class Config:
    # Root-level output directory (corrected)
    EXTRACTION_DIR = BASE_DIR / "output"

    # Path to binwalk tool
    BINWALK_PATH = "binwalk"

    # Timeout for extraction
    BINWALK_TIMEOUT = 120
