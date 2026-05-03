#extractor/utils.py
import os


def ensure_dir(path: str):
    """Create directory if it does not exist."""
    os.makedirs(path, exist_ok=True)


def list_all_files(path: str):
    """Recursively collect all files inside a directory."""
    result = []

    for root, _, files in os.walk(path):
        for f in files:
            result.append(os.path.join(root, f))

    return result
