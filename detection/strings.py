import re
from typing import List

# Minimum length of strings to extract
MIN_STRING_LENGTH = 4


def extract_strings(file_path: str) -> List[str]:
    """
    Extract printable ASCII strings from binary or text files.
    Similar to the 'strings' tool in Linux.
    """
    strings = []

    # Cap at 10 MB to prevent memory exhaustion on large firmware blobs
    MAX_READ_BYTES = 10 * 1024 * 1024

    try:
        # Open file in binary mode
        with open(file_path, "rb") as f:
            data = f.read(MAX_READ_BYTES)

        # Regex pattern:
        # [ -~] = all printable ASCII characters
        # {%d,} = minimum length (e.g., 4+ characters)
        pattern = rb"[ -~]{%d,}" % MIN_STRING_LENGTH

        # Find all matching byte sequences
        matches = re.findall(pattern, data)

        # Convert byte strings to normal Python strings
        for match in matches:
            try:
                strings.append(match.decode("utf-8", errors="ignore"))
            except Exception:
                # Skip decoding errors
                continue

    except Exception:
        # Skip files that cannot be read
        pass

    return strings
