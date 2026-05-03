import os
from typing import Generator


def get_all_files(root_path: str) -> Generator[str, None, None]:
    """
    Recursively yield all regular file paths inside a directory.
    Skips symlinks, broken links, and anything that is not a plain file.
    """
    for root, _, files in os.walk(root_path, followlinks=False):
        for file in files:
            full_path = os.path.join(root, file)

            # Skip symlinks — they can point outside the firmware root
            # and broken symlinks cause open() to raise FileNotFoundError
            if os.path.islink(full_path):
                continue

            # Skip anything that is not a regular file (sockets, devices, etc.)
            if not os.path.isfile(full_path):
                continue

            yield full_path
