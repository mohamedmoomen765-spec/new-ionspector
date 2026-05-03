#extractor/filesystem.py
import os


class FilesystemAnalyzer:
    """
    Lightweight filesystem structure analyzer.
    Used for metadata enrichment (NOT core pipeline dependency).
    """

    def __init__(self, base_path: str):
        self.base_path = base_path

    def analyze(self):
        rootfs = None
        binaries = []
        configs = []

        for root, dirs, files in os.walk(self.base_path):

            # Detect root filesystem heuristically
            if "etc" in dirs and "bin" in dirs:
                rootfs = root

            # Detect binary directories
            if any(d in ["bin", "sbin", "usr"] for d in dirs):
                binaries.append(root)

            # Detect sensitive config files
            for f in files:
                full_path = os.path.join(root, f)

                if (
                    f.endswith(".conf")
                    or "passwd" in f.lower()
                    or "shadow" in f.lower()
                ):
                    configs.append(full_path)

        return {
            "rootfs": rootfs,
            "binaries": binaries,
            "configs": configs
        }
