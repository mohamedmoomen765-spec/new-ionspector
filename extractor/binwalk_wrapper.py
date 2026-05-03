#extractor/binwalk_wrapper.py
import subprocess
import os

from core.config import Config


class BinwalkWrapper:
    """
    Wrapper around binwalk for firmware extraction.
    """

    def __init__(self, firmware_path: str, output_dir: str):
        self.firmware_path = firmware_path
        self.output_dir = output_dir

    def extract(self):
        os.makedirs(self.output_dir, exist_ok=True)

        cmd = [
            Config.BINWALK_PATH,
            "-e",
            self.firmware_path,
            "--directory",
            self.output_dir
        ]

        try:
            process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )

            stdout, stderr = process.communicate(timeout=Config.BINWALK_TIMEOUT)

            if process.returncode != 0:
                raise Exception(
                    f"Binwalk failed: {stderr.decode(errors='ignore')}"
                )

        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()  # prevent zombie process
            raise Exception("Binwalk extraction timed out")

        except FileNotFoundError:
            raise Exception(
                "Binwalk not found. Install it with: sudo apt install binwalk"
            )
