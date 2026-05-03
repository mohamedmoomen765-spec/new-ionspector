#extractor/extractor.py
import os

from core.config import Config
from core.exceptions import ExtractionError

from extractor.utils import ensure_dir, list_all_files
from extractor.binwalk_wrapper import BinwalkWrapper
from extractor.filesystem import FilesystemAnalyzer


class FirmwareExtractor:
    """
    Main firmware extraction handler.

    IMPORTANT:
    Returns ONLY extracted directory path (pipeline-friendly).
    """

    def __init__(self, firmware_path: str):
        self.firmware_path = firmware_path
        self.output_dir = Config.EXTRACTION_DIR

    def extract(self) -> str:
        print("[+] STARTED EXTRACTION")

        self._validate()
        self._prepare()
        self._extract()

        print("[+] EXTRACTION COMPLETE")

        # Binwalk creates a subdirectory named after the firmware file.
        # Return that subdirectory so the scanner targets the actual content.
        extracted_sub = self._find_extracted_dir()
        return extracted_sub if extracted_sub else str(self.output_dir)

    def _find_extracted_dir(self) -> str:
        """
        Binwalk places extracted content in a subdirectory inside output_dir.
        Locate the most recently created subdirectory and return its path.
        """
        try:
            base = str(self.output_dir)
            subdirs = [
                os.path.join(base, d)
                for d in os.listdir(base)
                if os.path.isdir(os.path.join(base, d))
            ]
            if not subdirs:
                return None
            return max(subdirs, key=os.path.getmtime)
        except Exception:
            return None

    def _validate(self):
        if not os.path.isfile(self.firmware_path):
            raise ExtractionError("Invalid firmware file")

    def _prepare(self):
        ensure_dir(self.output_dir)

    def _extract(self):
        bw = BinwalkWrapper(self.firmware_path, self.output_dir)
        bw.extract()
