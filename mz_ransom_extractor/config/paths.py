"""
Path Management

Utilities for managing output directory structure and file paths.
"""

from pathlib import Path
from typing import Optional

from .settings import Settings
from ..core.errors import PathError


class PathManager:
    """
    Manages paths for the analysis pipeline.

    Ensures consistent directory structure across the pipeline.
    """

    def __init__(self, output_dir: Path, refer_folder: Optional[Path] = None):
        """
        Initialize path manager.

        Args:
            output_dir: Base output directory
            refer_folder: Reference folder (dynamic analysis artifacts)
        """
        self.output_dir = Path(output_dir).resolve()
        self.refer_folder = Path(refer_folder).resolve() if refer_folder else None

        # Subdirectories
        self.static_dir = self.output_dir / Settings.STATIC_ANALYSIS_DIR
        self.decryption_dir = self.output_dir / Settings.DECRYPTION_ANALYSIS_DIR

        # Key files
        self.aggregated_json = self.output_dir / "aggregated_analysis.json"
        self.static_json = self.static_dir / "static_analysis.json"

    def setup_output_structure(self) -> None:
        """
        Create output directory structure.

        Creates:
            output/
                static_analysis/
                decryption_analysis/

        Raises:
            PathError: If directory creation fails
        """
        try:
            self.output_dir.mkdir(parents=True, exist_ok=True)
            self.static_dir.mkdir(parents=True, exist_ok=True)
            self.decryption_dir.mkdir(parents=True, exist_ok=True)
        except Exception as e:
            raise PathError(f"Failed to create output structure: {e}")

    def get_encrypted_files_dir(self) -> Path:
        """
        Get encrypted files directory from refer_folder.

        Returns:
            Path to encrypted files (referFolder/EnCryptFile)

        Raises:
            PathError: If refer_folder not set or path doesn't exist
        """
        if not self.refer_folder:
            raise PathError("refer_folder not set")

        enc_dir = self.refer_folder / Settings.ENCRYPTED_FILES_DIR
        if not enc_dir.exists():
            raise PathError(f"Encrypted files directory not found: {enc_dir}")

        return enc_dir

    def get_decrypted_files_dir(self) -> Path:
        """
        Get decrypted files output directory.

        Returns:
            Path to decrypted files (referFolder/DecryptedFiles)
        """
        if not self.refer_folder:
            raise PathError("refer_folder not set")

        dec_dir = self.refer_folder / Settings.DECRYPTED_FILES_DIR
        dec_dir.mkdir(parents=True, exist_ok=True)
        return dec_dir

    def get_idb_path(self, binary_path: Path, architecture: str) -> Path:
        """
        Get IDA database path for binary.

        Args:
            binary_path: Path to binary
            architecture: "x86" or "x64"

        Returns:
            Path to .idb (x86) or .i64 (x64) file
        """
        ext = ".idb" if architecture == "x86" else ".i64"
        return self.static_dir / f"{binary_path.stem}{ext}"

    def get_hooking_logs(self) -> list[Path]:
        """
        Get all hooking log JSON files from refer_folder.

        Returns:
            List of JSON file paths
        """
        if not self.refer_folder:
            return []

        return list(self.refer_folder.glob("*.json"))

    def get_memory_dumps(self) -> list[Path]:
        """
        Get all memory dump files from refer_folder.

        Returns:
            List of .dmp file paths
        """
        if not self.refer_folder:
            return []

        return list(self.refer_folder.glob("*.dmp"))

    def validate_inputs(self, binary_path: Path) -> None:
        """
        Validate input paths exist.

        Args:
            binary_path: Path to ransomware binary

        Raises:
            PathError: If required paths don't exist
        """
        if not binary_path.exists():
            raise PathError(f"Binary not found: {binary_path}")

        if self.refer_folder and not self.refer_folder.exists():
            raise PathError(f"Reference folder not found: {self.refer_folder}")

    def to_dict(self) -> dict:
        """Convert paths to dictionary."""
        return {
            'output_dir': str(self.output_dir),
            'refer_folder': str(self.refer_folder) if self.refer_folder else None,
            'static_dir': str(self.static_dir),
            'decryption_dir': str(self.decryption_dir),
            'aggregated_json': str(self.aggregated_json),
            'static_json': str(self.static_json),
        }
