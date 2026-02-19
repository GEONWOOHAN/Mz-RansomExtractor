"""
File Catalog

Utilities for discovering and cataloging encrypted files.
"""

from pathlib import Path
from typing import Dict, List, Optional


class FileCatalog:
    """Catalogs encrypted and decrypted files."""

    def __init__(self, refer_folder: Path):
        """
        Initialize file catalog.

        Args:
            refer_folder: Path to reference folder
        """
        self.refer_folder = Path(refer_folder)
        self.encrypt_dir = self.refer_folder / "EnCryptFile"
        self.decrypt_dir = self.refer_folder / "DecryptedFiles"

    def find_encrypted_files(self) -> List[Dict]:
        """
        Find encrypted test files in referFolder/EnCryptFile.

        Returns:
            List of encrypted file metadata
        """
        encrypted_files = []

        if not self.encrypt_dir.exists():
            return encrypted_files

        for enc_file in self.encrypt_dir.iterdir():
            if enc_file.is_file():
                file_info = {
                    'filename': enc_file.name,
                    'path': str(enc_file.resolve()),
                    'size_bytes': enc_file.stat().st_size,
                    'extension': enc_file.suffix,
                    'original_extension': self._infer_original_extension(enc_file.name)
                }
                encrypted_files.append(file_info)

        return encrypted_files

    def find_decrypted_files(self) -> List[Dict]:
        """
        Find decrypted files in referFolder/DecryptedFiles.

        Returns:
            List of decrypted file metadata
        """
        decrypted_files = []

        if not self.decrypt_dir.exists():
            return decrypted_files

        for dec_file in self.decrypt_dir.iterdir():
            if dec_file.is_file():
                file_info = {
                    'filename': dec_file.name,
                    'path': str(dec_file.resolve()),
                    'size_bytes': dec_file.stat().st_size,
                    'extension': dec_file.suffix,
                }
                decrypted_files.append(file_info)

        return decrypted_files

    def _infer_original_extension(self, filename: str) -> Optional[str]:
        """
        Infer original file extension from encrypted filename.

        Example: cat.png.danger17 -> .png

        Args:
            filename: Encrypted filename

        Returns:
            Original extension or None
        """
        parts = filename.split('.')
        if len(parts) >= 3:
            # Assume format: name.original_ext.ransomware_ext
            return f".{parts[-2]}"
        return None

    def get_encrypted_extension(self) -> Optional[str]:
        """
        Get the ransomware extension from encrypted files.

        Returns:
            Extension string (e.g., '.NITROGEN') or None
        """
        encrypted_files = self.find_encrypted_files()
        if not encrypted_files:
            return None

        return encrypted_files[0].get('extension')

    def match_encrypted_to_original(self, encrypted_file: str) -> Optional[str]:
        """
        Try to find the original filename from an encrypted file.

        Args:
            encrypted_file: Encrypted filename

        Returns:
            Original filename or None
        """
        parts = encrypted_file.rsplit('.', 1)
        if len(parts) == 2:
            return parts[0]  # Remove ransomware extension
        return None
