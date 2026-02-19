"""
Global Settings

Centralized configuration for the entire pipeline.
"""

from pathlib import Path
from typing import Dict, Any

from ..core.constants import DEFAULT_SETTINGS


def _get_package_root() -> Path:
    """Get the package root directory (mz_ransom_extractor/)."""
    return Path(__file__).parent.parent.resolve()


def _get_project_root() -> Path:
    """
    Get the project root directory.

    Uses current working directory. Run from MZ-RansomExtractor folder.
    """
    return Path.cwd().resolve()


class Settings:
    """
    Global settings for RansomExtractor pipeline.

    Can be overridden via environment variables or configuration files.
    """

    # ============ IDA Configuration ============
    IDA_TIMEOUT = DEFAULT_SETTINGS["ida_timeout"]  # seconds

    # ============ Decryption Configuration ============
    DECRYPT_TIMEOUT = DEFAULT_SETTINGS["decrypt_timeout"]  # seconds
    MAX_DERIVATION_LENGTH = DEFAULT_SETTINGS["max_derivation_length"]
    MAX_TEST_BLOCKS = DEFAULT_SETTINGS["max_test_blocks"]
    TEST_BYTES = DEFAULT_SETTINGS["test_bytes"]
    SAMPLE_FILES_COUNT = DEFAULT_SETTINGS["sample_files_count"]
    MAX_SEARCH_BYTES = DEFAULT_SETTINGS["max_search_bytes"]

    # ============ Key/IV Sizes ============
    KEY_SIZES = DEFAULT_SETTINGS["key_sizes"]  # [8, 16, 24, 32]
    IV_SIZES = DEFAULT_SETTINGS["iv_sizes"]    # [8, 12, 16]

    # ============ Subprocess Timeouts ============
    SUBPROCESS_TIMEOUT = DEFAULT_SETTINGS["subprocess_timeout"]  # seconds

    # ============ Directory Roots ============
    # Package root: mz_ransom_extractor/
    PACKAGE_ROOT: Path = _get_package_root()
    # Project root: parent of mz_ransom_extractor/ (where RE_plugins, referFolder are)
    PROJECT_ROOT: Path = _get_project_root()

    # ============ External Resources (relative to PROJECT_ROOT) ============
    # RE_plugins directory for IDA plugins (Mnemocrypt, Findcrypt3, etc.)
    RE_PLUGINS_DIR: Path = PROJECT_ROOT / "RE_plugins"
    # Reference folder with dynamic analysis artifacts
    DEFAULT_REFER_FOLDER: Path = PROJECT_ROOT / "referFolder"

    # ============ Paths ============
    OUTPUT_DIR = "output"
    REFER_FOLDER = "referFolder"  # Legacy, use DEFAULT_REFER_FOLDER instead

    # Output subdirectories
    STATIC_ANALYSIS_DIR = "static_analysis"
    DECRYPTION_ANALYSIS_DIR = "decryption_analysis"

    # Encrypted/Decrypted files
    ENCRYPTED_FILES_DIR = "EnCryptFile"
    DECRYPTED_FILES_DIR = "DecryptedFiles"

    # ============ Logging ============
    LOG_LEVEL = "INFO"
    LOG_FORMAT = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"

    # ============ MCP ============
    MCP_TIMEOUT = 60  # seconds

    @classmethod
    def get_re_plugins_dir(cls) -> Path:
        """Get RE_plugins directory path."""
        return cls.RE_PLUGINS_DIR

    @classmethod
    def get_refer_folder(cls) -> Path:
        """Get default referFolder path."""
        return cls.DEFAULT_REFER_FOLDER

    @classmethod
    def get_project_root(cls) -> Path:
        """Get project root directory."""
        return cls.PROJECT_ROOT

    @classmethod
    def get_package_root(cls) -> Path:
        """Get package root directory."""
        return cls.PACKAGE_ROOT

    @classmethod
    def to_dict(cls) -> Dict[str, Any]:
        """Convert settings to dictionary."""
        return {
            'ida': {
                'timeout': cls.IDA_TIMEOUT,
            },
            'decryption': {
                'timeout': cls.DECRYPT_TIMEOUT,
                'max_derivation_length': cls.MAX_DERIVATION_LENGTH,
                'max_test_blocks': cls.MAX_TEST_BLOCKS,
                'test_bytes': cls.TEST_BYTES,
                'sample_files_count': cls.SAMPLE_FILES_COUNT,
                'max_search_bytes': cls.MAX_SEARCH_BYTES,
            },
            'sizes': {
                'key_sizes': cls.KEY_SIZES,
                'iv_sizes': cls.IV_SIZES,
            },
            'subprocess': {
                'timeout': cls.SUBPROCESS_TIMEOUT,
            },
            'paths': {
                'package_root': str(cls.PACKAGE_ROOT),
                'project_root': str(cls.PROJECT_ROOT),
                're_plugins_dir': str(cls.RE_PLUGINS_DIR),
                'default_refer_folder': str(cls.DEFAULT_REFER_FOLDER),
                'output_dir': cls.OUTPUT_DIR,
                'static_analysis_dir': cls.STATIC_ANALYSIS_DIR,
                'decryption_analysis_dir': cls.DECRYPTION_ANALYSIS_DIR,
            },
            'logging': {
                'level': cls.LOG_LEVEL,
                'format': cls.LOG_FORMAT,
            }
        }

    @classmethod
    def update(cls, **kwargs):
        """Update settings dynamically."""
        for key, value in kwargs.items():
            if hasattr(cls, key.upper()):
                setattr(cls, key.upper(), value)
            else:
                raise ValueError(f"Unknown setting: {key}")


# Singleton instance for global access
settings = Settings()
