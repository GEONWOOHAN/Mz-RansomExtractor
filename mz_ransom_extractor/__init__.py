"""
MZ-RansomExtractor

Automated ransomware analysis and decryption pipeline.
"""

__version__ = "2.0.0"
__author__ = "BoB Project Team"

from .core import (
    RansomExtractorError,
    AnalysisError,
    DecryptionError,
)
from .app import RansomExtractorPipeline

__all__ = [
    # Main entry point
    'RansomExtractorPipeline',

    # Errors
    'RansomExtractorError',
    'AnalysisError',
    'DecryptionError',

    # Metadata
    '__version__',
]
