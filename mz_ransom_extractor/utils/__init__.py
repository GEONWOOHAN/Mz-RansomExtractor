"""
Utilities Module

Common utilities for file operations and architecture detection.
"""

from .architecture import detect_architecture
from .fs import save_json, load_json, safe_mkdir

__all__ = [
    'detect_architecture',
    'save_json',
    'load_json',
    'safe_mkdir',
]
