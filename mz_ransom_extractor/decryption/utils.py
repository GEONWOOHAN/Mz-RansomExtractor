"""
Decryption Utilities

Helper functions for hex conversion and subprocess execution.
"""

from binascii import hexlify, unhexlify
from pathlib import Path


def hexd(b: bytes) -> str:
    """Convert bytes to hex string."""
    return hexlify(b).decode()


def unhex(s: str) -> bytes:
    """Convert hex string to bytes."""
    return unhexlify(s.encode())


def safe_hex_decode(s: str) -> bytes:
    """
    Safely decode hex string, handling 0x prefix.

    Args:
        s: Hex string (may have 0x prefix)

    Returns:
        Decoded bytes
    """
    if s.startswith("0x") or s.startswith("0X"):
        s = s[2:]
    return unhexlify(s)


def format_bytes_preview(data: bytes, max_len: int = 32) -> str:
    """
    Format bytes for preview (hex string with ellipsis).

    Args:
        data: Bytes to format
        max_len: Maximum hex characters to show

    Returns:
        Formatted string like "a3b5c7d9..."
    """
    hex_str = hexd(data)
    if len(hex_str) > max_len:
        return hex_str[:max_len] + "..."
    return hex_str


def get_file_extension(filename: str) -> str:
    """
    Get file extension from filename.

    Args:
        filename: Filename or path

    Returns:
        Extension (with dot) or empty string
    """
    path = Path(filename)
    return path.suffix
