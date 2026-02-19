"""
Filesystem Utilities

Safe file and directory operations.
"""

import json
import sys
from pathlib import Path
from typing import Dict, Any

from ..core.errors import PathError


def safe_mkdir(path: Path) -> Path:
    """
    Create directory safely with parents.

    Args:
        path: Directory to create

    Returns:
        Path object (for chaining)

    Raises:
        PathError: If directory creation fails
    """
    try:
        path.mkdir(parents=True, exist_ok=True)
        return path
    except Exception as e:
        raise PathError(f"Failed to create directory {path}: {e}")


def load_json(file_path: Path) -> Dict[str, Any]:
    """
    Load JSON file with error handling.

    Args:
        file_path: Path to JSON file

    Returns:
        Parsed JSON data

    Raises:
        PathError: If file doesn't exist
        ValueError: If JSON is malformed
    """
    if not file_path.exists():
        raise PathError(f"File not found: {file_path}")

    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            return json.load(f)
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid JSON in {file_path}: {e}")
    except Exception as e:
        raise PathError(f"Cannot read {file_path}: {e}")


def save_json(data: Dict[str, Any], file_path: Path, indent: int = 2) -> None:
    """
    Save data as JSON with atomic write.

    Args:
        data: Data to save
        file_path: Output file path
        indent: JSON indentation (default: 2)

    Raises:
        PathError: If write fails
    """
    try:
        # Ensure parent directory exists
        safe_mkdir(file_path.parent)

        # Atomic write: write to temp file, then rename
        temp_path = file_path.with_suffix(file_path.suffix + '.tmp')

        with open(temp_path, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=indent, ensure_ascii=False)

        # Atomic rename
        temp_path.replace(file_path)

    except Exception as e:
        # Clean up temp file on error
        if temp_path.exists():
            temp_path.unlink()
        raise PathError(f"Cannot write to {file_path}: {e}")


def safe_add_to_sys_path(path: str, position: int = 0) -> bool:
    """
    Add path to sys.path if not already present.

    Args:
        path: Path to add (str or Path object)
        position: Position to insert (default: 0 for beginning)

    Returns:
        True if path was added, False if already present
    """
    path_str = str(path)
    if path_str not in sys.path:
        sys.path.insert(position, path_str)
        return True
    return False


def remove_path_pattern(pattern: str) -> int:
    """
    Remove all sys.path entries containing pattern.

    Args:
        pattern: Pattern to match (e.g., 'IDA Professional')

    Returns:
        Number of paths removed
    """
    original_len = len(sys.path)
    sys.path[:] = [p for p in sys.path if pattern not in p]
    return original_len - len(sys.path)


def get_file_size_human(file_path: Path) -> str:
    """
    Get human-readable file size.

    Args:
        file_path: File to check

    Returns:
        Human-readable size (e.g., "1.5 MB")
    """
    size = file_path.stat().st_size

    for unit in ['B', 'KB', 'MB', 'GB']:
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024

    return f"{size:.1f} TB"
