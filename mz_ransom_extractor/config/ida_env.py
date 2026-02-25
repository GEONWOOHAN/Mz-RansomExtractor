#!/usr/bin/env python3
"""IDA Pro environment configuration for idalib usage."""

import os
import json
import sys
from pathlib import Path

from ..core.errors import IDAEnvironmentError


def _load_ida_path_from_config() -> str:
    """Read saved IDA path from mz-set-ida (ida-config.json)."""
    try:
        config_path = Path(os.getenv('APPDATA', '')) / "Hex-Rays" / "IDA Pro" / "ida-config.json"
        if config_path.exists():
            with open(config_path, 'r') as f:
                config = json.load(f)
            return config.get('Paths', {}).get('ida-install-dir', '')
    except Exception:
        pass
    return ''


DEFAULT_IDA_PATH = _load_ida_path_from_config() or r"C:\Program Files\IDA Professional 9.0"


def update_ida_config(ida_path: str = None) -> None:
    """Update the idapro config file to use the specified IDA installation."""
    if ida_path is None:
        ida_path = DEFAULT_IDA_PATH

    try:
        config_dir = Path(os.getenv('APPDATA')) / "Hex-Rays" / "IDA Pro"
        config_path = config_dir / "ida-config.json"
        config_dir.mkdir(parents=True, exist_ok=True)

        if config_path.exists():
            with open(config_path, 'r') as f:
                config = json.load(f)
        else:
            config = {"Paths": {}}

        config['Paths']['ida-install-dir'] = ida_path

        with open(config_path, 'w') as f:
            json.dump(config, f, indent=4)

    except Exception as e:
        raise IDAEnvironmentError(f"Failed to update IDA config: {e}")


def setup_ida_environment(ida_path: str = None) -> str:
    """Setup IDA Pro environment for idalib usage, must be called before importing IDA modules."""
    if ida_path is None:
        ida_path = DEFAULT_IDA_PATH

    ida_path_obj = Path(ida_path)
    if not ida_path_obj.exists():
        raise IDAEnvironmentError(f"IDA installation not found at: {ida_path}")

    try:
        # Update config file
        update_ida_config(ida_path)

        # Set environment variables
        os.environ['IDADIR'] = ida_path
        os.environ['IDAUSR'] = os.path.join(ida_path, 'plugins')

        # Remove any existing IDA paths from sys.path to avoid conflicts
        sys.path = [p for p in sys.path if 'IDA Professional' not in p]

        # Add IDA Python paths (order matters!)
        # 1. Native modules directory (.pyd files)
        sys.path.insert(0, os.path.join(ida_path, 'python', '3', 'ida_64'))
        # 2. Python 3 directory
        sys.path.insert(0, os.path.join(ida_path, 'python', '3'))
        # 3. Base python directory
        sys.path.insert(0, os.path.join(ida_path, 'python'))

        return ida_path

    except Exception as e:
        raise IDAEnvironmentError(f"Failed to setup IDA environment: {e}")


def get_ida_path() -> str:
    """Get the currently configured IDA installation path."""
    ida_path = os.environ.get('IDADIR')
    if not ida_path:
        raise IDAEnvironmentError("IDADIR environment variable not set. Call setup_ida_environment() first.")

    return ida_path


def verify_ida_installation(ida_path: str = None) -> bool:
    """Verify that IDA Pro is properly installed and accessible."""
    if ida_path is None:
        ida_path = get_ida_path()

    ida_path_obj = Path(ida_path)

    # Check essential files
    essential_files = [
        ida_path_obj / "idat64.exe",
        ida_path_obj / "python" / "3",
        ida_path_obj / "python" / "3" / "ida_64"
    ]

    for file_path in essential_files:
        if not file_path.exists():
            raise IDAEnvironmentError(f"Essential IDA component missing: {file_path}")

    return True
