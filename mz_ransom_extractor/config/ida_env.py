#!/usr/bin/env python3
"""
IDA Pro Environment Configuration

Manages IDA Pro installation path configuration for idalib.
Must be called BEFORE importing any IDA modules.
"""

import os
import json
import sys
from pathlib import Path

from ..core.errors import IDAEnvironmentError


# Default IDA Pro installation path (can be overridden)
DEFAULT_IDA_PATH = r"D:\\BoB_Digital_Forensic\\Digital_Forensic_Tools\\IDA Professional 9.0"


def update_ida_config(ida_path: str = None) -> None:
    """
    Update the idapro config file to use specified IDA installation.

    Args:
        ida_path: Path to IDA installation (defaults to DEFAULT_IDA_PATH)

    Raises:
        IDAEnvironmentError: If config update fails
    """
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
    """
    Setup IDA Pro environment for idalib usage.

    This function MUST be called before importing any IDA modules.

    Steps:
    1. Updates IDA config file
    2. Sets IDADIR environment variable
    3. Adds IDA Python paths to sys.path
    4. Cleans up any conflicting paths

    Args:
        ida_path: Path to IDA installation (defaults to DEFAULT_IDA_PATH)

    Returns:
        str: IDA installation path that was configured

    Raises:
        IDAEnvironmentError: If setup fails or IDA path is invalid
    """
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
    """
    Get the currently configured IDA installation path.

    Returns:
        str: IDA installation path from IDADIR environment variable

    Raises:
        IDAEnvironmentError: If IDADIR not set
    """
    ida_path = os.environ.get('IDADIR')
    if not ida_path:
        raise IDAEnvironmentError("IDADIR environment variable not set. Call setup_ida_environment() first.")

    return ida_path


def verify_ida_installation(ida_path: str = None) -> bool:
    """
    Verify that IDA Pro is properly installed and accessible.

    Args:
        ida_path: Path to verify (defaults to current IDADIR)

    Returns:
        bool: True if installation is valid

    Raises:
        IDAEnvironmentError: If installation is invalid
    """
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
