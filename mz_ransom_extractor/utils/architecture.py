"""
Binary Architecture Detection

Detects x86 vs x64 architecture from PE headers.
"""

import struct
from pathlib import Path
from typing import Literal

from ..core.errors import AnalysisError


# PE machine types
MACHINE_TYPES = {
    0x014c: 'x86',  # IMAGE_FILE_MACHINE_I386
    0x8664: 'x64',  # IMAGE_FILE_MACHINE_AMD64
    0x0200: 'x64',  # IMAGE_FILE_MACHINE_IA64
}


def detect_architecture(binary_path: str) -> Literal['x86', 'x64']:
    """
    Detect binary architecture from PE headers.

    Args:
        binary_path: Path to binary file

    Returns:
        'x86' or 'x64'

    Raises:
        AnalysisError: If architecture cannot be determined
    """
    binary_path_obj = Path(binary_path)

    if not binary_path_obj.exists():
        raise AnalysisError(f"Binary not found: {binary_path}")

    try:
        with open(binary_path, 'rb') as f:
            # Read DOS header
            dos_header = f.read(2)
            if dos_header != b'MZ':
                raise AnalysisError("Not a valid PE file (missing MZ signature)")

            # Get PE header offset
            f.seek(60)  # e_lfanew offset
            pe_offset = struct.unpack('<I', f.read(4))[0]

            # Read PE signature
            f.seek(pe_offset)
            pe_sig = f.read(4)
            if pe_sig != b'PE\x00\x00':
                raise AnalysisError("Not a valid PE file (missing PE signature)")

            # Read machine type from COFF header
            machine_type = struct.unpack('<H', f.read(2))[0]

            # Map to architecture
            arch = MACHINE_TYPES.get(machine_type)
            if not arch:
                raise AnalysisError(
                    f"Unsupported machine type: 0x{machine_type:04x}"
                )

            return arch

    except struct.error as e:
        raise AnalysisError(f"Failed to parse PE headers: {e}")
    except Exception as e:
        raise AnalysisError(f"Failed to detect architecture: {e}")
