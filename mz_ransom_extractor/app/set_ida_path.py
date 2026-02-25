"""CLI command to configure IDA Pro installation path."""

import sys
import argparse

from ..config.ida_env import update_ida_config, verify_ida_installation, DEFAULT_IDA_PATH
from ..core.errors import IDAEnvironmentError


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="mz-set-ida",
        description="Set IDA Pro installation path for MZ-RansomExtractor",
        epilog=f"""
Examples:
  mz-set-ida "C:\\Program Files\\IDA Professional 9.0"
  mz-set-ida "D:\\Tools\\IDA Pro 9.0"

Current default: {DEFAULT_IDA_PATH}

The path is saved to %APPDATA%\\Hex-Rays\\IDA Pro\\ida-config.json
        """
    )
    parser.add_argument(
        "ida_path",
        help="Full path to IDA Pro installation directory"
    )
    args = parser.parse_args(argv)

    try:
        verify_ida_installation(args.ida_path)
        update_ida_config(args.ida_path)
        print(f"[+] IDA Pro path saved: {args.ida_path}")
        return 0

    except IDAEnvironmentError as e:
        print(f"[!] {e}")
        return 1
    except Exception as e:
        print(f"[!] Unexpected error: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
