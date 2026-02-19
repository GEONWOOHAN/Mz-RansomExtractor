"""
Command Line Interface

Entry point for the RansomExtractor pipeline.
"""

import sys
import argparse

from ..config import Settings
from .pipeline import RansomExtractorPipeline


def create_parser() -> argparse.ArgumentParser:
    """Create argument parser."""
    parser = argparse.ArgumentParser(
        prog="mz-ransom-extractor",
        description="RansomExtractor - Automated Ransomware Analysis Pipeline",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"""
Examples:
  # Basic usage (uses default referFolder and output from project root)
  python -m mz_ransom_extractor malware.exe

  # Specify all paths
  python -m mz_ransom_extractor malware.exe -r ./referFolder -o ./output

  # Or using the installed command
  mz-ransom-extractor malware.exe

Default Paths (from Settings):
  - referFolder: {Settings.DEFAULT_REFER_FOLDER}
  - output: {Settings.PROJECT_ROOT / Settings.OUTPUT_DIR}
  - RE_plugins: {Settings.RE_PLUGINS_DIR}

Pipeline Phases:
  1. Binary Architecture Detection (x86 vs x64)
  2. Static Analysis (IDA + Mnemocrypt/Findcrypt)
  3. Artifact Aggregation (Static + Hooking logs + Memory dumps)
  4. Decryption Analysis (LLM via MCP)

Output:
  - Static analysis JSON (IDA plugin results)
  - Aggregated artifacts JSON (all data unified)
  - LLM prompt for decryption analysis
  - Decryption result JSON
        """
    )

    parser.add_argument(
        "binary",
        help="Path to ransomware binary"
    )
    parser.add_argument(
        "-r", "--refer-folder",
        dest="refer_folder",
        default=None,
        help=f"Path to referFolder with hooking logs and dumps (default: {Settings.DEFAULT_REFER_FOLDER})"
    )
    parser.add_argument(
        "-o", "--output-dir",
        dest="output_dir",
        default=None,
        help=f"Output directory for results (default: {Settings.PROJECT_ROOT / Settings.OUTPUT_DIR})"
    )
    parser.add_argument(
        "--re-plugins-dir",
        dest="re_plugins_dir",
        default=None,
        help=f"RE_plugins directory path (default: {Settings.RE_PLUGINS_DIR})"
    )

    return parser


def main(argv=None) -> int:
    """
    Main entry point.

    Args:
        argv: Command line arguments (defaults to sys.argv)

    Returns:
        Exit code (0 for success, 1 for failure)
    """
    parser = create_parser()
    args = parser.parse_args(argv)

    try:
        pipeline = RansomExtractorPipeline(
            binary_path=args.binary,
            refer_folder=args.refer_folder,
            output_dir=args.output_dir,
            re_plugins_dir=args.re_plugins_dir,
        )

        success = pipeline.run()
        return 0 if success else 1

    except FileNotFoundError as e:
        print(f"[!] Error: {e}")
        return 1
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user")
        return 130
    except Exception as e:
        print(f"[!] Unexpected error: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
