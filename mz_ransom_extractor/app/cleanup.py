"""
RansomExtractor Cleanup

Removes all generated files from the pipeline to start fresh.
"""

import sys
import shutil
from pathlib import Path
import argparse

from ..config import Settings


class Cleanup:
    """Clean up all generated files from RansomExtractor pipeline."""

    def __init__(self, project_root=None, re_plugins_dir=None):
        self.project_root = Path(project_root) if project_root else Settings.PROJECT_ROOT
        self.re_plugins_dir = Path(re_plugins_dir) if re_plugins_dir else Settings.RE_PLUGINS_DIR

    def remove_output_dir(self, output_dir="./output") -> bool:
        """Remove the entire output directory. Returns True if removed."""
        output_path = self.project_root / output_dir
        if output_path.exists():
            print(f"[*] Removing output directory: {output_path}")
            shutil.rmtree(output_path)
            print(f"    [+] Removed")
            return True
        return False

    def remove_intermediate_files(self) -> int:
        """Remove intermediate files. Returns count of removed items."""
        count = 0

        # Mnemocrypt files
        tool_dir = self.re_plugins_dir / "mnemocrypt" / "tool"
        if tool_dir.exists():
            print(f"[*] Cleaning intermediate files in: {tool_dir}")

            for filename in ["mnemocrypt_predictions.csv", "immediate_crypto_functions.json",
                           "immediate_non_crypto_functions.json", "unrecognized_mnemonics.json"]:
                file_path = tool_dir / filename
                if file_path.exists():
                    file_path.unlink()
                    print(f"    [+] Removed: {filename}")
                    count += 1

            computed_features_dir = tool_dir / "computed_features"
            if computed_features_dir.exists():
                shutil.rmtree(computed_features_dir)
                print(f"    [+] Removed: computed_features/")
                count += 1

        # FindCrypt3 files
        findcrypt_dir = self.re_plugins_dir / "FindCrypt3"
        if findcrypt_dir.exists():
            print(f"[*] Cleaning FindCrypt3 output files in: {findcrypt_dir}")

            for filename in ["findcrypt_matches.csv", "findcrypt_tags.json"]:
                file_path = findcrypt_dir / filename
                if file_path.exists():
                    file_path.unlink()
                    print(f"    [+] Removed: {filename}")
                    count += 1

        return count

    def remove_python_cache(self) -> int:
        """Remove Python cache files. Returns count of removed items."""
        count = 0
        for pycache_dir in self.project_root.rglob("__pycache__"):
            if ".venv" in str(pycache_dir):
                continue
            shutil.rmtree(pycache_dir)
            count += 1

        for ext in [".pyc", ".pyo"]:
            for pyc_file in self.project_root.rglob(f"*{ext}"):
                if ".venv" in str(pyc_file):
                    continue
                pyc_file.unlink()
                count += 1

        if count > 0:
            print(f"[*] Cleaned {count} Python cache files/directories")

        return count

    def clean_all(self, keep_output=False, include_cache=True):
        """Clean all generated files."""
        print("\n" + "="*70)
        print("RansomExtractor Cleanup")
        print("="*70 + "\n")

        self.remove_intermediate_files()

        if include_cache:
            self.remove_python_cache()

        if not keep_output:
            self.remove_output_dir()
        else:
            print("[*] Keeping output directory (--keep-output flag)")

        print("\n" + "="*70)
        print("Cleanup complete!")
        print("="*70 + "\n")


def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Clean up generated files from RansomExtractor pipeline",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  mz-cleanup --all              # Clean everything
  mz-cleanup --all --keep-output # Keep output directory
  mz-cleanup --output           # Clean only output directory
  mz-cleanup --cache            # Clean only Python cache
        """
    )

    parser.add_argument("--all", action="store_true", help="Clean all generated files")
    parser.add_argument("--output", action="store_true", help="Clean only output directory")
    parser.add_argument("--intermediate", action="store_true", help="Clean only RE_plugins intermediate files")
    parser.add_argument("--cache", action="store_true", help="Clean only Python cache files")
    parser.add_argument("--keep-output", action="store_true", help="Keep output directory when using --all")
    parser.add_argument("--skip-cache", action="store_true", help="Skip cleaning cache when using --all")
    parser.add_argument("--output-dir", type=str, default="./output", help="Output directory path")

    return parser


def main(argv=None) -> int:
    parser = create_parser()
    args = parser.parse_args(argv)

    cleaner = Cleanup()

    if args.all:
        cleaner.clean_all(keep_output=args.keep_output, include_cache=not args.skip_cache)
    elif args.output:
        if not cleaner.remove_output_dir(args.output_dir):
            print("[*] Output directory not found")
    elif args.intermediate:
        if cleaner.remove_intermediate_files() == 0:
            print("[*] No intermediate files found")
    elif args.cache:
        if cleaner.remove_python_cache() == 0:
            print("[*] No cache files found")
    else:
        parser.print_help()
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
