"""
MZ-RansomExtractor CLI Entry Point

Allows running the package directly:
    python -m mz_ransom_extractor <binary> <refer_folder> <output_dir>

Or from the package directory:
    cd mz_ransom_extractor
    python -m . <binary> <refer_folder> <output_dir>
"""

import sys
from .app.cli import main

if __name__ == "__main__":
    sys.exit(main())
