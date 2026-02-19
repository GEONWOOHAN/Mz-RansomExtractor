"""
Findcrypt3 Plugin Wrapper

Executes Findcrypt3 cryptographic constant detection plugin.
"""

from pathlib import Path
from typing import Dict, Any, Optional
import csv
import json

from .base import BasePlugin
from ....core.errors import IDAPluginError


class Findcrypt3Plugin(BasePlugin):
    """
    Findcrypt3 plugin wrapper.

    Scans for cryptographic constants using YARA rules.
    Works on both x86 and x64 binaries.

    Outputs:
    - findcrypt_matches.csv: All matches with details
    - findcrypt_tags.json: Function-level crypto identification
    """

    def get_plugin_path(self) -> Path:
        """Get path to FindCrypt3 directory."""
        return self.re_plugins_dir / "FindCrypt3"

    def setup_environment(self) -> None:
        """Setup Findcrypt3 environment."""
        # Add FindCrypt3 directory to path
        self.add_to_path(self.get_plugin_path())

    def execute(self) -> None:
        """Execute Findcrypt3 plugin."""
        from findcrypt3 import Findcrypt_Plugin_t

        plugin = Findcrypt_Plugin_t()
        plugin.init()
        plugin.run(1)  # Run with store=1 to save results

    def parse_results(self) -> Optional[Dict[str, Any]]:
        """
        Parse Findcrypt3 CSV and JSON results.

        Returns:
            {
                'crypto_constants': [
                    {
                        'address': str,
                        'rules_file': str,
                        'name': str,
                        'xrefs': str,
                        'string': str,
                        'value': str,
                        'hex': str
                    },
                    ...
                ],
                'crypto_functions': {
                    'function_name': ['tag1', 'tag2', ...],
                    ...
                }
            }
        """
        csv_path = self.get_plugin_path() / "findcrypt_matches.csv"
        tags_path = self.get_plugin_path() / "findcrypt_tags.json"

        # Parse CSV (required)
        if not csv_path.exists():
            return {
                'crypto_constants': [],
                'crypto_functions': {}
            }

        results = []
        try:
            with open(csv_path, 'r', encoding='utf-8') as f:
                reader = csv.DictReader(f)
                for row in reader:
                    results.append({
                        'address': row.get('Address', ''),
                        'rules_file': row.get('Rules file', ''),
                        'name': row.get('Name', ''),
                        'xrefs': row.get('Xrefs', ''),
                        'string': row.get('String', ''),
                        'value': row.get('Value', ''),
                        'hex': row.get('Hex', '')
                    })

        except Exception as e:
            raise IDAPluginError(f"Failed to parse Findcrypt3 CSV: {e}")

        # Parse JSON tags (optional)
        crypto_functions = {}
        if tags_path.exists():
            try:
                with open(tags_path, 'r', encoding='utf-8') as f:
                    tags_data = json.load(f)

                # Format: {'function_name': ['tag1', 'tag2'], ...}
                if isinstance(tags_data, dict):
                    crypto_functions = tags_data

            except Exception:
                pass  # Non-fatal

        return {
            'crypto_constants': results,
            'crypto_functions': crypto_functions
        }
