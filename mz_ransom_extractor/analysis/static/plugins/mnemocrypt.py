"""
Mnemocrypt Plugin Wrapper

Executes Mnemocrypt cryptographic function detection plugin (x86 only).
"""

from pathlib import Path
from typing import Dict, Any, Optional
import csv

from .base import BasePlugin
from ....core.errors import IDAPluginError


class MnemocryptPlugin(BasePlugin):
    """
    Mnemocrypt plugin wrapper for x86 binaries.

    Workflow:
    1. Compute features (internal_compute_features.py)
    2. Run prediction (mnemocrypt.py plugin)
    3. Parse CSV results
    """

    def get_plugin_path(self) -> Path:
        """Get path to mnemocrypt directory."""
        return self.re_plugins_dir / "mnemocrypt"

    def setup_environment(self) -> None:
        """Setup Mnemocrypt environment."""
        import ida_diskio

        # Add plugins directory
        plug_dir = ida_diskio.get_user_idadir() + "/plugins"
        self.add_to_path(plug_dir)

        # Add mnemocrypt common directory
        mnemocrypt_common = self.get_plugin_path() / "common"
        self.add_to_path(mnemocrypt_common)

        # Add move_to_ida_plugins directory (for mnemocrypt.py)
        mnemocrypt_plugin_dir = self.get_plugin_path() / "move_to_ida_plugins"
        self.add_to_path(mnemocrypt_plugin_dir)

    def execute(self) -> None:
        """Execute Mnemocrypt plugin."""
        import idaapi

        # Step 1: Compute features
        script_path = str(self.get_plugin_path() / "common" / "internal_compute_features.py")
        idaapi.IDAPython_ExecScript(script_path, globals())

        # Step 2: Run Mnemocrypt prediction
        from mnemocrypt import MnemocryptPlugin as MnemocryptPluginClass

        plugin = MnemocryptPluginClass()
        plugin.init()
        plugin.run(1)  # Run with store=1 to save results

    def parse_results(self) -> Optional[Dict[str, Any]]:
        """
        Parse Mnemocrypt CSV results.

        Returns:
            {
                'crypto_functions': [
                    {
                        'binary_name': str,
                        'function_name': str,
                        'crypto_confidence': float,
                        'identification_tags': str
                    },
                    ...
                ]
            }
        """
        csv_path = self.get_plugin_path() / "tool" / "mnemocrypt_predictions.csv"

        self.validate_output_file(csv_path, "CSV results")

        try:
            results = []
            with open(csv_path, 'r', encoding='utf-8') as f:
                reader = csv.DictReader(f)
                for row in reader:
                    results.append({
                        'binary_name': row.get('Binary Name', ''),
                        'function_name': row.get('Function Name', ''),
                        'crypto_confidence': float(row.get('Confidence Score', 0)),
                        'identification_tags': row.get('Identification Tags', '')
                    })

            return {'crypto_functions': results}

        except Exception as e:
            raise IDAPluginError(f"Failed to parse Mnemocrypt results: {e}")
