#!/usr/bin/env python3
"""
Artifact Aggregator

Combines static analysis results, hooking logs, and memory dumps into a consolidated JSON
for LLM-based decryption analysis.
"""

import json
import sys
from pathlib import Path
from typing import Dict, List, Optional

from ..dynamic.ndjson_parser import NDJSONParser
from ..dynamic.memory_forensics import MemoryForensicsAnalyzer
from ...core.constants import DEFAULT_SETTINGS


class ArtifactAggregator:
    """Aggregates all analysis artifacts into a unified format."""

    def __init__(self, static_json_path, refer_folder_path, output_path):
        """
        Initialize the aggregator.

        Args:
            static_json_path: Path to static_analysis.json
            refer_folder_path: Path to referFolder with hooking logs and dumps
            output_path: Path to save aggregated JSON
        """
        self.static_json_path = Path(static_json_path)
        self.refer_folder = Path(refer_folder_path)
        self.output_path = Path(output_path)

        if not self.static_json_path.exists():
            raise FileNotFoundError(f"Static analysis not found: {static_json_path}")
        if not self.refer_folder.exists():
            raise FileNotFoundError(f"Reference folder not found: {refer_folder_path}")

    def load_static_analysis(self) -> Dict:
        """Load static analysis JSON and clean unnecessary fields."""
        with open(self.static_json_path) as f:
            data = json.load(f)

        # Clean FindCrypt3 crypto_constants - keep only useful fields
        if 'findcrypt' in data and data['findcrypt'] and 'crypto_constants' in data['findcrypt']:
            cleaned_constants = []
            for const in data['findcrypt']['crypto_constants']:
                cleaned = {
                    'name': const.get('name'),
                    'address': const.get('address'),
                    'xrefs': const.get('xrefs'),
                }
                cleaned_constants.append(cleaned)
            data['findcrypt']['crypto_constants'] = cleaned_constants

            # Remove identification_tags if present
            data['findcrypt'].pop('identification_tags', None)

        return data

    def load_hooking_logs(self) -> List[Dict]:
        """
        Load all hooking log JSON files from referFolder.
        Handles both regular JSON and NDJSON (New Line Delimited JSON) formats.

        Returns:
            List of hooking log data (cleaned)
        """
        hooking_logs = []

        # Fields to remove from metadata
        metadata_remove = {'process_id', 'log_path', 'notes', 'process_name'}
        # Fields to remove from events
        event_remove = {'type', 'process_id', 'process_name'}

        for json_file in self.refer_folder.glob("*.json"):
            try:
                with open(json_file, 'r', encoding='utf-8') as f:
                    content = f.read()

                # Parse using unified NDJSON parser (handles both JSON and NDJSON)
                data = NDJSONParser.parse(content, fix_spacing=True)

                # Clean metadata
                metadata = data.get('metadata', {})
                cleaned_metadata = {k: v for k, v in metadata.items() if k not in metadata_remove}

                # Clean events
                events = data.get('events', [])
                cleaned_events = []
                for event in events:
                    cleaned_event = {k: v for k, v in event.items() if k not in event_remove}
                    cleaned_events.append(cleaned_event)

                hooking_logs.append({
                    'source_file': json_file.name,
                    'metadata': cleaned_metadata,
                    'events': cleaned_events
                })

            except Exception:
                pass

        return hooking_logs

    def find_memory_dumps(self) -> List[Dict]:
        """
        Find and catalog memory dump files.

        Returns:
            List of memory dump metadata
        """
        dumps = []

        for dmp_file in self.refer_folder.glob("*.dmp"):
            dump_info = {
                'filename': dmp_file.name,
                'path': str(dmp_file.resolve()),
                'size_bytes': dmp_file.stat().st_size,
                'type': self._classify_dump_type(dmp_file.name)
            }
            dumps.append(dump_info)

        return dumps

    def _classify_dump_type(self, filename: str) -> str:
        """
        Classify dump type based on filename pattern.

        Args:
            filename: Dump filename

        Returns:
            Dump type (CREATE, READ, WRITE, or UNKNOWN)
        """
        filename_upper = filename.upper()
        if 'CREATE' in filename_upper:
            return 'CREATE'
        elif 'READ' in filename_upper:
            return 'READ'
        elif 'WRITE' in filename_upper:
            return 'WRITE'
        return 'UNKNOWN'

    def find_encrypted_files(self) -> List[Dict]:
        """
        Find encrypted test files in referFolder/EnCryptFile.

        Returns:
            List of encrypted file metadata
        """
        encrypted_files = []
        encrypt_dir = self.refer_folder / "EnCryptFile"

        if not encrypt_dir.exists():
            return encrypted_files

        for enc_file in encrypt_dir.iterdir():
            if enc_file.is_file():
                file_info = {
                    'filename': enc_file.name,
                    'path': str(enc_file.resolve()),
                    'size_bytes': enc_file.stat().st_size,
                    'extension': enc_file.suffix,
                    'original_extension': self._infer_original_extension(enc_file.name)
                }
                encrypted_files.append(file_info)

        return encrypted_files

    def _infer_original_extension(self, filename: str) -> Optional[str]:
        """
        Infer original file extension from encrypted filename.

        Example: cat.png.danger17 -> .png

        Args:
            filename: Encrypted filename

        Returns:
            Original extension or None
        """
        parts = filename.split('.')
        if len(parts) >= 3:
            # Assume format: name.original_ext.ransomware_ext
            return f".{parts[-2]}"
        return None

    def run_memory_forensics(self) -> Optional[Dict]:
        """
        Run memory forensics analysis on dumps.

        Uses lightweight Python-based analyzer (no bulk_extractor needed).

        Returns:
            Memory forensics results or None if failed
        """
        print("[*] Running memory forensics analysis on dumps...")

        try:
            output_dir = Path(self.output_path).parent / "memory_forensics_analysis"
            analyzer = MemoryForensicsAnalyzer(
                str(self.refer_folder),
                str(output_dir)
            )

            results = analyzer.analyze_all_dumps()
            return results

        except Exception:
            return None

    def aggregate(self) -> Dict:
        """
        Aggregate all artifacts into a unified structure.

        Returns:
            Aggregated analysis data
        """
        static_data = self.load_static_analysis()
        hooking_logs = self.load_hooking_logs()
        memory_dumps = self.find_memory_dumps()
        encrypted_files = self.find_encrypted_files()

        # Run memory forensics analysis
        memory_forensics_results = self.run_memory_forensics()

        # Build aggregated structure
        aggregated = {
            'analysis_type': 'ransomware_decryption_analysis',
            'version': '1.0',

            # Static analysis from IDA plugins
            'static_analysis': static_data,

            # Dynamic analysis from hooking
            'dynamic_analysis': {
                'hooking_logs': hooking_logs,
            },

            # Memory dump forensic analysis (lightweight Python analyzer)
            'memory_forensics': memory_forensics_results if memory_forensics_results else {},

            # Encrypted files to decrypt
            'encrypted_files': encrypted_files,
        }

        # Save aggregated JSON
        with open(self.output_path, 'w') as f:
            json.dump(aggregated, f, indent=2)

        return aggregated

    def print_summary(self, aggregated: Dict):
        """Print a human-readable summary of aggregated data."""
        print("\n" + "="*60)
        print("ARTIFACT AGGREGATION SUMMARY")
        print("="*60)

        # Static analysis
        static = aggregated['static_analysis']
        print(f"\n[Static Analysis]")
        print(f"  Binary: {static['metadata']['binary_name']}")
        print(f"  Architecture: {static['metadata']['architecture']}")
        print(f"  Plugins: {', '.join(static['plugins_run'])}")

        # Dynamic analysis
        dynamic = aggregated['dynamic_analysis']
        print(f"\n[Dynamic Analysis]")
        print(f"  Hooking logs: {len(dynamic.get('hooking_logs', []))}")

        # Memory forensics (Core IoCs only)
        memory_forensics = aggregated.get('memory_forensics', {})
        if memory_forensics:
            core_iocs = memory_forensics.get('core_iocs', {})
            crypto_keys = core_iocs.get('crypto_keys', {})

            print(f"\n[Memory Forensics - Core IoCs]")
            print(f"  TOR addresses: {len(core_iocs.get('tor_addresses', []))}")
            print(f"  AES keys: {len(crypto_keys.get('aes_keys', []))}")
            print(f"  ChaCha20 keys: {len(crypto_keys.get('chacha20_keys', []))}")

        # Encrypted files
        enc_files = aggregated['encrypted_files']
        print(f"\n[Encrypted Files]")
        print(f"  Total: {len(enc_files)}")
        for ef in enc_files:
            print(f"    - {ef['filename']} ({ef['size_bytes']} bytes)")

        print("\n" + "="*60)


def main():
    """Command-line interface."""
    if len(sys.argv) != 4:
        print(f"Usage: {sys.argv[0]} <static_json> <refer_folder> <output_json>")
        print(f"\nExample:")
        print(f"  {sys.argv[0]} ./output/static_analysis.json ./referFolder ./output/aggregated.json")
        sys.exit(1)

    static_json = sys.argv[1]
    refer_folder = sys.argv[2]
    output_json = sys.argv[3]

    try:
        aggregator = ArtifactAggregator(static_json, refer_folder, output_json)
        results = aggregator.aggregate()
        aggregator.print_summary(results)

    except Exception as e:
        print(f"[!] Error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
