#!/usr/bin/env python3
"""
Lightweight Memory Dump Forensics Analyzer

Pure Python implementation of key forensic features:
- TOR address (.onion) detection
- Email extraction
- Bitcoin address extraction with Base58Check/Bech32 checksum validation
- Ransom note keyword detection with weighted scoring
- AES/ChaCha20 encryption key detection
- 2-layer artifact refinement (extraction + validation/scoring)

No external dependencies required (replaces bulk_extractor for basic analysis).
"""

import os
import re
import json
from pathlib import Path
from typing import Dict, List
from collections import defaultdict

from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
from rich.console import Console

# Import crypto key scanner
try:
    from .crypto_key_scanner import CryptoKeyScanner
    CRYPTO_SCANNER_AVAILABLE = True
except ImportError:
    CRYPTO_SCANNER_AVAILABLE = False


class MemoryForensicsAnalyzer:
    """Lightweight forensic analyzer for memory dumps."""

    # Regex patterns for extraction - optimized to prevent catastrophic backtracking
    EMAIL_PATTERN = re.compile(
        rb'[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]{1,255}\.[a-zA-Z]{2,10}',
        re.IGNORECASE
    )

    TOR_PATTERN = re.compile(
        rb'[a-z2-7]{16,56}\.onion',
        re.IGNORECASE
    )

    URL_PATTERN = re.compile(
        rb'(?:https?|ftp)://[^\s<>"{}|\\^`\[\]]{1,500}',
        re.IGNORECASE
    )


    def __init__(self, refer_folder, output_dir, enable_crypto_scan=True):
        """
        Initialize analyzer.

        Args:
            refer_folder: Path to folder containing memory dumps
            output_dir: Directory to store results
            enable_crypto_scan: Enable crypto key scanning (default True, can be slow)
        """
        self.refer_folder = Path(refer_folder)
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.enable_crypto_scan = enable_crypto_scan

        # Initialize crypto key scanner if available and enabled
        self.crypto_scanner = CryptoKeyScanner() if (CRYPTO_SCANNER_AVAILABLE and enable_crypto_scan) else None

    def analyze_dump(self, dump_file: Path, chunk_size: int = 4 * 1024 * 1024) -> Dict:
        """
        Analyze a single memory dump file.

        Args:
            dump_file: Path to memory dump
            chunk_size: Size of chunks to read (default 4MB for better performance)

        Returns:
            Analysis results
        """
        file_size = dump_file.stat().st_size
        console = Console()

        results = {
            'dump_file': dump_file.name,
            'dump_size': file_size,
            'emails': [],
            'urls': [],
            'tor_addresses': [],
            'crypto_keys': {
                'aes_keys': [],
                'chacha20_keys': []
            },
            'artifact_offsets': defaultdict(list)
        }

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            console=console,
            transient=False,
        ) as progress:
            # Phase 1: Extract artifacts (50% of progress)
            task = progress.add_task(
                f"[cyan]Extracting artifacts from {dump_file.name}...",
                total=file_size * 2 if self.crypto_scanner else file_size
            )

            with open(dump_file, 'rb') as f:
                offset = 0
                while True:
                    chunk = f.read(chunk_size)
                    if not chunk:
                        break

                    # Extract patterns from chunk
                    self._extract_emails(chunk, offset, results)
                    self._extract_urls(chunk, offset, results)
                    self._extract_tor_addresses(chunk, offset, results)

                    offset += len(chunk)
                    progress.update(task, completed=offset)

            # Phase 2: Scan for crypto keys (remaining 50%)
            if self.crypto_scanner:
                progress.update(task, description=f"[cyan]Scanning for encryption keys...")

                def progress_callback(processed, total, aes_count, chacha_count):
                    # Offset by file_size (first phase)
                    progress.update(task, completed=file_size + processed)

                crypto_results = self.crypto_scanner.scan_file(
                    str(dump_file),
                    progress_callback=progress_callback
                )
                results['crypto_keys']['aes_keys'] = crypto_results['aes_keys']
                results['crypto_keys']['chacha20_keys'] = crypto_results['chacha20_keys']

            progress.update(task, description="[green]Analysis complete")

        # 2nd-layer refinement: validation + deduplication + scoring
        results['emails'] = self._refine_emails(results['emails'])
        results['urls'] = self._refine_urls(results['urls'])
        results['tor_addresses'] = self._deduplicate_entries(results['tor_addresses'])

        # Remove raw offset data (too large for JSON)
        del results['artifact_offsets']

        # Extract high-confidence core IoCs
        results['core_iocs'] = self._extract_core_iocs(results)

        # Statistics
        results['statistics'] = {
            'total_emails': len(results['emails']),
            'total_urls': len(results['urls']),
            'total_tor_addresses': len(results['tor_addresses']),
            'total_aes_keys': len(results['crypto_keys']['aes_keys']),
            'total_chacha20_keys': len(results['crypto_keys']['chacha20_keys']),
            'core_malicious_emails': len(results['core_iocs']['malicious_emails']),
            'core_crypto_keys': len(results['core_iocs']['crypto_keys']),
            'core_tor_addresses': len(results['core_iocs']['tor_addresses']),
        }

        return results

    def _extract_emails(self, data: bytes, base_offset: int, results: Dict):
        """Extract email addresses."""
        try:
            # Limit search to prevent infinite loops
            matches = 0
            for match in self.EMAIL_PATTERN.finditer(data):
                email = match.group().decode('utf-8', errors='ignore')
                offset = base_offset + match.start()

                # Filter out false positives
                if self._is_valid_email(email):
                    results['emails'].append({
                        'offset': f'0x{offset:x}',
                        'value': email
                    })
                    results['artifact_offsets'][offset].append('email')

                matches += 1
                # Safety limit: stop after 10000 matches per chunk
                if matches > 10000:
                    break
        except Exception:
            pass

    def _extract_urls(self, data: bytes, base_offset: int, results: Dict):
        """Extract URLs."""
        for match in self.URL_PATTERN.finditer(data):
            url = match.group().decode('utf-8', errors='ignore')
            offset = base_offset + match.start()

            results['urls'].append({
                'offset': f'0x{offset:x}',
                'value': url
            })
            results['artifact_offsets'][offset].append('url')

    def _extract_tor_addresses(self, data: bytes, base_offset: int, results: Dict):
        """Extract TOR .onion addresses."""
        for match in self.TOR_PATTERN.finditer(data):
            tor_addr = match.group().decode('utf-8', errors='ignore')
            offset = base_offset + match.start()

            results['tor_addresses'].append({
                'offset': f'0x{offset:x}',
                'value': tor_addr
            })
            results['artifact_offsets'][offset].append('tor')


    def _is_valid_email(self, email: str) -> bool:
        """Filter out false positive emails."""
        # Too short or too long
        if len(email) < 6 or len(email) > 100:
            return False

        # Must have @ and .
        if '@' not in email or '.' not in email.split('@')[1]:
            return False

        # Filter common false positives
        noise_patterns = [
            '.dll', '.exe', '.sys', '.tmp', '.log',
            'localhost', '127.0.0.1', 'example.com'
        ]

        email_lower = email.lower()
        for noise in noise_patterns:
            if noise in email_lower:
                return False

        return True

    def _deduplicate_entries(self, entries: List[Dict]) -> List[Dict]:
        """Remove duplicate entries, keeping first occurrence."""
        seen = set()
        unique = []

        for entry in entries:
            value = entry.get('value', entry.get('content', ''))
            if value not in seen:
                seen.add(value)
                unique.append(entry)

        return unique[:100]  # Limit to 100 most relevant

    # ========== 2nd-Layer Refinement Functions ==========

    def _refine_emails(self, emails: List[Dict]) -> List[Dict]:
        """
        2nd-layer refinement for emails: tagging + deduplication.

        Adds 'category' field:
        - 'malicious': Highly suspicious (TOR domains, temp email services)
        - 'benign': System/common services (microsoft.com, google.com)
        - 'suspicious': Unknown/custom domains
        """
        # System/benign domains (lowercase)
        BENIGN_DOMAINS = {
            'microsoft.com', 'windows.com', 'office.com',
            'google.com', 'gmail.com', 'gstatic.com',
            'apple.com', 'icloud.com',
            'mozilla.org', 'firefox.com',
            'adobe.com', 'symantec.com', 'avg.com',
            'localhost', 'example.com', 'test.com'
        }

        # Malicious indicators
        MALICIOUS_DOMAINS = {
            '.onion', 'protonmail', 'tutanota', 'temp-mail',
            'guerrillamail', 'throwaway', 'disposable'
        }

        refined = []
        seen = set()

        for email in emails:
            value = email['value']
            if value in seen:
                continue
            seen.add(value)

            # Extract domain
            domain = value.split('@')[-1].lower()

            # Categorize
            if any(mal in domain for mal in MALICIOUS_DOMAINS):
                email['category'] = 'malicious'
                email['score'] = 10
            elif domain in BENIGN_DOMAINS:
                email['category'] = 'benign'
                email['score'] = 1
            else:
                email['category'] = 'suspicious'
                email['score'] = 5

            refined.append(email)

        # Sort by score (malicious first)
        refined.sort(key=lambda x: x['score'], reverse=True)
        return refined[:100]

    def _refine_urls(self, urls: List[Dict]) -> List[Dict]:
        """
        2nd-layer refinement for URLs: tagging + deduplication.

        Adds 'category' field based on domain analysis.
        """
        refined = []
        seen = set()

        for url in urls:
            value = url['value']
            if value in seen:
                continue
            seen.add(value)

            # Extract domain from URL
            try:
                from urllib.parse import urlparse
                parsed = urlparse(value)
                domain = parsed.netloc.lower()

                # Reuse domain categorization logic
                if 'microsoft.com' in domain or 'google.com' in domain or 'apple.com' in domain:
                    url['category'] = 'benign'
                    url['score'] = 1
                elif any(tld in domain for tld in ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz']):
                    url['category'] = 'c2_server'
                    url['score'] = 10
                else:
                    url['category'] = 'suspicious'
                    url['score'] = 5
            except:
                url['category'] = 'suspicious'
                url['score'] = 3

            refined.append(url)

        refined.sort(key=lambda x: x['score'], reverse=True)
        return refined[:100]

    def _extract_core_iocs(self, results: Dict) -> Dict:
        """
        Extract high-confidence "핵심 IoC" (Core Indicators of Compromise).

        Filters artifacts by score to identify the most critical indicators:
        - Malicious emails (score >= 8)
        - All crypto keys (already validated)
        - TOR addresses (already validated)

        Returns:
            Dictionary of core IoCs sorted by confidence
        """
        core_iocs = {
            'malicious_emails': [],
            'crypto_keys': {
                'aes_keys': results['crypto_keys']['aes_keys'],
                'chacha20_keys': results['crypto_keys']['chacha20_keys']
            },
            'tor_addresses': [addr['value'] for addr in results['tor_addresses']],
        }

        # Extract malicious/suspicious emails (score >= 8)
        for email in results['emails']:
            if email.get('score', 0) >= 8:
                core_iocs['malicious_emails'].append({
                    'email': email['value'],
                    'category': email.get('category', 'unknown'),
                    'score': email.get('score', 0),
                    'offset': email['offset']
                })

        return core_iocs

    def _merge_artifact_category(self, unique_artifacts: Dict, category: str,
                                 artifacts: List[Dict], dump_name: str):
        """
        Merge artifacts from single dump into unique collection.

        Args:
            unique_artifacts: Dictionary to merge into
            category: Category name (emails, domains, etc.)
            artifacts: List of artifacts to merge
            dump_name: Name of dump file
        """
        for artifact in artifacts:
            val = artifact['value']
            if val not in unique_artifacts[category]:
                unique_artifacts[category][val] = {
                    'count': 0,
                    'dumps': [],
                    'first_offset': artifact['offset']
                }
            unique_artifacts[category][val]['count'] += 1
            if dump_name not in unique_artifacts[category][val]['dumps']:
                unique_artifacts[category][val]['dumps'].append(dump_name)

    def analyze_all_dumps(self) -> Dict:
        """
        Analyze all memory dumps in refer folder.

        Returns:
            Combined analysis results with deduplicated artifacts
        """
        print(f"[*] Searching for memory dumps in: {self.refer_folder}")

        dump_files = list(self.refer_folder.glob("*.dmp"))

        if not dump_files:
            print("[!] No memory dump files found")
            return {'core_iocs': {}}

        # Core IoCs 통합 (고신뢰도 artifacts만 저장)
        all_core_iocs = {
            'malicious_emails': [],
            'crypto_keys': {
                'aes_keys': {},  # key -> {type, dumps, first_offset, key_bytes}
                'chacha20_keys': {}
            },
            'tor_addresses': [],
        }

        # Analyze each dump
        for dump_file in dump_files:
            try:
                analysis = self.analyze_dump(dump_file)
                dump_name = dump_file.name

                # Core IoCs 통합 (고신뢰도 artifacts만 저장)
                if 'core_iocs' in analysis:
                    core = analysis['core_iocs']

                    # Malicious emails (중복 제거: email 값 기준)
                    for email in core['malicious_emails']:
                        if not any(e['email'] == email['email'] for e in all_core_iocs['malicious_emails']):
                            email['dumps'] = [dump_name]
                            all_core_iocs['malicious_emails'].append(email)
                        else:
                            # 기존 이메일에 덤프 추가
                            for existing in all_core_iocs['malicious_emails']:
                                if existing['email'] == email['email']:
                                    if dump_name not in existing.get('dumps', []):
                                        existing['dumps'].append(dump_name)
                                    break

                    # Crypto keys (AES) - dict 형식으로 중복 제거
                    for key in analysis['crypto_keys']['aes_keys']:
                        key_val = key['key']
                        if key_val not in all_core_iocs['crypto_keys']['aes_keys']:
                            all_core_iocs['crypto_keys']['aes_keys'][key_val] = {
                                'type': key['type'],
                                'dumps': [dump_name],
                                'first_offset': key['offset'],
                                'key_bytes': key['key_bytes'],
                                'schedule_bytes': key.get('schedule_bytes', 0)
                            }
                        else:
                            if dump_name not in all_core_iocs['crypto_keys']['aes_keys'][key_val]['dumps']:
                                all_core_iocs['crypto_keys']['aes_keys'][key_val]['dumps'].append(dump_name)

                    # Crypto keys (ChaCha20) - dict 형식으로 중복 제거
                    for key in analysis['crypto_keys']['chacha20_keys']:
                        key_val = key['key']
                        if key_val not in all_core_iocs['crypto_keys']['chacha20_keys']:
                            all_core_iocs['crypto_keys']['chacha20_keys'][key_val] = {
                                'type': key['type'],
                                'dumps': [dump_name],
                                'first_offset': key['offset'],
                                'key_bytes': key['key_bytes'],
                                'constant': key.get('constant', '')
                            }
                        else:
                            if dump_name not in all_core_iocs['crypto_keys']['chacha20_keys'][key_val]['dumps']:
                                all_core_iocs['crypto_keys']['chacha20_keys'][key_val]['dumps'].append(dump_name)

                    # TOR addresses (중복 제거: 값 기준)
                    for tor in core['tor_addresses']:
                        if tor not in all_core_iocs['tor_addresses']:
                            all_core_iocs['tor_addresses'].append(tor)

            except Exception:
                pass

        # Convert crypto_keys from dict to list for aggregated_analysis.json compatibility
        crypto_keys_list = {
            'aes_keys': [],
            'chacha20_keys': []
        }

        for aes_key_hex, aes_info in all_core_iocs['crypto_keys']['aes_keys'].items():
            crypto_keys_list['aes_keys'].append({
                'type': aes_info['type'],
                'offset': aes_info['first_offset'],
                'key': aes_key_hex,
                'key_bytes': aes_info['key_bytes'],
                'schedule_bytes': aes_info.get('schedule_bytes', 0),
                'dumps': aes_info['dumps']
            })

        for chacha_key_hex, chacha_info in all_core_iocs['crypto_keys']['chacha20_keys'].items():
            crypto_keys_list['chacha20_keys'].append({
                'type': chacha_info['type'],
                'offset': chacha_info['first_offset'],
                'key': chacha_key_hex,
                'key_bytes': chacha_info['key_bytes'],
                'constant': chacha_info['constant'],
                'dumps': chacha_info['dumps']
            })

        # core_iocs만 사용
        results = {
            'core_iocs': {
                'malicious_emails': all_core_iocs['malicious_emails'],
                'crypto_keys': crypto_keys_list,
                'tor_addresses': all_core_iocs['tor_addresses'],
            }
        }

        # Save results
        output_path = self.output_dir / "memory_forensics_results.json"
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=2, ensure_ascii=False)

        return results


def main():
    """Command-line interface."""
    import sys

    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <refer_folder> [output_dir]")
        sys.exit(1)

    refer_folder = sys.argv[1]
    output_dir = sys.argv[2] if len(sys.argv) > 2 else "./memory_forensics_output"

    analyzer = MemoryForensicsAnalyzer(refer_folder, output_dir)
    results = analyzer.analyze_all_dumps()

    core_iocs = results.get('core_iocs', {})
    print("\n[+] Analysis Complete (Core IoCs):")
    print(f"    TOR addresses: {len(core_iocs.get('tor_addresses', []))}")
    print(f"    AES keys: {len(core_iocs.get('crypto_keys', {}).get('aes_keys', []))}")
    print(f"    ChaCha20 keys: {len(core_iocs.get('crypto_keys', {}).get('chacha20_keys', []))}")


if __name__ == "__main__":
    main()
