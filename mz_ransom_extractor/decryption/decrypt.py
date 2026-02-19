"""
Decryption Engine

Performs automated decryption attempts using extracted keys and IVs
from ransomware analysis.
"""

import json
import sys
from pathlib import Path
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass, field

from .algorithms import (
    get_aes_cipher, unpad, AES_MODES,
    run_chacha,
    salsa_keystream,
    hc128_keystream_bytes,
)


@dataclass
class CryptoCandidate:
    """Represents a candidate key/IV pair for decryption."""
    key_hex: str
    iv_hex: Optional[str] = None
    source: str = ""
    algorithm_hint: Optional[str] = None


@dataclass
class DecryptionResult:
    """Result of a decryption attempt."""
    success: bool
    algorithm: str
    mode: Optional[str]
    key_hex: str
    iv_hex: Optional[str]
    file_path: str
    output_path: str
    error: Optional[str] = None


MAGIC_SIGNATURES = {
    b'\x89PNG\r\n\x1a\n': ('PNG', '.png'),
    b'\xff\xd8\xff': ('JPEG', '.jpg'),
    b'%PDF': ('PDF', '.pdf'),
    b'PK\x03\x04': ('ZIP/Office', '.zip'),
    b'PK\x05\x06': ('ZIP (empty)', '.zip'),
    b'\x50\x4b\x07\x08': ('ZIP (spanned)', '.zip'),
    b'Rar!\x1a\x07': ('RAR', '.rar'),
    b'\x1f\x8b': ('GZIP', '.gz'),
    b'BZh': ('BZIP2', '.bz2'),
    b'\x7fELF': ('ELF', ''),
    b'MZ': ('PE/EXE', '.exe'),
    b'<!DOCTYPE': ('HTML', '.html'),
    b'<html': ('HTML', '.html'),
    b'<?xml': ('XML', '.xml'),
    b'GIF8': ('GIF', '.gif'),
    b'RIFF': ('RIFF (AVI/WAV)', ''),
    b'\x00\x00\x00\x1c\x66\x74\x79\x70': ('MP4/MOV', '.mp4'),
}


class DecryptionEngine:
    """Engine for automated decryption attempts."""

    def __init__(
        self,
        aggregated_json_path: Path,
        encrypted_dir: Path,
        output_dir: Path,
    ):
        self.aggregated_json_path = Path(aggregated_json_path)
        self.encrypted_dir = Path(encrypted_dir)
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

        with open(self.aggregated_json_path, 'r', encoding='utf-8') as f:
            self.aggregated_data = json.load(f)

        self.candidates: List[CryptoCandidate] = []
        self.results: List[DecryptionResult] = []
        self.working_combinations: List[Dict] = []
        self.failed_combinations: List[str] = []

    def _extract_candidates(self) -> List[CryptoCandidate]:
        """Extract key/IV candidates from aggregated analysis."""
        candidates = []

        # Extract from hooking logs
        dynamic = self.aggregated_data.get('dynamic_analysis', {})
        hooking_logs = dynamic.get('hooking_logs', [])

        for log in hooking_logs:
            events = log.get('events', [])
            for event in events:
                payload_hex = event.get('payload_hex', '')
                api_name = event.get('api_name', '')

                if not payload_hex:
                    continue

                # Classify by API name
                hint = None
                if 'chacha' in api_name.lower():
                    hint = 'chacha'
                elif 'salsa' in api_name.lower():
                    hint = 'salsa'
                elif 'aes' in api_name.lower() or 'rijndael' in api_name.lower():
                    hint = 'aes'
                elif 'hc128' in api_name.lower():
                    hint = 'hc128'

                # Key candidates: 16, 24, 32 bytes
                payload_len = len(payload_hex) // 2
                if payload_len in (16, 24, 32):
                    candidates.append(CryptoCandidate(
                        key_hex=payload_hex,
                        source=f"{api_name} (hooking)",
                        algorithm_hint=hint,
                    ))
                # IV/nonce candidates: 8, 12, 16 bytes
                elif payload_len in (8, 12, 16):
                    candidates.append(CryptoCandidate(
                        key_hex="",  # Not a key
                        iv_hex=payload_hex,
                        source=f"{api_name} (hooking)",
                        algorithm_hint=hint,
                    ))

        # Extract from memory forensics
        memory = self.aggregated_data.get('memory_forensics', {})
        core_iocs = memory.get('core_iocs', {})
        crypto_keys = core_iocs.get('crypto_keys', {})

        for key_info in crypto_keys.get('aes_keys', []):
            key_hex = key_info.get('key_hex', '')
            if key_hex:
                candidates.append(CryptoCandidate(
                    key_hex=key_hex,
                    source="memory_forensics (AES)",
                    algorithm_hint='aes',
                ))

        for key_info in crypto_keys.get('chacha20_keys', []):
            key_hex = key_info.get('key_hex', '')
            if key_hex:
                candidates.append(CryptoCandidate(
                    key_hex=key_hex,
                    source="memory_forensics (ChaCha)",
                    algorithm_hint='chacha',
                ))

        return candidates

    def _verify_decryption(self, data: bytes) -> Tuple[bool, Optional[str]]:
        """Verify if decrypted data looks valid."""
        if not data or len(data) < 4:
            return False, None

        # Check magic signatures
        for magic, (name, ext) in MAGIC_SIGNATURES.items():
            if data.startswith(magic):
                return True, name

        # Check ASCII ratio for text files
        sample = data[:1024]
        ascii_chars = sum(1 for b in sample if 32 <= b <= 126 or b in (9, 10, 13))
        ascii_ratio = ascii_chars / len(sample) if sample else 0

        if ascii_ratio > 0.85:
            return True, "Text/ASCII"

        return False, None

    def _try_aes_decrypt(
        self,
        encrypted_data: bytes,
        key_hex: str,
        iv_hex: Optional[str],
        mode: str,
    ) -> Optional[bytes]:
        """Try AES decryption with given parameters."""
        try:
            key_bytes = bytes.fromhex(key_hex)
            iv_bytes = bytes.fromhex(iv_hex) if iv_hex else None

            cipher = get_aes_cipher(mode, key_bytes, iv_bytes)

            if mode.upper() == 'GCM':
                # Try to extract tag from end of data
                if len(encrypted_data) >= 16:
                    tag = encrypted_data[-16:]
                    ciphertext = encrypted_data[:-16]
                    try:
                        decrypted = cipher.decrypt_and_verify(ciphertext, tag)
                        return decrypted
                    except ValueError:
                        return None
                return None
            else:
                decrypted = cipher.decrypt(encrypted_data)
                if mode.upper() in ('CBC', 'ECB'):
                    decrypted = unpad(decrypted)
                return decrypted

        except Exception:
            return None

    def _try_chacha_decrypt(
        self,
        encrypted_data: bytes,
        key_hex: str,
        iv_hex: Optional[str],
        rounds: int = 20,
    ) -> Optional[bytes]:
        """Try ChaCha decryption."""
        try:
            if len(key_hex) != 64:  # 32 bytes
                return None

            # Default IV if not provided
            if not iv_hex:
                iv_hex = '00' * 8
            if len(iv_hex) != 16:  # 8 bytes
                return None

            blocks_needed = (len(encrypted_data) + 63) // 64
            keystream = run_chacha(key_hex, 0, iv_hex, blocks_needed, rounds)

            decrypted = bytes(a ^ b for a, b in zip(encrypted_data, keystream))
            return decrypted

        except Exception:
            return None

    def _try_salsa_decrypt(
        self,
        encrypted_data: bytes,
        key_hex: str,
        iv_hex: Optional[str],
        rounds: int = 20,
    ) -> Optional[bytes]:
        """Try Salsa decryption."""
        try:
            key = bytes.fromhex(key_hex)
            if len(key) not in (16, 32):
                return None

            # Default IV if not provided
            if not iv_hex:
                iv_hex = '00' * 8
            iv = bytes.fromhex(iv_hex)
            if len(iv) != 8:
                return None

            blocks_needed = (len(encrypted_data) + 63) // 64
            keystream = salsa_keystream(key, iv, 0, rounds, blocks_needed)

            decrypted = bytes(a ^ b for a, b in zip(encrypted_data, keystream))
            return decrypted

        except Exception:
            return None

    def _try_hc128_decrypt(
        self,
        encrypted_data: bytes,
        key_hex: str,
        iv_hex: Optional[str],
    ) -> Optional[bytes]:
        """Try HC-128 decryption."""
        try:
            if len(key_hex) != 32:  # 16 bytes
                return None

            if not iv_hex or len(iv_hex) != 32:  # 16 bytes
                iv_hex = '00' * 16

            keystream = hc128_keystream_bytes(key_hex, iv_hex, len(encrypted_data))
            decrypted = bytes(a ^ b for a, b in zip(encrypted_data, keystream))
            return decrypted

        except Exception:
            return None

    def _get_encrypted_files(self) -> List[Path]:
        """Get list of encrypted files to decrypt."""
        encrypted_files = []

        if self.encrypted_dir.exists():
            for f in self.encrypted_dir.iterdir():
                if f.is_file():
                    encrypted_files.append(f)

        return encrypted_files

    def run(self, encrypted_ext: str = ".encrypted") -> Dict[str, Any]:
        """
        Run decryption attempts.

        Args:
            encrypted_ext: Encrypted file extension to filter

        Returns:
            Result dictionary with status, decrypted files, etc.
        """
        # Extract candidates
        self.candidates = self._extract_candidates()

        if not self.candidates:
            return {
                "success": False,
                "status": "no_candidates",
                "error_message": "No key/IV candidates found in analysis data",
                "summary": {
                    "total_files": 0,
                    "decrypted_files": 0,
                    "success_rate": "0%",
                },
            }

        # Get encrypted files
        encrypted_files = self._get_encrypted_files()

        if not encrypted_files:
            return {
                "success": False,
                "status": "no_files",
                "error_message": f"No encrypted files found in {self.encrypted_dir}",
                "summary": {
                    "total_files": 0,
                    "decrypted_files": 0,
                    "success_rate": "0%",
                },
            }

        # Separate keys and IVs
        keys = [c for c in self.candidates if c.key_hex]
        ivs = [c for c in self.candidates if c.iv_hex]

        # Add default IVs
        default_ivs = [
            CryptoCandidate(key_hex="", iv_hex='00' * 16, source="default (zero)"),
            CryptoCandidate(key_hex="", iv_hex='00' * 12, source="default (zero 12)"),
            CryptoCandidate(key_hex="", iv_hex='00' * 8, source="default (zero 8)"),
        ]
        ivs.extend(default_ivs)

        decrypted_files = []
        total_tested = 0
        test_file = encrypted_files[0]  # Test with first file

        with open(test_file, 'rb') as f:
            test_data = f.read()

        # Try each key with different algorithms
        for key_cand in keys:
            key_hex = key_cand.key_hex
            key_len = len(key_hex) // 2
            hint = key_cand.algorithm_hint

            # Select algorithms based on key size and hint
            algorithms_to_try = []

            if key_len in (16, 24, 32):
                if hint == 'aes' or hint is None:
                    algorithms_to_try.extend([
                        ('aes', 'CBC'),
                        ('aes', 'CTR'),
                        ('aes', 'GCM'),
                        ('aes', 'CFB'),
                        ('aes', 'ECB'),
                    ])

            if key_len == 32:
                if hint == 'chacha' or hint is None:
                    algorithms_to_try.extend([
                        ('chacha', 20),
                        ('chacha', 12),
                        ('chacha', 8),
                    ])
                if hint == 'salsa' or hint is None:
                    algorithms_to_try.extend([
                        ('salsa', 20),
                        ('salsa', 12),
                        ('salsa', 8),
                    ])

            if key_len == 16:
                if hint == 'hc128' or hint is None:
                    algorithms_to_try.append(('hc128', None))
                if hint == 'salsa' or hint is None:
                    algorithms_to_try.extend([
                        ('salsa', 20),
                        ('salsa', 12),
                    ])

            for algo, param in algorithms_to_try:
                for iv_cand in ivs:
                    iv_hex = iv_cand.iv_hex
                    total_tested += 1

                    combo_str = f"{algo}({param}) key={key_hex[:16]}... iv={iv_hex[:16] if iv_hex else 'none'}..."

                    decrypted = None
                    if algo == 'aes':
                        decrypted = self._try_aes_decrypt(test_data, key_hex, iv_hex, param)
                    elif algo == 'chacha':
                        if iv_hex and len(iv_hex) == 16:  # 8 bytes
                            decrypted = self._try_chacha_decrypt(test_data, key_hex, iv_hex, param)
                    elif algo == 'salsa':
                        if iv_hex and len(iv_hex) == 16:  # 8 bytes
                            decrypted = self._try_salsa_decrypt(test_data, key_hex, iv_hex, param)
                    elif algo == 'hc128':
                        if iv_hex and len(iv_hex) == 32:  # 16 bytes
                            decrypted = self._try_hc128_decrypt(test_data, key_hex, iv_hex)

                    if decrypted:
                        valid, detected_type = self._verify_decryption(decrypted)
                        if valid:
                            # Save working combination
                            working_combo = {
                                "algorithm": algo.upper(),
                                "type": detected_type,
                                "key_derivation": {
                                    "final_key_hex": key_hex,
                                    "source": key_cand.source,
                                },
                                "iv_derivation": {
                                    "iv_hex": iv_hex,
                                    "source": iv_cand.source,
                                },
                                "decryption_logic": {
                                    "mode": param if algo == 'aes' else None,
                                    "rounds": param if algo in ('chacha', 'salsa') else None,
                                },
                            }
                            self.working_combinations.append(working_combo)

                            # Decrypt all files
                            for enc_file in encrypted_files:
                                output_name = enc_file.stem  # Remove encrypted extension
                                output_path = self.output_dir / output_name

                                with open(enc_file, 'rb') as f:
                                    enc_data = f.read()

                                if algo == 'aes':
                                    dec_data = self._try_aes_decrypt(enc_data, key_hex, iv_hex, param)
                                elif algo == 'chacha':
                                    dec_data = self._try_chacha_decrypt(enc_data, key_hex, iv_hex, param)
                                elif algo == 'salsa':
                                    dec_data = self._try_salsa_decrypt(enc_data, key_hex, iv_hex, param)
                                elif algo == 'hc128':
                                    dec_data = self._try_hc128_decrypt(enc_data, key_hex, iv_hex)

                                if dec_data:
                                    with open(output_path, 'wb') as f:
                                        f.write(dec_data)
                                    decrypted_files.append(str(output_path))

                            # Return success
                            result = {
                                "success": True,
                                "status": "success",
                                "summary": {
                                    "total_files": len(encrypted_files),
                                    "decrypted_files": len(decrypted_files),
                                    "success_rate": f"{len(decrypted_files) * 100 // len(encrypted_files)}%",
                                },
                                "working_combinations": self.working_combinations,
                                "decrypted_files": decrypted_files,
                                "total_combinations_tested": total_tested,
                            }

                            # Save result
                            result_path = self.output_dir / "decrypt_result.json"
                            with open(result_path, 'w', encoding='utf-8') as f:
                                json.dump(result, f, indent=2, ensure_ascii=False)

                            return result
                        else:
                            self.failed_combinations.append(combo_str)
                    else:
                        self.failed_combinations.append(combo_str)

        # No working combination found
        result = {
            "success": False,
            "status": "failed",
            "error_message": "No working key/IV/algorithm combination found",
            "summary": {
                "total_files": len(encrypted_files),
                "decrypted_files": 0,
                "success_rate": "0%",
            },
            "total_combinations_tested": total_tested,
            "failed_combinations": self.failed_combinations[-20:],  # Last 20
        }

        # Save result
        result_path = self.output_dir / "decrypt_result.json"
        with open(result_path, 'w', encoding='utf-8') as f:
            json.dump(result, f, indent=2, ensure_ascii=False)

        return result


def main():
    """CLI entry point."""
    import argparse

    parser = argparse.ArgumentParser(description="Decrypt encrypted files using analysis data")
    parser.add_argument("-a", "--aggregated", required=True, help="Path to aggregated analysis JSON")
    parser.add_argument("-e", "--extension", default=".encrypted", help="Encrypted file extension")
    parser.add_argument("-d", "--encrypted-dir", required=True, help="Directory with encrypted files")
    parser.add_argument("-o", "--output-dir", required=True, help="Output directory for decrypted files")
    parser.add_argument("-l", "--log-level", default="INFO", help="Log level")

    args = parser.parse_args()

    engine = DecryptionEngine(
        aggregated_json_path=Path(args.aggregated),
        encrypted_dir=Path(args.encrypted_dir),
        output_dir=Path(args.output_dir),
    )

    result = engine.run(encrypted_ext=args.extension)

    print(json.dumps(result, indent=2))

    return 0 if result.get("success") else 1


if __name__ == "__main__":
    sys.exit(main())
