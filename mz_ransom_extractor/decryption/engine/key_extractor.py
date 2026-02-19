"""
Key Extractor

Extracts encryption keys and IVs from aggregated analysis artifacts.
"""

import logging
from typing import Dict, List, Tuple
from collections import defaultdict
from binascii import unhexlify

from ...core.models import KeyCandidate, IVCandidate
from ..utils import safe_hex_decode


class KeyExtractor:
    """
    Extracts key and IV candidates from analysis artifacts.

    Sources:
    - CryptGenRandom API calls (hooking logs)
    - Memory forensics crypto keys
    - Static analysis hints
    """

    def __init__(self, analysis_json: Dict):
        """
        Initialize extractor.

        Args:
            analysis_json: Aggregated analysis JSON
        """
        self.analysis_json = analysis_json

    def extract_algorithms(self) -> Tuple[List[str], List[str]]:
        """
        Extract KDF and symmetric algorithm candidates from findcrypt.

        Returns:
            Tuple of (kd_algorithms, symmetric_algorithms)
        """
        kd = []
        sym = []

        findcrypt_data = self.analysis_json.get("static_analysis", {}).get("findcrypt", {})
        constants = findcrypt_data.get("crypto_constants", [])

        for item in constants:
            name = item.get("name", "").lower()

            # Key derivation
            if any(x in name for x in ["big_numbers", "bignumbers", "curve25519"]):
                if "curve25519" not in kd:
                    kd.append("curve25519")

            # Stream ciphers
            if "salsa" in name and "salsa20" not in sym:
                sym.append("salsa20")

            if "chacha" in name or "chacha_256_constant" in name:
                for variant in ["chacha8", "chacha12", "chacha20"]:
                    if variant not in sym:
                        sym.append(variant)

            # HC-128
            if any(x in name for x in ["hc-128", "hc128", "hc_128"]):
                if "hc128" not in sym:
                    sym.append("hc128")

            # AES
            if any(x in name for x in ["aes", "rijndael", "sbox"]):
                # Add AES variants with modes
                for key_size in [128, 192, 256]:
                    for mode in ["cbc", "ecb"]:
                        variant = f"aes{key_size}-{mode}"
                        if variant not in sym:
                            sym.append(variant)

        # Deduplicate
        kd = list(dict.fromkeys(kd))
        sym = list(dict.fromkeys(sym))

        logging.info(f"Extracted algorithms: KDF={kd}, Symmetric={sym}")

        return kd, sym

    def extract_cryptgen_keys(self) -> Dict[int, List[KeyCandidate]]:
        """
        Extract keys from CryptGenRandom API calls.

        Returns:
            Dict mapping key lengths to lists of KeyCandidate objects
        """
        result = defaultdict(list)

        dyn_analysis = self.analysis_json.get("dynamic_analysis", {})
        hooking_logs = dyn_analysis.get("hooking_logs", [])

        # Collect all events
        all_events = []
        for log_entry in hooking_logs:
            if isinstance(log_entry, dict):
                events = log_entry.get("events", [])
                if isinstance(events, list):
                    all_events.extend(events)

        # Parse CryptGenRandom events
        for ev in all_events:
            try:
                api = ev.get("api", "")
                if api != "CryptGenRandom":
                    continue

                # Get length
                length = ev.get("length_bytes") or ev.get("length") or ev.get("size")
                if length is None:
                    continue

                # Get data (try multiple field names)
                data_hex = (
                    ev.get("payload_hex") or
                    ev.get("output_hex") or
                    ev.get("output") or
                    ev.get("buf_hex")
                )

                if data_hex is None:
                    # Try output_bytes
                    data_bytes = ev.get("output_bytes")
                    if data_bytes:
                        b = bytes(data_bytes)
                    else:
                        logging.debug(f"CryptGenRandom event missing data: {list(ev.keys())}")
                        continue
                else:
                    # Decode hex
                    if isinstance(data_hex, list):
                        b = bytes(data_hex)
                    else:
                        data_hex = str(data_hex).strip()
                        try:
                            b = safe_hex_decode(data_hex)
                        except Exception as e:
                            logging.debug(f"Failed to decode hex: {data_hex[:20]}... ({e})")
                            continue

                # Create KeyCandidate
                key_candidate = KeyCandidate(
                    data=b,
                    source='CryptGenRandom',
                    timestamp=ev.get('timestamp'),
                    length=int(length),
                    api='CryptGenRandom'
                )

                result[int(length)].append(key_candidate)
                logging.debug(f"Added {len(b)}-byte key from CryptGenRandom")

            except Exception as e:
                logging.debug(f"Error parsing CryptGenRandom event: {e}")
                continue

        # Convert defaultdict to regular dict
        return dict(result)

    def extract_memory_keys(self) -> List[KeyCandidate]:
        """
        Extract keys from memory forensics.

        Returns:
            List of KeyCandidate objects
        """
        keys = []

        mem_analysis = self.analysis_json.get("dynamic_analysis", {}).get("memory_analysis", {})
        crypto_keys = mem_analysis.get("crypto_keys", [])

        for item in crypto_keys:
            try:
                key_hex = item.get("key_hex") or item.get("key") or item.get("data_hex")
                if key_hex:
                    key_bytes = safe_hex_decode(key_hex)

                    key_candidate = KeyCandidate(
                        data=key_bytes,
                        source='memory_forensics',
                        length=len(key_bytes),
                        api='memory_scan'
                    )

                    keys.append(key_candidate)

            except Exception as e:
                logging.debug(f"Error parsing memory key: {e}")
                continue

        logging.info(f"Extracted {len(keys)} keys from memory forensics")

        return keys

    def extract_all(self) -> Tuple[List[str], List[str], Dict[int, List[KeyCandidate]], List[KeyCandidate]]:
        """
        Extract all key material and algorithm candidates.

        Returns:
            Tuple of:
            - KDF algorithm candidates
            - Symmetric algorithm candidates
            - CryptGenRandom keys (dict by length)
            - Memory forensics keys
        """
        kd_algos, sym_algos = self.extract_algorithms()
        cryptgen_keys = self.extract_cryptgen_keys()
        memory_keys = self.extract_memory_keys()

        return kd_algos, sym_algos, cryptgen_keys, memory_keys
