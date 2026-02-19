"""
Combination Builder

Generates all valid combinations of (algorithm, key, IV) for decryption testing.
Handles key size filtering and IV size matching for different cipher types.
"""

import logging
from typing import List, Dict
from itertools import product

from ...core.models import KeyCandidate, IVCandidate, Combination
from ...core.constants import SYMMETRIC_ALGORITHMS


class CombinationBuilder:
    """
    Builds valid combinations of algorithms, keys, and IVs for decryption testing.

    Performs filtering based on:
    - Algorithm-specific key size requirements
    - Algorithm-specific IV/nonce size requirements
    """

    def __init__(
        self,
        symmetric_algorithms: List[str],
        key_candidates: List[KeyCandidate],
        iv_candidates: List[IVCandidate]
    ):
        """
        Initialize builder.

        Args:
            symmetric_algorithms: List of algorithm names (e.g., ["chacha20", "aes256-cbc"])
            key_candidates: List of KeyCandidate objects
            iv_candidates: List of IVCandidate objects
        """
        self.symmetric_algorithms = symmetric_algorithms
        self.key_candidates = key_candidates
        self.iv_candidates = iv_candidates

    def get_algorithm_key_size(self, algo: str) -> List[int]:
        """
        Get valid key sizes for an algorithm.

        Args:
            algo: Algorithm name (e.g., "chacha20", "aes256-cbc")

        Returns:
            List of valid key sizes in bytes
        """
        # ChaCha and Salsa stream ciphers
        if algo.startswith("chacha") or algo == "salsa20":
            return [32]  # 256-bit keys only

        # HC-128 stream cipher (accepts various sizes, will be padded)
        if algo == "hc128":
            return [8, 12, 16, 24, 32]  # Flexible, will be padded to 16

        # AES block cipher
        if algo.startswith("aes"):
            # Extract key size from algorithm name (e.g., "aes256-cbc" -> 256)
            parts = algo.split("-")
            if len(parts) >= 1:
                key_size_str = parts[0].replace("aes", "")
                try:
                    key_bits = int(key_size_str)
                    key_bytes = key_bits // 8
                    return [key_bytes]
                except ValueError:
                    pass

            # Fallback: all AES key sizes
            return [16, 24, 32]  # AES-128, AES-192, AES-256

        # Unknown algorithm: accept all sizes
        logging.warning(f"Unknown algorithm: {algo}, accepting all key sizes")
        return [8, 12, 16, 24, 32]

    def get_algorithm_iv_size(self, algo: str) -> List[int]:
        """
        Get valid IV/nonce sizes for an algorithm.

        Args:
            algo: Algorithm name

        Returns:
            List of valid IV sizes in bytes
        """
        # ChaCha stream cipher (flexible nonce sizes)
        if algo.startswith("chacha"):
            return [8, 12, 16]  # Common ChaCha nonce sizes

        # Salsa20 stream cipher
        if algo == "salsa20":
            return [8, 12, 16]  # Common Salsa nonce sizes

        # HC-128 stream cipher
        if algo == "hc128":
            return [8, 12, 16]  # Will be padded to 16

        # AES block cipher (needs 16-byte IV)
        if algo.startswith("aes"):
            return [8, 16]  # 8-byte IVs will be extended to 16

        # Unknown algorithm: accept all sizes
        logging.warning(f"Unknown algorithm: {algo}, accepting all IV sizes")
        return [8, 12, 16]

    def build_combinations(self) -> List[Combination]:
        """
        Build all valid combinations with filtering.

        Returns:
            List of Combination objects
        """
        combinations = []

        for algo in self.symmetric_algorithms:
            valid_key_sizes = self.get_algorithm_key_size(algo)
            valid_iv_sizes = self.get_algorithm_iv_size(algo)

            # Filter keys by size
            matching_keys = [
                k for k in self.key_candidates
                if len(k.data) in valid_key_sizes
            ]

            # Filter IVs by size
            matching_ivs = [
                iv for iv in self.iv_candidates
                if len(iv.data) in valid_iv_sizes
            ]

            # Generate combinations for this algorithm
            for key, iv in product(matching_keys, matching_ivs):
                # Parse algorithm parameters
                param = self._parse_algorithm_param(algo)

                combination = Combination(
                    algorithm=algo,
                    key=key,
                    iv=iv,
                    param=param
                )

                combinations.append(combination)

        logging.info(
            f"Built {len(combinations)} combinations "
            f"({len(self.symmetric_algorithms)} algos × "
            f"{len(self.key_candidates)} keys × "
            f"{len(self.iv_candidates)} IVs with filtering)"
        )

        return combinations

    def _parse_algorithm_param(self, algo: str):
        """
        Parse algorithm name to extract param for Combination.

        For stream ciphers (ChaCha/Salsa): returns rounds (int)
        For HC-128: returns None
        For block ciphers (AES): returns mode (str like "CBC" or "ECB")

        Args:
            algo: Algorithm name (e.g., "chacha20", "aes256-cbc")

        Returns:
            Parameter value (int for stream cipher rounds, str for AES mode, None for HC-128)
        """
        # ChaCha stream cipher
        if algo.startswith("chacha"):
            try:
                rounds = int(algo.replace("chacha", ""))
            except ValueError:
                rounds = 20  # Default
            return rounds

        # Salsa20 stream cipher
        if algo == "salsa20":
            return 20  # rounds

        # HC-128 stream cipher (doesn't use rounds)
        if algo == "hc128":
            return None

        # AES block cipher
        if algo.startswith("aes"):
            parts = algo.split("-")
            mode = parts[1].upper() if len(parts) >= 2 else "CBC"
            return mode

        # Unknown algorithm
        logging.warning(f"Unknown algorithm: {algo}, using None as param")
        return None

    def count_total_combinations(self) -> int:
        """
        Count total number of combinations (without filtering).

        Returns:
            Total number of combinations
        """
        return len(self.symmetric_algorithms) * len(self.key_candidates) * len(self.iv_candidates)

    def count_filtered_combinations(self) -> int:
        """
        Count total number of combinations after filtering.

        Returns:
            Number of valid combinations
        """
        count = 0

        for algo in self.symmetric_algorithms:
            valid_key_sizes = self.get_algorithm_key_size(algo)
            valid_iv_sizes = self.get_algorithm_iv_size(algo)

            matching_keys = sum(1 for k in self.key_candidates if len(k.data) in valid_key_sizes)
            matching_ivs = sum(1 for iv in self.iv_candidates if len(iv.data) in valid_iv_sizes)

            count += matching_keys * matching_ivs

        return count

    def get_statistics(self) -> Dict:
        """
        Get combination statistics.

        Returns:
            Dictionary with statistics
        """
        total = self.count_total_combinations()
        filtered = self.count_filtered_combinations()

        return {
            "total_algorithms": len(self.symmetric_algorithms),
            "total_keys": len(self.key_candidates),
            "total_ivs": len(self.iv_candidates),
            "total_combinations_unfiltered": total,
            "total_combinations_filtered": filtered,
            "filtering_efficiency": f"{(1 - filtered/max(1, total)) * 100:.1f}%"
        }
