#!/usr/bin/env python3
"""
Cryptographic Key Scanner

Detects encryption keys in memory dumps by recognizing:
1. AES key schedules (128/192/256-bit)
2. ChaCha20 constants and keys
3. Salsa20 constants

Based on bulk_extractor's scan_aes logic.
"""

import struct
import sys
import os
from pathlib import Path
from typing import List, Dict, Tuple, Optional

# Import native C++ module (required for performance)
native_dir = Path(__file__).parent / "native"
if str(native_dir) not in sys.path:
    sys.path.insert(0, str(native_dir))

try:
    import aes_scanner_native
    NATIVE_AVAILABLE = True
except ImportError as e:
    NATIVE_AVAILABLE = False
    import sys
    python_version = f"cp{sys.version_info.major}{sys.version_info.minor}"
    raise ImportError(
        f"Native C++ AES scanner module not found.\n"
        f"Your Python version: {python_version}\n"
        f"Required file: aes_scanner_native.{python_version}-win_amd64.pyd\n"
        f"Build it with: cd mz_ransom_extractor/analysis/dynamic/native && python setup.py build_ext --inplace"
    ) from e


class CryptoKeyScanner:
    """Scanner for cryptographic keys in memory."""

    # AES constants
    AES128_KEY_SIZE = 16
    AES192_KEY_SIZE = 24
    AES256_KEY_SIZE = 32

    AES128_SCHEDULE_SIZE = 176
    AES192_SCHEDULE_SIZE = 208
    AES256_SCHEDULE_SIZE = 240

    # ChaCha20/Salsa20 constants
    CHACHA20_CONSTANT_32 = b"expand 32-byte k"  # ChaCha20 with 256-bit key
    CHACHA20_CONSTANT_16 = b"expand 16-byte k"  # ChaCha20 with 128-bit key
    SALSA20_CONSTANT_32 = b"expand 32-byte k"   # Same as ChaCha20
    SALSA20_CONSTANT_16 = b"expand 16-byte k"

    def __init__(self):
        """Initialize scanner with precomputed tables."""
        self.sbox = self._generate_sbox()
        self.rcon = self._generate_rcon()

    def _generate_sbox(self) -> bytes:
        """
        Generate AES S-box.

        Returns precomputed S-box used in AES key schedule.
        """
        # Precomputed AES S-box
        return bytes([
            0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
            0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
            0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
            0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
            0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc,
            0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
            0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a,
            0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
            0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
            0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
            0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b,
            0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
            0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85,
            0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
            0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
            0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
            0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17,
            0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
            0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88,
            0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
            0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
            0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
            0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9,
            0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
            0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6,
            0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
            0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
            0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
            0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94,
            0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
            0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68,
            0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
        ])

    def _generate_rcon(self) -> bytes:
        """
        Generate AES round constants (Rcon).

        Returns array of round constants used in key expansion.
        """
        rcon = [0] * 256
        rcon[0] = 0x8d  # For i=0
        c = 1
        for i in range(1, 256):
            rcon[i] = c
            c = self._gmul(c, 2)
        return bytes(rcon)

    def _gmul(self, a: int, b: int) -> int:
        """Galois field multiplication for AES."""
        p = 0
        for _ in range(8):
            if b & 1:
                p ^= a
            hi_bit_set = a & 0x80
            a <<= 1
            a &= 0xFF
            if hi_bit_set:
                a ^= 0x1b
            b >>= 1
        return p

    def _rotate_left(self, word: bytes) -> bytes:
        """Rotate 4-byte word left by 8 bits."""
        return word[1:] + word[:1]

    def _schedule_core(self, word: bytes, round_num: int) -> bytes:
        """
        AES key schedule core transformation.

        Args:
            word: 4-byte word
            round_num: Round number for Rcon

        Returns:
            Transformed 4-byte word
        """
        # Rotate word
        word = self._rotate_left(word)

        # Apply S-box to each byte
        word = bytes([self.sbox[b] for b in word])

        # XOR first byte with Rcon
        word = bytes([word[0] ^ self.rcon[round_num]]) + word[1:]

        return word

    def cheap_aes128_check(self, data: bytes) -> bool:
        """
        빠른 사전 검사: 첫 2 라운드만 검증 (cheap check).

        전체 키 스케줄 검증 전에 빠르게 거를 수 있음.
        약 32바이트만 체크 → 90%+ 거짓 양성 필터링

        Returns:
            True if passes cheap check (proceed to full validation)
        """
        if len(data) < 48:  # Need at least 3 rounds (16*3)
            return False

        # 첫 16바이트가 원본 키
        computed = bytearray(data[:self.AES128_KEY_SIZE])
        pos = self.AES128_KEY_SIZE
        round_num = 1

        # Round 1, 2만 검증 (32바이트)
        max_check = 48  # 16 (key) + 32 (2 rounds)

        while pos < max_check:
            t = computed[pos-4:pos]

            if pos % self.AES128_KEY_SIZE == 0:
                t = self._schedule_core(t, round_num)
                round_num += 1

            for a in range(4):
                if pos >= max_check:
                    break

                computed_byte = computed[pos - self.AES128_KEY_SIZE] ^ t[a]

                # Mismatch → early reject
                if computed_byte != data[pos]:
                    return False

                computed.append(computed_byte)
                pos += 1

        return True

    def cheap_aes256_check(self, data: bytes) -> bool:
        """
        빠른 사전 검사: 첫 2 라운드만 검증 (AES-256).

        Returns:
            True if passes cheap check
        """
        if len(data) < 64:  # Need at least 2 rounds
            return False

        computed = bytearray(data[:self.AES256_KEY_SIZE])
        pos = self.AES256_KEY_SIZE
        round_num = 1
        max_check = 64  # 32 (key) + 32 (partial round)

        while pos < max_check:
            t = computed[pos-4:pos]

            if pos % self.AES256_KEY_SIZE == 0:
                t = self._schedule_core(t, round_num)
                round_num += 1
            elif pos % self.AES256_KEY_SIZE == 16:
                t = bytes([self.sbox[b] for b in t])

            for a in range(4):
                if pos >= max_check:
                    break

                computed_byte = computed[pos - self.AES256_KEY_SIZE] ^ t[a]

                if computed_byte != data[pos]:
                    return False

                computed.append(computed_byte)
                pos += 1

        return True

    def valid_aes128_schedule(self, data: bytes) -> bool:
        """
        Check if data contains a valid AES-128 key schedule.
        Uses bulk_extractor's algorithm with full validation.

        NOTE: Entropy check should be done before calling this function!

        Args:
            data: 176 bytes to check

        Returns:
            True if valid AES-128 schedule
        """
        if len(data) < self.AES128_SCHEDULE_SIZE:
            return False

        # Full key schedule validation with early termination
        computed = bytearray(data[:self.AES128_KEY_SIZE])
        pos = self.AES128_KEY_SIZE
        round_num = 1

        while pos < self.AES128_SCHEDULE_SIZE:
            # Get last 4 bytes
            t = computed[pos-4:pos]

            # Every 16 bytes (key size), apply schedule_core
            if pos % self.AES128_KEY_SIZE == 0:
                t = self._schedule_core(t, round_num)
                round_num += 1

            # Generate next 4 bytes
            for a in range(4):
                if pos >= self.AES128_SCHEDULE_SIZE:
                    break

                computed_byte = computed[pos - self.AES128_KEY_SIZE] ^ t[a]

                # Check if it matches (early termination on mismatch)
                if computed_byte != data[pos]:
                    return False

                computed.append(computed_byte)
                pos += 1

        return True

    def valid_aes192_schedule(self, data: bytes) -> bool:
        """Check if data contains a valid AES-192 key schedule."""
        if len(data) < self.AES192_SCHEDULE_SIZE:
            return False

        # Full validation (entropy check done externally)
        computed = bytearray(data[:self.AES192_KEY_SIZE])
        pos = self.AES192_KEY_SIZE
        round_num = 1

        while pos < self.AES192_SCHEDULE_SIZE:
            t = computed[pos-4:pos]
            if pos % self.AES192_KEY_SIZE == 0:
                t = self._schedule_core(t, round_num)
                round_num += 1
            for a in range(4):
                if pos >= self.AES192_SCHEDULE_SIZE:
                    break
                computed_byte = computed[pos - self.AES192_KEY_SIZE] ^ t[a]
                if computed_byte != data[pos]:
                    return False
                computed.append(computed_byte)
                pos += 1

        return True

    def valid_aes256_schedule(self, data: bytes) -> bool:
        """Check if data contains a valid AES-256 key schedule."""
        if len(data) < self.AES256_SCHEDULE_SIZE:
            return False

        # Full validation (entropy check done externally)
        computed = bytearray(data[:self.AES256_KEY_SIZE])
        pos = self.AES256_KEY_SIZE
        round_num = 1

        while pos < self.AES256_SCHEDULE_SIZE:
            t = computed[pos-4:pos]
            if pos % self.AES256_KEY_SIZE == 0:
                t = self._schedule_core(t, round_num)
                round_num += 1
            elif pos % self.AES256_KEY_SIZE == 16:
                t = bytes([self.sbox[b] for b in t])
            for a in range(4):
                if pos >= self.AES256_SCHEDULE_SIZE:
                    break
                computed_byte = computed[pos - self.AES256_KEY_SIZE] ^ t[a]
                if computed_byte != data[pos]:
                    return False
                computed.append(computed_byte)
                pos += 1

        return True

    def _compute_valid_positions(self, data: bytes, window_size: int = 176, min_entropy: int = 11) -> set:
        """
        진짜 rolling window로 엔트로피 체크 (O(N) 최적화).

        Args:
            data: 스캔할 데이터
            window_size: 윈도우 크기 (기본 176 for AES-128)
            min_entropy: 최소 고유 바이트 수 (기본 11)

        Returns:
            엔트로피가 충분한 위치들의 set
        """
        valid_positions = set()

        if len(data) < window_size:
            return valid_positions

        counts = [0] * 256
        distinct = 0

        # 초기 윈도우 (첫 window_size 바이트) - O(window_size)
        for i in range(window_size):
            byte_val = data[i]
            if counts[byte_val] == 0:
                distinct += 1
            counts[byte_val] += 1

        if distinct >= min_entropy:
            valid_positions.add(0)

        # Rolling window - O(1) per iteration, total O(N)
        for i in range(1, len(data) - window_size + 1):
            # 나가는 바이트 (왼쪽 끝)
            old_byte = data[i - 1]
            counts[old_byte] -= 1
            if counts[old_byte] == 0:
                distinct -= 1

            # 들어오는 바이트 (오른쪽 끝)
            new_byte = data[i + window_size - 1]
            if counts[new_byte] == 0:
                distinct += 1
            counts[new_byte] += 1

            # 엔트로피 체크
            if distinct >= min_entropy:
                valid_positions.add(i)

        return valid_positions

    def scan_aes_keys(self, data: bytes, base_offset: int = 0, stride: int = 1) -> List[Dict]:
        """
        Scan memory for AES keys using optimized approach.

        Uses native C++ module if available for 10-100x speedup.

        Optimization strategy:
        1. Use rolling window entropy filter for AES-128 candidates (O(N))
        2. Try AES-128 validation on candidates (native C++ or pure Python)
        3. If AES-128 fails, try AES-256 on same position

        Args:
            data: Memory data to scan
            base_offset: Base offset for reporting
            stride: Byte stride (default 1 for complete coverage)

        Returns:
            List of detected AES keys
        """
        keys = []
        found_offsets = set()

        # Step 1: AES-128 엔트로피 체크만 수행 (O(N) - 한 번만!)
        valid_positions_128 = self._compute_valid_positions(data, self.AES128_SCHEDULE_SIZE, 11)

        # Stride 필터 적용
        valid_positions_128 = {i for i in valid_positions_128 if i % stride == 0}

        # Step 2: Native C++ validation if available
        if NATIVE_AVAILABLE:
            # Convert positions to list and pass to C++
            positions = sorted(valid_positions_128)

            try:
                # C++ function validates all candidates and returns results
                native_results = aes_scanner_native.validate_aes_candidates(
                    data, positions, base_offset
                )

                # Convert C++ results to our format
                for result in native_results:
                    keys.append({
                        'type': result.type,  # C++ uses 'type' not 'key_type'
                        'offset': f'0x{result.offset:x}',
                        'key': result.key,  # C++ uses 'key' not 'key_hex' (already hex string)
                        'key_bytes': result.key_bytes,
                        'schedule_bytes': result.schedule_bytes
                    })

                    # Mark found offsets
                    for j in range(result.offset - base_offset,
                                 min(result.offset - base_offset + result.schedule_bytes, len(data))):
                        found_offsets.add(j)

                return keys
            except Exception as e:
                print(f"[!] Native C++ module error: {e}, falling back to pure Python")
                # Fall through to pure Python implementation

        # Step 3: Pure Python fallback (or primary if native not available)
        for i in sorted(valid_positions_128):
            # Skip if we already found a key near this offset
            if i in found_offsets:
                continue

            # Try AES-128 first (with cheap check)
            if i + self.AES128_SCHEDULE_SIZE <= len(data):
                # Level 2: Cheap check (첫 2 라운드만)
                if not self.cheap_aes128_check(data[i:i + self.AES128_SCHEDULE_SIZE]):
                    pass
                # Level 3: Full validation
                elif self.valid_aes128_schedule(data[i:i + self.AES128_SCHEDULE_SIZE]):
                    key = data[i:i + self.AES128_KEY_SIZE]
                    keys.append({
                        'type': 'AES-128',
                        'offset': f'0x{base_offset + i:x}',
                        'key': key.hex(),
                        'key_bytes': self.AES128_KEY_SIZE,
                        'schedule_bytes': self.AES128_SCHEDULE_SIZE
                    })
                    # Mark this range as found to avoid duplicates
                    for j in range(i, min(i + self.AES128_SCHEDULE_SIZE, len(data))):
                        found_offsets.add(j)
                    continue  # AES-128 found, skip AES-256 check

            # AES-128 failed → Try AES-256 (with cheap check)
            if i + self.AES256_SCHEDULE_SIZE <= len(data):
                # Level 2: Cheap check
                if not self.cheap_aes256_check(data[i:i + self.AES256_SCHEDULE_SIZE]):
                    pass
                # Level 3: Full validation
                elif self.valid_aes256_schedule(data[i:i + self.AES256_SCHEDULE_SIZE]):
                    key = data[i:i + self.AES256_KEY_SIZE]
                    keys.append({
                        'type': 'AES-256',
                        'offset': f'0x{base_offset + i:x}',
                        'key': key.hex(),
                        'key_bytes': self.AES256_KEY_SIZE,
                        'schedule_bytes': self.AES256_SCHEDULE_SIZE
                    })
                    for j in range(i, min(i + self.AES256_SCHEDULE_SIZE, len(data))):
                        found_offsets.add(j)

        return keys

    def scan_chacha20_keys(self, data: bytes, base_offset: int = 0) -> List[Dict]:
        """
        Scan memory for ChaCha20/Salsa20 keys.

        Looks for ChaCha20 constants followed by keys.

        Args:
            data: Memory data to scan
            base_offset: Base offset for reporting

        Returns:
            List of detected ChaCha20/Salsa20 keys
        """
        keys = []

        # Scan for "expand 32-byte k" (256-bit keys)
        pattern = self.CHACHA20_CONSTANT_32
        offset = 0
        while True:
            offset = data.find(pattern, offset)
            if offset == -1:
                break

            # ChaCha20 state: constants (16) + key (32) + counter (4) + nonce (12)
            # We want the 32-byte key after the constant
            if offset + 16 + 32 <= len(data):
                key = data[offset + 16:offset + 16 + 32]

                keys.append({
                    'type': 'ChaCha20-256',
                    'offset': f'0x{base_offset + offset:x}',
                    'key': key.hex(),
                    'key_bytes': 32,
                    'constant': pattern.decode('utf-8')
                })

            offset += 1

        # Scan for "expand 16-byte k" (128-bit keys)
        pattern = self.CHACHA20_CONSTANT_16
        offset = 0
        while True:
            offset = data.find(pattern, offset)
            if offset == -1:
                break

            if offset + 16 + 16 <= len(data):
                key = data[offset + 16:offset + 16 + 16]

                keys.append({
                    'type': 'ChaCha20-128',
                    'offset': f'0x{base_offset + offset:x}',
                    'key': key.hex(),
                    'key_bytes': 16,
                    'constant': pattern.decode('utf-8')
                })

            offset += 1

        return keys

    def scan_all_keys(self, data: bytes, base_offset: int = 0) -> Dict[str, List]:
        """
        Scan for all supported key types.

        Args:
            data: Memory data to scan
            base_offset: Base offset for reporting

        Returns:
            Dictionary with 'aes' and 'chacha20' key lists
        """
        return {
            'aes_keys': self.scan_aes_keys(data, base_offset),
            'chacha20_keys': self.scan_chacha20_keys(data, base_offset)
        }

    def scan_file(self, file_path: str, chunk_size: int = 4 * 1024 * 1024,
                  progress_callback=None) -> Dict[str, List]:
        """
        Scan a file for crypto keys.

        Args:
            file_path: Path to file to scan
            chunk_size: Size of chunks to read (default 4MB for better performance)
            progress_callback: Optional callback(processed_bytes, total_bytes, aes_count, chacha_count)

        Returns:
            Dictionary with 'aes_keys' and 'chacha20_keys' lists
        """
        import os
        all_aes_keys = []
        all_chacha20_keys = []

        file_size = os.path.getsize(file_path)
        processed = 0

        with open(file_path, 'rb') as f:
            offset = 0
            while True:
                data = f.read(chunk_size)
                if not data:
                    break

                results = self.scan_all_keys(data, offset)
                all_aes_keys.extend(results['aes_keys'])
                all_chacha20_keys.extend(results['chacha20_keys'])

                processed += len(data)
                offset += len(data)

                # Call progress callback if provided
                if progress_callback:
                    progress_callback(processed, file_size, len(all_aes_keys), len(all_chacha20_keys))

        return {
            'aes_keys': all_aes_keys,
            'chacha20_keys': all_chacha20_keys
        }


def main():
    """Test the scanner."""
    import sys

    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <memory_dump>")
        sys.exit(1)

    scanner = CryptoKeyScanner()
    dump_file = sys.argv[1]

    print(f"[*] Scanning {dump_file} for crypto keys...")

    with open(dump_file, 'rb') as f:
        # Read in chunks
        chunk_size = 1024 * 1024  # 1MB
        offset = 0
        total_aes = 0
        total_chacha = 0

        while True:
            data = f.read(chunk_size)
            if not data:
                break

            results = scanner.scan_all_keys(data, offset)

            if results['aes_keys']:
                print(f"\n[+] Found {len(results['aes_keys'])} AES keys at offset 0x{offset:x}:")
                for key in results['aes_keys']:
                    print(f"    {key['type']} at {key['offset']}: {key['key'][:64]}...")
                total_aes += len(results['aes_keys'])

            if results['chacha20_keys']:
                print(f"\n[+] Found {len(results['chacha20_keys'])} ChaCha20 keys at offset 0x{offset:x}:")
                for key in results['chacha20_keys']:
                    print(f"    {key['type']} at {key['offset']}: {key['key'][:64]}...")
                total_chacha += len(results['chacha20_keys'])

            offset += len(data)

    print(f"\n[+] Scan complete!")
    print(f"    Total AES keys: {total_aes}")
    print(f"    Total ChaCha20 keys: {total_chacha}")


if __name__ == "__main__":
    main() 