"""
Decryption Algorithms

Implementations of various encryption algorithms for decryption.
"""

from .aes_decrypt import get_aes_cipher, unpad, AES_MODES
from .chacha import run_chacha
from .salsa import salsa_keystream
from .sha import calculate_sha
from .HC128_custom import hc128_keystream_bytes, hc128_init_from_hex, decrypt_file as hc128_decrypt_file

# Convenience wrappers
def sha256_hash(data_hex: str) -> str:
    """Calculate SHA256 hash of hex data."""
    return calculate_sha(data_hex, 256)

def sha512_hash(data_hex: str) -> str:
    """Calculate SHA512 hash of hex data."""
    return calculate_sha(data_hex, 512)

__all__ = [
    # AES
    'get_aes_cipher',
    'unpad',
    'AES_MODES',
    # ChaCha
    'run_chacha',
    # Salsa
    'salsa_keystream',
    # SHA
    'calculate_sha',
    'sha256_hash',
    'sha512_hash',
    # HC128
    'hc128_keystream_bytes',
    'hc128_init_from_hex',
    'hc128_decrypt_file',
]
