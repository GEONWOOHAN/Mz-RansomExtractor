"""
Core Constants

Centralized constants for ransomware analysis and decryption.
"""

# File signatures for header validation
KNOWN_SIGNATURES = {
    "PNG": b"\x89PNG\r\n\x1a\n",
    "JPG": b"\xff\xd8\xff",
    "JPEG": b"\xff\xd8\xff",
    "PDF": b"%PDF-",
    "ZIP": b"PK\x03\x04",
    "MZ": b"MZ",
    "ELF": b"\x7fELF",
    "DOCX": b"PK\x03\x04",
    "GIF": b"GIF89a",
    "GIF87": b"GIF87a",
    "BMP": b"BM",
    "MP4": b"\x00\x00\x00\x18ftypmp4",
    "AVI": b"RIFF",
    "CANARY": b"AAAAAAAAAA"
}

# Supported symmetric algorithms
SYMMETRIC_ALGORITHMS = {
    "chacha8": {"type": "stream", "key_size": 32, "nonce_size": 8, "rounds": 8},
    "chacha12": {"type": "stream", "key_size": 32, "nonce_size": 8, "rounds": 12},
    "chacha20": {"type": "stream", "key_size": 32, "nonce_size": 8, "rounds": 20},
    "salsa20": {"type": "stream", "key_size": 32, "nonce_size": 8, "rounds": 20},
    "hc128": {"type": "stream", "key_size": 16, "nonce_size": 16, "rounds": None},
    "aes": {"type": "block", "key_sizes": [16, 24, 32], "block_size": 16, "modes": ["CBC", "ECB"]}
}

# Key derivation functions
KDF_ALGORITHMS = [
    "sha256",
    "sha512",
    "curve25519",
    "identity"  # No transformation
]

# Crypto API function names to track
CRYPTO_API_FUNCTIONS = {
    "key_generation": [
        "CryptGenRandom",
        "BCryptGenRandom",
        "CryptGenKey",
        "BCryptGenerateSymmetricKey"
    ],
    "key_import": [
        "CryptImportKey",
        "BCryptImportKey",
        "CryptImportPublicKeyInfo"
    ],
    "key_derivation": [
        "CryptDeriveKey",
        "BCryptDeriveKey",
        "CryptHashData"
    ],
    "encryption": [
        "CryptEncrypt",
        "BCryptEncrypt",
        "CryptDecrypt",
        "BCryptDecrypt"
    ]
}

# Ignore list for API functions (too common, not relevant)
IGNORED_API_FUNCTIONS = {
    "cryptimportkey"  # Too generic
}

# Default settings
DEFAULT_SETTINGS = {
    # Key/IV sizes to support
    "key_sizes": [8, 16, 24, 32],
    "iv_sizes": [8, 12, 16],

    # Decryption testing
    "max_test_blocks": 1,
    "test_bytes": 64,
    "sample_files_count": 5,
    "max_search_bytes": 512,  # For header search

    # Derivation
    "max_derivation_length": 3,

    # Timeouts
    "ida_timeout": 600,
    "decrypt_timeout": 600,
    "subprocess_timeout": 30,
}

# Output directory structure
OUTPUT_STRUCTURE = {
    "static_analysis": "static_analysis",
    "decryption_analysis": "decryption_analysis",
    "aggregated": "aggregated_analysis.json"
}
