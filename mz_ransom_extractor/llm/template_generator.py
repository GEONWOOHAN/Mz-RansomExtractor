"""
Template Generator

Generates template files for LLM analysis output.
"""

from pathlib import Path


class TemplateGenerator:
    """Generates template files for decryption analysis."""

    def __init__(self, output_dir: Path):
        """
        Initialize template generator.

        Args:
            output_dir: Output directory for templates
        """
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def create_template_note(self) -> Path:
        """
        Create a note about MCP template access.

        Returns:
            Path to created note file
        """
        note = '''# Template Access via MCP

The RansomExtractor MCP server provides two templates via the `get_template()` tool:

## 1. HTML Report Template
```python
get_template("html_report")
```
Returns a comprehensive HTML analysis report template with:
- Executive summary (success/failure badges)
- Static analysis results
- Dynamic analysis timeline
- Memory forensics findings
- Decryption attempts
- Encryption parameters
- Recommendations

**You MAY reuse the HTML structure**, but MUST fill in placeholders with your analysis data.

## 2. Success Script Template
```python
get_template("success_script")
```
Returns a reference structure for decryption scripts showing:
- How to extract raw keys from API hooking logs
- How to apply key transformations discovered via IDA
- How to structure decryption code
- How to verify decryption success

**You MAY reuse the structure (CLI, verify_decryption, etc.)**,
but you **MUST fill in keys, IVs, modes, and logic based on YOUR analysis**.
Do not blindly use this as-is.
'''

        note_path = self.output_dir / "template_access.md"
        note_path.write_text(note, encoding='utf-8')

        return note_path

    def create_decryption_template(self) -> Path:
        """
        Create a basic decryption script template.

        Returns:
            Path to created template file
        """
        template = '''#!/usr/bin/env python3
"""
Decryption Script Template

This template should be filled in based on LLM analysis results.
"""

import os
import sys
from pathlib import Path
from typing import Optional

# TODO: Import appropriate crypto libraries based on detected algorithm
# from Crypto.Cipher import AES
# from Crypto.Cipher import ChaCha20


def derive_key(raw_key: bytes) -> bytes:
    """
    Derive the actual encryption key from raw key material.

    TODO: Implement based on observed KDF in ransomware.

    Args:
        raw_key: Raw key bytes from hooking logs

    Returns:
        Derived key bytes
    """
    # Placeholder - implement actual KDF
    return raw_key


def decrypt_file(
    encrypted_path: Path,
    output_path: Path,
    key: bytes,
    iv: Optional[bytes] = None,
) -> bool:
    """
    Decrypt a single file.

    TODO: Implement based on detected encryption algorithm/mode.

    Args:
        encrypted_path: Path to encrypted file
        output_path: Path to save decrypted file
        key: Decryption key
        iv: IV/nonce if required

    Returns:
        True if successful
    """
    try:
        with open(encrypted_path, 'rb') as f:
            ciphertext = f.read()

        # TODO: Implement actual decryption
        # cipher = AES.new(key, AES.MODE_CBC, iv)
        # plaintext = cipher.decrypt(ciphertext)

        plaintext = b''  # Placeholder

        with open(output_path, 'wb') as f:
            f.write(plaintext)

        return True

    except Exception as e:
        print(f"[!] Decryption failed: {e}")
        return False


def verify_decryption(decrypted_path: Path) -> bool:
    """
    Verify decryption was successful.

    Checks:
    - Magic bytes for known file types
    - Reasonable entropy
    - ASCII ratio for text files

    Args:
        decrypted_path: Path to decrypted file

    Returns:
        True if verification passes
    """
    try:
        with open(decrypted_path, 'rb') as f:
            header = f.read(16)

        # Check common magic bytes
        magic_signatures = {
            b'\\x89PNG': 'PNG image',
            b'\\xff\\xd8\\xff': 'JPEG image',
            b'%PDF': 'PDF document',
            b'PK\\x03\\x04': 'ZIP/DOCX/etc',
            b'\\x50\\x4b': 'ZIP archive',
        }

        for magic, filetype in magic_signatures.items():
            if header.startswith(magic):
                print(f"[+] Detected {filetype}")
                return True

        # For text files, check ASCII ratio
        with open(decrypted_path, 'rb') as f:
            content = f.read(1024)

        ascii_chars = sum(1 for b in content if 32 <= b <= 126 or b in (9, 10, 13))
        ascii_ratio = ascii_chars / len(content) if content else 0

        if ascii_ratio > 0.8:
            print(f"[+] High ASCII ratio ({ascii_ratio:.2%}) - likely text file")
            return True

        print(f"[-] Could not verify file type")
        return False

    except Exception as e:
        print(f"[!] Verification failed: {e}")
        return False


def main():
    """Main entry point."""
    import argparse

    parser = argparse.ArgumentParser(description="Decrypt ransomware-encrypted files")
    parser.add_argument("encrypted_dir", help="Directory with encrypted files")
    parser.add_argument("output_dir", help="Output directory for decrypted files")
    parser.add_argument("-k", "--key", required=True, help="Decryption key (hex)")
    parser.add_argument("-i", "--iv", help="IV/nonce (hex)")
    parser.add_argument("-e", "--extension", default=".*", help="Encrypted file extension")

    args = parser.parse_args()

    encrypted_dir = Path(args.encrypted_dir)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    key = bytes.fromhex(args.key)
    iv = bytes.fromhex(args.iv) if args.iv else None

    # Derive actual key
    derived_key = derive_key(key)

    # Process files
    success_count = 0
    total_count = 0

    for enc_file in encrypted_dir.glob(f"*{args.extension}"):
        if enc_file.is_file():
            total_count += 1

            # Remove ransomware extension
            original_name = enc_file.stem
            output_path = output_dir / original_name

            print(f"[*] Decrypting: {enc_file.name}")

            if decrypt_file(enc_file, output_path, derived_key, iv):
                if verify_decryption(output_path):
                    success_count += 1
                    print(f"[+] Success: {output_path.name}")
                else:
                    print(f"[-] Verification failed: {output_path.name}")
            else:
                print(f"[-] Failed: {enc_file.name}")

    print(f"\\n[*] Results: {success_count}/{total_count} files decrypted successfully")

    return 0 if success_count == total_count else 1


if __name__ == "__main__":
    sys.exit(main())
'''

        template_path = self.output_dir / "decryption_template.py"
        template_path.write_text(template, encoding='utf-8')

        return template_path
