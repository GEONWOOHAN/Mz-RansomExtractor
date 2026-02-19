#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
AES file decryption script (auto-detects key size and applies Zero IV if not specified)
Supports AES-128/192/256 with modes: ECB, CBC, CFB, OFB, CTR, GCM
Usage: python aes_decrypt.py --mode=CBC --key=... --iv=... encrypted_file output_file
"""
import argparse
import sys
from Crypto.Cipher import AES
from Crypto.Util import Counter

# --- Configuration and utility functions ---

AES_MODES = {
    'ECB': AES.MODE_ECB,
    'CBC': AES.MODE_CBC,
    'CFB': AES.MODE_CFB,
    'OFB': AES.MODE_OFB,
    'CTR': AES.MODE_CTR,
    'GCM': AES.MODE_GCM,
}

def unpad(data):
    """
    Remove PKCS7 padding (AES block size: 16 bytes)
    
    Args:
        data: Padded data bytes
    
    Returns:
        Data with padding removed, or original data if padding is invalid
    """
    if not data:
        return data
        
    padding_len = data[-1]
    
    # Verify padding length is between 1 and 16, and all padding bytes are identical
    if 1 <= padding_len <= 16 and all(data[-i] == padding_len for i in range(1, padding_len + 1)):
        return data[:-padding_len]
    else:
        # Invalid padding: return original data without removing padding
        return data

def get_aes_cipher(mode_name, key_bytes, iv_bytes=None):
    """
    Create AES Cipher object (auto-handles missing IV with Zero IV)
    
    Args:
        mode_name: AES mode name (e.g., 'CBC', 'GCM')
        key_bytes: AES key (16, 24, or 32 bytes)
        iv_bytes: IV/Nonce bytes (optional, auto-filled with zeros if not provided)
    
    Returns:
        AES cipher object
    
    Raises:
        ValueError: If mode is unsupported or IV length is invalid
    """
    mode = AES_MODES.get(mode_name.upper())
    if mode is None:
        raise ValueError(f"[!] Unsupported mode: {mode_name}. Supported modes: {', '.join(AES_MODES.keys())}")
    
    # 1. CBC, CFB, OFB mode handling
    if mode in (AES.MODE_CBC, AES.MODE_CFB, AES.MODE_OFB):
        if iv_bytes is None:
            # Auto-fill with 16-byte 0x00 if IV not specified
            iv_bytes = b'\x00' * 16
            print(f"[*] IV not specified: {mode_name} mode requires IV, using 16-byte 0x00", file=sys.stdout)
        
        # IV length validation
        if len(iv_bytes) != 16:
            raise ValueError(f"[!] {mode_name} mode requires 16-byte IV. Provided length: {len(iv_bytes)} bytes.")
        
        # CFB and OFB modes support segment_size (default is 128 bits)
        # For ransomware analysis, default segment_size is typically used
        return AES.new(key_bytes, mode, iv_bytes)
    
    # 2. CTR mode handling
    elif mode == AES.MODE_CTR:
        if iv_bytes is None:
            # Auto-fill with 16-byte 0x00 if IV not specified
            iv_bytes = b'\x00' * 16
            print("[*] IV not specified: CTR mode requires initial value, using 16-byte 0x00", file=sys.stdout)
        
        if len(iv_bytes) != 16:
            raise ValueError(f"[!] {mode_name} mode requires 16-byte initial value. Provided length: {len(iv_bytes)} bytes.")

        ctr = Counter.new(128, initial_value=int.from_bytes(iv_bytes, 'big'))
        return AES.new(key_bytes, mode, counter=ctr)
    
    # 3. ECB mode handling
    elif mode == AES.MODE_ECB:
        return AES.new(key_bytes, mode)
    
    # 4. GCM mode handling
    elif mode == AES.MODE_GCM:
        # GCM uses nonce (typically 12 bytes, 16 bytes also possible)
        if iv_bytes is None:
            # Auto-fill with 12-byte 0x00 if nonce not specified
            iv_bytes = b'\x00' * 12
            print("[*] Nonce not specified: GCM mode requires nonce, using 12-byte 0x00", file=sys.stdout)
        
        # Nonce length validation (12 bytes recommended, 16 bytes also possible)
        if len(iv_bytes) not in [12, 16]:
            raise ValueError(f"[!] GCM mode requires 12-byte or 16-byte nonce. Provided length: {len(iv_bytes)} bytes.")
        
        return AES.new(key_bytes, mode, nonce=iv_bytes)
    
    else:
        raise NotImplementedError(f"[!] {mode_name} mode is not currently supported.")

# --- Main function ---

def main():
    parser = argparse.ArgumentParser(
        description="AES file decryption script (pycryptodome based)",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument('--key_size', type=int, default=None, choices=[128, 192, 256],
                        help="AES key size (bits): 128, 192, or 256. Auto-detected from --key length if not specified.")
    parser.add_argument('--mode', type=str, required=True, choices=AES_MODES.keys(),
                        help="AES mode: " + ', '.join(AES_MODES.keys()))
    parser.add_argument('--key', type=str, required=True,
                        help="Symmetric key value (hex string). Must match key size.")
    parser.add_argument('--iv', type=str, default=None,
                        help="IV/Nonce (hex string). CBC/CFB/OFB/CTR: 16 bytes (32 chars), GCM: 12 bytes (24 chars) recommended. Use '0' if not provided.")
    parser.add_argument('--tag', type=str, default=None,
                        help="GCM mode authentication tag (hex string, 16 bytes/32 chars). Auto-extracted from file end if present.")
    parser.add_argument('--tag-len', type=int, default=16,
                        help="GCM tag length (bytes, default: 16). Used when extracting tag from file end.")
    parser.add_argument('input_file', type=str, help="Encrypted file path")
    parser.add_argument('output_file', type=str, help="Decrypted output file path")
    
    args = parser.parse_args()

    # 1. Key and IV conversion and key size auto-detection/validation
    try:
        key_bytes = bytes.fromhex(args.key)
        key_byte_len = len(key_bytes)
        
        # -------------------- Key size auto-detection logic --------------------
        if args.key_size is None:
            if key_byte_len == 16:
                args.key_size = 128
            elif key_byte_len == 24:
                args.key_size = 192
            elif key_byte_len == 32:
                args.key_size = 256
            else:
                print(f"[!] Key length error: Provided key ({key_byte_len} bytes) must be 16, 24, or 32 bytes (AES standard key lengths)", file=sys.stderr)
                sys.exit(1)
            print(f"[*] Key length auto-detected: {key_byte_len} bytes -> AES-{args.key_size} bits", file=sys.stdout)
        # ------------------------------------------------------------------------
        
        # Validate key size if manually specified
        expected_len = args.key_size // 8
        if key_byte_len != expected_len:
            print(f"[!] Key length error: Key size ({args.key_size} bits) must be {expected_len} bytes, but {key_byte_len} bytes provided", file=sys.stderr)
            sys.exit(1)
            
        iv_bytes = None
        if args.iv is not None:
            if args.iv == '0':
                # Determine default length based on mode
                if args.mode.upper() == 'GCM':
                    iv_bytes = b'\x00' * 12  # GCM: 12-byte nonce
                else:
                    iv_bytes = b'\x00' * 16  # Other modes: 16-byte IV
                print(f"[*] IV/Nonce set to '0', using {len(iv_bytes)}-byte 0x00", file=sys.stdout)
            else:
                # Process hex IV/Nonce
                iv_bytes = bytes.fromhex(args.iv)
                # GCM: 12 or 16 bytes, others: 16 bytes
                if args.mode.upper() == 'GCM':
                    if len(iv_bytes) not in [12, 16]:
                        print(f"[!] Nonce length error: GCM mode requires 12 bytes (24 chars) or 16 bytes (32 chars), but {len(iv_bytes)} bytes provided", file=sys.stderr)
                        sys.exit(1)
                elif len(iv_bytes) != 16:
                    print(f"[!] IV length error: {args.mode} mode requires 16 bytes (32 chars), but {len(iv_bytes)} bytes provided", file=sys.stderr)
                    sys.exit(1)
        
        # GCM tag processing
        tag_bytes = None
        if args.tag is not None:
            tag_bytes = bytes.fromhex(args.tag)
            if len(tag_bytes) not in [12, 13, 14, 15, 16]:
                print(f"[!] Tag length error: GCM tag must be 12-16 bytes, but {len(tag_bytes)} bytes provided", file=sys.stderr)
                sys.exit(1)
            # Standard GCM tag length is 16 bytes
            if len(tag_bytes) != 16:
                print(f"[*] Warning: GCM tag length is {len(tag_bytes)} bytes (standard is 16 bytes)", file=sys.stderr)
            
    except ValueError as e:
        print(f"[!] Hex conversion error: Key or IV value is not a valid hex string: {e}", file=sys.stderr)
        sys.exit(1)

    # 2. Create cipher (Zero IV auto-application logic is in get_aes_cipher)
    try:
        cipher = get_aes_cipher(args.mode, key_bytes, iv_bytes)
    except Exception as e:
        print(f"[!] Cipher creation error: {e}", file=sys.stderr)
        sys.exit(1)

    # 3. File processing
    print(f"[*] Starting AES {args.key_size} {args.mode} mode decryption...", file=sys.stdout)
    print(f"   -> Key: {args.key[:16]}...", file=sys.stdout)
    
    # Output final iv_bytes value set in get_aes_cipher (if not None)
    # Also outputs when Zero IV is auto-set in CBC, CTR, etc.
    if hasattr(cipher, 'nonce') and cipher.nonce:  # GCM mode
        print(f"   -> Nonce: {cipher.nonce.hex()}", file=sys.stdout)
    elif hasattr(cipher, 'iv') and cipher.iv:  # Other modes
        print(f"   -> IV: {cipher.iv.hex()}", file=sys.stdout)
    elif hasattr(cipher, '_counter') and cipher._counter.initial_value:
        print(f"   -> Initial Counter: {cipher._counter.initial_value.to_bytes(16, 'big').hex()}", file=sys.stdout)

    try:
        with open(args.input_file, 'rb') as f_in:
            encrypted_data = f_in.read()
            
            # GCM mode handling: tag may be appended to file end
            if args.mode.upper() == 'GCM':
                # Try to extract tag from file end if not explicitly provided and file size is sufficient
                if tag_bytes is None and len(encrypted_data) >= args.tag_len:
                    # Extract tag from file end
                    tag_bytes = encrypted_data[-args.tag_len:]
                    encrypted_data = encrypted_data[:-args.tag_len]
                    print(f"[*] GCM tag auto-extracted from file end ({args.tag_len} bytes)", file=sys.stdout)
                
                if tag_bytes is None:
                    print("[!] Error: GCM mode requires authentication tag. Use --tag option or tag must be at file end", file=sys.stderr)
                    print("[!] GCM decryption cannot proceed without authentication tag", file=sys.stderr)
                    sys.exit(1)
                
                # Decrypt and verify with tag
                try:
                    decrypted_data = cipher.decrypt_and_verify(encrypted_data, tag_bytes)
                    print("[+] GCM authentication tag verification successful", file=sys.stdout)
                except ValueError as e:
                    print(f"[!] GCM authentication tag verification failed: {e}", file=sys.stderr)
                    print("[!] Error: Data integrity verification failed. Decrypted data will NOT be saved.", file=sys.stderr)
                    print("[!] This may indicate: wrong key, wrong nonce, corrupted data, or wrong tag", file=sys.stderr)
                    sys.exit(1)
            else:
                # Other modes handling (CBC, ECB, CFB, OFB, CTR)
                # Block cipher modes (CBC, ECB) require 16-byte multiples
                if args.mode.upper() in ['CBC', 'ECB'] and len(encrypted_data) % 16 != 0:
                    print(f"[!] Warning: Encrypted file size ({len(encrypted_data):,} bytes) in {args.mode} mode is not a multiple of 16. Decryption error likely", file=sys.stderr)

                decrypted_data_with_padding = cipher.decrypt(encrypted_data)
                
                # ECB, CBC modes need padding removal (PKCS7)
                # CFB, OFB, CTR are stream-like modes and don't require padding
                if args.mode.upper() in ['ECB', 'CBC']:
                    decrypted_data = unpad(decrypted_data_with_padding)
                    if len(decrypted_data) == len(decrypted_data_with_padding):
                        print("[!] PKCS7 padding removal failed or file has no padding", file=sys.stderr)
                else:
                    # CFB, OFB, CTR: no padding removal needed
                    decrypted_data = decrypted_data_with_padding


        with open(args.output_file, 'wb') as f_out:
            f_out.write(decrypted_data)

        print(f"[+] Decryption successful: {len(encrypted_data):,} bytes -> {len(decrypted_data):,} bytes", file=sys.stdout)
        print(f"   -> Output file: {args.output_file}", file=sys.stdout)

    except FileNotFoundError:
        print(f"[!] File not found error: {args.input_file} not found", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"[!] Unexpected error during decryption: {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()