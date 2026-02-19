#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SHA hash calculation script (supports SHA256/512)
Usage: python sha.py {HEX_VALUE} [--256 | --512]
"""
import sys
import argparse
import hashlib

def calculate_sha(hex_string, variant):
    """
    Calculate SHA hash
    
    Args:
        hex_string: Hexadecimal string
        variant: SHA variant (256, 512)
    
    Returns:
        Hash value (hexadecimal string) or None (on error)
    """
    try:
        byte_array = bytes.fromhex(hex_string)
    except ValueError:
        print(f"[!] Error: '{hex_string}' is not a valid hex string", file=sys.stderr)
        return None
    
    try:
        if variant == 256:
            return hashlib.sha256(byte_array).hexdigest()
        elif variant == 512:
            return hashlib.sha512(byte_array).hexdigest()
        else:
            print(f"[!] Error: Unsupported SHA variant: {variant}", file=sys.stderr)
            return None
    except Exception as e:
        print(f"[!] Error calculating SHA{variant}: {e}", file=sys.stderr)
        return None


if __name__ == "__main__":
    # Backward compatibility: support legacy format (--256, --512)
    if len(sys.argv) == 3 and sys.argv[2] in ["--256", "--512"]:
        hex_value = sys.argv[1]
        option = sys.argv[2]
        
        if option == "--256":
            result = calculate_sha(hex_value, 256)
        elif option == "--512":
            result = calculate_sha(hex_value, 512)
        
        if result:
            print(result)
            sys.exit(0)
        else:
            sys.exit(1)
    
    # New argparse format
    parser = argparse.ArgumentParser(
        description="SHA hash calculator (supports SHA256/512)",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument('hex_value', type=str, help="Input hex string")
    parser.add_argument('--256', dest='sha256', action='store_true', help="Use SHA256")
    parser.add_argument('--512', dest='sha512', action='store_true', help="Use SHA512")
    
    args = parser.parse_args()
    
    # Determine which SHA variant to use
    variant = None
    if args.sha256:
        variant = 256
    elif args.sha512:
        variant = 512
    
    if variant is None:
        print("[!] Error: Please specify SHA variant: --256 or --512", file=sys.stderr)
        sys.exit(1)
    
    result = calculate_sha(args.hex_value, variant)
    if result:
        print(result)
        sys.exit(0)
    else:
        sys.exit(1)
