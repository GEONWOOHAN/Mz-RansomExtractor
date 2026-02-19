#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Curve25519 (X25519) key exchange script
Supports public key generation and shared secret computation
"""
import sys
import argparse
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives import serialization
from binascii import unhexlify, hexlify

def generate_public_key(private_key_bytes: bytes) -> bytes:
    """Generate public key from private key using X25519 (private_key * base_point)."""
    try:
        # Create private key object
        private_key = x25519.X25519PrivateKey.from_private_bytes(private_key_bytes)
    except ValueError as e:
        print(f"[!] Error: Invalid private key bytes: {e}", file=sys.stderr)
        return b''
    
    # Generate public key by scalar multiplication with base point
    public_key = private_key.public_key()
    
    # Serialize public key to 32-byte raw format
    public_key_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    
    return public_key_bytes

def generate_shared_secret(our_private_key_bytes: bytes, their_public_key_bytes: bytes) -> bytes:
    """Generate shared secret using our private key and their public key (k_our * P_their)."""
    try:
        # Create our private key object
        sk = x25519.X25519PrivateKey.from_private_bytes(our_private_key_bytes)
        # Create their public key object
        pk = x25519.X25519PublicKey.from_public_bytes(their_public_key_bytes)
        
        # Perform key exchange (scalar multiplication: sk * pk)
        shared = sk.exchange(pk)
        return shared
        
    except ValueError as e:
        print(f"[!] Error: Invalid key format: {e}", file=sys.stderr)
        return b''
    except Exception as e:
        print(f"[!] Error generating shared secret: {e}", file=sys.stderr)
        return b''

def validate_hex_input(hex_str, name):
    """Validate hex input string"""
    if len(hex_str) != 64:
        raise ValueError(f"[{name}] must be 32 bytes (64 hex characters). Current length: {len(hex_str)}")
    try:
        return unhexlify(hex_str)
    except Exception:
        raise ValueError(f"[{name}] Hex conversion failed. Must contain valid hex characters only.")

def run_script():
    parser = argparse.ArgumentParser(description="X25519 key generation and shared secret computation")
    
    parser.add_argument('--priv', type=str, help='32-byte private key (hex)', required=False)
    parser.add_argument('--pub', type=str, help='32-byte public key (hex)', required=False)
    
    args = parser.parse_args()
    
    # Check if private key is provided
    if args.priv is None:
        print("[!] Error: Private key (--priv) is required", file=sys.stderr)
        sys.exit(1)
    
    try:
        # Validate and convert private key to bytes
        private_key_bytes = validate_hex_input(args.priv, "Private key")
        
        # Check if public key is provided
        if args.pub is not None:
            # Public key provided: compute shared secret
            public_key_bytes = validate_hex_input(args.pub, "Public key")
            shared_secret = generate_shared_secret(private_key_bytes, public_key_bytes)
            
            if shared_secret:
                # Output generated shared secret
                print(hexlify(shared_secret).decode('utf-8'))
            else:
                sys.exit(1)
        else:
            # No public key provided: generate public key
            public_key_bytes = generate_public_key(private_key_bytes)
            
            if public_key_bytes:
                # Output generated public key
                print(hexlify(public_key_bytes).decode('utf-8'))
            else:
                sys.exit(1)
    
    except ValueError as e:
        print(f"[!] Input error: {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    run_script()
