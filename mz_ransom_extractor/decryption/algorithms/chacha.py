#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ChaCha keystream generator (supports ChaCha8/12/20)
Generates keystream for ChaCha stream cipher with variable rounds
"""
from __future__ import annotations
import argparse
import sys

def rotl32(v, n):
    """Rotate left 32-bit value by n bits"""
    return ((v << n) & 0xffffffff) | (v >> (32 - n))

def quarter_round(s, a, b, c, d):
    """Perform ChaCha quarter round operation"""
    s[a] = (s[a] + s[b]) & 0xffffffff
    s[d] ^= s[a]; s[d] = rotl32(s[d], 16)
    s[c] = (s[c] + s[d]) & 0xffffffff
    s[b] ^= s[c]; s[b] = rotl32(s[b], 12)
    s[a] = (s[a] + s[b]) & 0xffffffff
    s[d] ^= s[a]; s[d] = rotl32(s[d], 8)
    s[c] = (s[c] + s[d]) & 0xffffffff
    s[b] ^= s[c]; s[b] = rotl32(s[b], 7)

def chacha_block_from_state_rounds(state, rounds):
    """Generate one 64-byte ChaCha block from state with specified rounds"""
    w = state.copy()
    for _ in range(rounds // 2):
        quarter_round(w,0,4,8,12)
        quarter_round(w,1,5,9,13)
        quarter_round(w,2,6,10,14)
        quarter_round(w,3,7,11,15)
        quarter_round(w,0,5,10,15)
        quarter_round(w,1,6,11,12)
        quarter_round(w,2,7,8,13)
        quarter_round(w,3,4,9,14)
    out = bytearray(64)
    for i in range(16):
        out[i*4:(i+1)*4] = ((w[i] + state[i]) & 0xffffffff).to_bytes(4, 'little')
    return bytes(out)

def run_chacha(key_hex: str, counter: int, iv_hex: str, blocks: int, rounds: int):
    """
    Generate ChaCha keystream
    
    Args:
        key_hex: 32-byte key as hex string
        counter: Initial counter value
        iv_hex: 8-byte IV/nonce as hex string
        blocks: Number of 64-byte blocks to generate
        rounds: Number of rounds (8, 12, or 20)
    
    Returns:
        Keystream bytes
    """
    key = bytes.fromhex(key_hex)
    iv  = bytes.fromhex(iv_hex)

    if len(key) != 32:
        raise ValueError("Key must be 32 bytes (64 hex chars)")
    if len(iv) != 8:
        raise ValueError("IV must be 8 bytes (16 hex chars)")
    if rounds not in (8, 12, 20):
        raise ValueError("Rounds must be 8, 12, or 20")

    const = b"expand 32-byte k"
    state = [0]*16

    for i in range(4):
        state[i] = int.from_bytes(const[i*4:(i+1)*4],'little')

    for i in range(8):
        state[4+i] = int.from_bytes(key[i*4:(i+1)*4],'little')

    state[12] = counter & 0xffffffff
    state[13] = (counter >> 32) & 0xffffffff

    state[14] = int.from_bytes(iv[0:4],'little')
    state[15] = int.from_bytes(iv[4:8],'little')

    keystream = bytearray()
    low = state[12]
    high = state[13]

    for b in range(blocks):
        state[12] = (low + b) & 0xffffffff
        if state[12] == 0 and b > 0:
            high = (high + 1) & 0xffffffff
        state[13] = high

        keystream.extend(chacha_block_from_state_rounds(state, rounds))

    return bytes(keystream)

def main():
    parser = argparse.ArgumentParser(description="ChaCha keystream generator (8/12/20 rounds)")
    parser.add_argument("-k", "--key",    required=True, help="32-byte key (hex)")
    parser.add_argument("-c", "--counter", default="0",   help="Initial counter")
    parser.add_argument("-i", "--iv",     required=True, help="8-byte IV (hex)")
    parser.add_argument("-n", "--blocks", default="1", help="Number of 64-byte blocks")
    parser.add_argument("-r", "--rounds", default="8", help="ChaCha rounds (8, 12, 20)")

    args = parser.parse_args()

    counter = int(args.counter, 0)
    blocks  = int(args.blocks, 0)
    rounds  = int(args.rounds, 0)

    ks = run_chacha(args.key, counter, args.iv, blocks, rounds)
    print(ks.hex())

if __name__ == "__main__":
    main()
