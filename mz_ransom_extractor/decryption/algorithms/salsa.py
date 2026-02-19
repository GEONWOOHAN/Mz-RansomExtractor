#!/usr/bin/env python3
import argparse
import struct


def rotl32(v, n):
    return ((v << n) & 0xffffffff) | (v >> (32 - n))


def salsa_core(state, rounds):
    """Perform Salsa core function with variable rounds (supports Salsa8/12/20)."""
    x = list(state)

    for _ in range(rounds // 2):
        # Column round
        x[4] ^= rotl32((x[0] + x[12]) & 0xffffffff, 7)
        x[8] ^= rotl32((x[4] + x[0]) & 0xffffffff, 9)
        x[12] ^= rotl32((x[8] + x[4]) & 0xffffffff, 13)
        x[0] ^= rotl32((x[12] + x[8]) & 0xffffffff, 18)

        x[9] ^= rotl32((x[5] + x[1]) & 0xffffffff, 7)
        x[13] ^= rotl32((x[9] + x[5]) & 0xffffffff, 9)
        x[1] ^= rotl32((x[13] + x[9]) & 0xffffffff, 13)
        x[5] ^= rotl32((x[1] + x[13]) & 0xffffffff, 18)

        x[14] ^= rotl32((x[10] + x[6]) & 0xffffffff, 7)
        x[2] ^= rotl32((x[14] + x[10]) & 0xffffffff, 9)
        x[6] ^= rotl32((x[2] + x[14]) & 0xffffffff, 13)
        x[10] ^= rotl32((x[6] + x[2]) & 0xffffffff, 18)

        x[3] ^= rotl32((x[15] + x[11]) & 0xffffffff, 7)
        x[7] ^= rotl32((x[3] + x[15]) & 0xffffffff, 9)
        x[11] ^= rotl32((x[7] + x[3]) & 0xffffffff, 13)
        x[15] ^= rotl32((x[11] + x[7]) & 0xffffffff, 18)

        # Row round
        x[1] ^= rotl32((x[0] + x[3]) & 0xffffffff, 7)
        x[2] ^= rotl32((x[1] + x[0]) & 0xffffffff, 9)
        x[3] ^= rotl32((x[2] + x[1]) & 0xffffffff, 13)
        x[0] ^= rotl32((x[3] + x[2]) & 0xffffffff, 18)

        x[6] ^= rotl32((x[5] + x[4]) & 0xffffffff, 7)
        x[7] ^= rotl32((x[6] + x[5]) & 0xffffffff, 9)
        x[4] ^= rotl32((x[7] + x[6]) & 0xffffffff, 13)
        x[5] ^= rotl32((x[4] + x[7]) & 0xffffffff, 18)

        x[11] ^= rotl32((x[10] + x[9]) & 0xffffffff, 7)
        x[8] ^= rotl32((x[11] + x[10]) & 0xffffffff, 9)
        x[9] ^= rotl32((x[8] + x[11]) & 0xffffffff, 13)
        x[10] ^= rotl32((x[9] + x[8]) & 0xffffffff, 18)

        x[12] ^= rotl32((x[15] + x[14]) & 0xffffffff, 7)
        x[13] ^= rotl32((x[12] + x[15]) & 0xffffffff, 9)
        x[14] ^= rotl32((x[13] + x[12]) & 0xffffffff, 13)
        x[15] ^= rotl32((x[14] + x[13]) & 0xffffffff, 18)

    # Final addition
    for i in range(16):
        x[i] = (x[i] + state[i]) & 0xffffffff

    # Pack into bytes (little-endian)
    return b"".join(struct.pack("<I", v) for v in x)


def salsa_keystream(key, iv, counter, rounds, blocks):
    """Generate Salsa keystream blocks (supports Salsa8/12/20)."""
    if len(key) not in (16, 32):
        raise ValueError("Key must be 16 or 32 bytes")

    if len(key) == 16:
        # 128-bit key
        sigma = b"expand 16-byte k"
        key_words = struct.unpack("<4I", key) + struct.unpack("<4I", key)
    else:
        # 256-bit key
        sigma = b"expand 32-byte k"
        key_words = struct.unpack("<8I", key)

    iv_words = struct.unpack("<2I", iv)

    keystream = b""

    for b in range(blocks):
        state = [
            struct.unpack("<I", sigma[0:4])[0],
            key_words[0],
            key_words[1],
            key_words[2],
            key_words[3],
            struct.unpack("<I", sigma[4:8])[0],
            iv_words[0],
            iv_words[1],
            counter & 0xffffffff,
            (counter >> 32) & 0xffffffff,
            struct.unpack("<I", sigma[8:12])[0],
            key_words[4],
            key_words[5],
            key_words[6],
            key_words[7],
            struct.unpack("<I", sigma[12:16])[0],
        ]

        keystream += salsa_core(state, rounds)
        counter += 1

    return keystream


def parse_hex(s, length):
    if s == "0":
        return b"\x00" * length
    data = bytes.fromhex(s)
    if len(data) != length:
        raise ValueError(f"Expected {length} bytes; got {len(data)}")
    return data


def main():
    parser = argparse.ArgumentParser(description="Salsa keystream generator (supports Salsa8/12/20)")
    parser.add_argument("-r", "--rounds", type=int, required=True, help="Rounds (8,12,20)")
    parser.add_argument("-k", "--key", required=True, help="Key, hex string (16 or 32 bytes)")
    parser.add_argument("-i", "--iv", default="0", help="IV, hex string (8 bytes)")
    parser.add_argument("-c", "--counter", default="0", help="Initial counter (int)")
    parser.add_argument("-n", "--blocks", default="1", help="Number of blocks")

    args = parser.parse_args()

    key = bytes.fromhex(args.key)
    iv = parse_hex(args.iv, 8)

    counter = int(args.counter)
    blocks = int(args.blocks)

    ks = salsa_keystream(key, iv, counter, args.rounds, blocks)

    print(ks.hex())


if __name__ == "__main__":
    main()
