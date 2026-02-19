#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Variant HC-128 implementation — refactored for clarity but logic-preserving.
Behavior/output is identical to the provided original implementation.
Supports 16-byte key and IV only (variant HC-128).
"""
import argparse
import struct
import sys

# --- low-level helpers -----------------------------------------------------
def ror32(x, n):
    x &= 0xFFFFFFFF
    n &= 31
    return ((x >> n) | ((x << (32 - n)) & 0xFFFFFFFF)) & 0xFFFFFFFF

def hi_byte16(x):
    return (x >> 16) & 0xFF

# --- state allocation ------------------------------------------------------
def alloc_state():
    # original uses 1200 dwords reserved
    return [0] * 1200

# --- key/iv loading into internal state -----------------------------------
def load_key_iv(state, words, key_bits, block_bits):
    # store metadata (matches original: state[1073]=a3, state[1074]=a4)
    state[1073] = key_bits & 0xFFFFFFFF
    state[1074] = block_bits & 0xFFFFFFFF

    filled = 0
    if (key_bits >> 5) != 0:
        while filled < (key_bits >> 5):
            state[1057 + filled] = words[filled] & 0xFFFFFFFF
            filled += 1

    # copy from previous area (original's qmemcpy behavior)
    if filled < 8:
        for i in range(8 - filled):
            state[1057 + filled + i] = state[1053 + filled + i]

    return filled

# --- expand state (SHA-style) and warmup ---------------------------------
def expand_state_and_warmup(state, words):
    v2 = 0
    if (state[1074] & 0xFFFFFFE0) != 0:
        v3_index = 1065
        while v2 < (state[1074] >> 5):
            state[v3_index] = words[v2] & 0xFFFFFFFF
            v3_index += 1
            v2 += 1

    if v2 < 8:
        for i in range(8 - v2):
            state[1065 + v2 + i] = state[1061 + v2 + i]

    # copy a block to a[0..15]
    for i in range(16):
        state[i] = state[1057 + i] & 0xFFFFFFFF

    # first SHA-like expansion (indices as in original)
    v4 = 14
    v5 = 16
    while v5 < 0x110:
        v6 = state[v4 - 13]
        v4 += 1
        idx = v4
        t1 = state[idx - 1]
        sigma1 = ((t1 >> 10) ^ ror32(t1, 17) ^ ror32(t1, 19)) & 0xFFFFFFFF
        sigma0 = ((v6 >> 3) ^ ror32(v6, 7) ^ ror32(v6, 18)) & 0xFFFFFFFF
        v7 = (v5 + state[idx - 6] + state[idx - 15] + sigma1 + sigma0) & 0xFFFFFFFF
        v5 += 1
        state[idx + 1] = v7

    # second block -> a[0..15]
    for i in range(16):
        state[i] = state[256 + i] & 0xFFFFFFFF

    # second SHA-like expansion (16..0x3FF)
    v8 = 14
    v9 = 16
    while v9 < 0x400:
        v10 = state[v8 - 13]
        v8 += 1
        idx = v8
        sigma0 = ((v10 >> 3) ^ ror32(v10, 7) ^ ror32(v10, 18)) & 0xFFFFFFFF
        t1 = state[idx - 1]
        sigma1 = ((t1 >> 10) ^ ror32(t1, 19) ^ ror32(t1, 17)) & 0xFFFFFFFF
        v11 = (v9 + state[idx - 6] + state[idx - 15] + sigma0 + sigma1 + 256) & 0xFFFFFFFF
        v9 += 1
        state[idx + 1] = v11

    # initialize pointer/flags (original does this)
    state[1056] = 0

    # copy specific ranges (preserve original)
    for i in range(16):
        state[1024 + i] = state[496 + i] & 0xFFFFFFFF
        state[1040 + i] = state[1008 + i] & 0xFFFFFFFF

    # warmup: call core round 64 times (original did 64)
    v12 = 64
    result = 0
    while v12:
        result = hc128_step(state)
        v12 -= 1

    return result

# --- core HC-128 style step (updates P/Q tables) --------------------------
def hc128_step(state):
    v1 = state[1056]
    v2 = v1 & 0x1FF
    v3 = ((v1 & 0x1FF) + 16) & 0x1FF
    state[1056] = (v1 + 16) & 0x3FF  # keep 10-bit counter

    if v1 >= 0x200:
        # Q-table path (512..1023)
        v45 = (state[state[1044] & 0xFF] + state[(hi_byte16(state[1044]) & 0xFF) + 256]) ^ (
            state[v2 + 512]
            + ror32(state[1046], 24)
            + (ror32(state[1053], 22) ^ ror32(state[v2 + 513], 9))
        )
        v45 &= 0xFFFFFFFF
        state[v2 + 512] = v45
        state[1040] = v45

        v46 = (state[state[1045] & 0xFF] + state[(hi_byte16(state[1045]) & 0xFF) + 256]) ^ (
            state[v2 + 513]
            + ror32(state[1047], 24)
            + (ror32(state[v2 + 514], 9) ^ ror32(state[1054], 22))
        )
        v46 &= 0xFFFFFFFF
        state[v2 + 513] = v46
        state[1041] = v46

        v47 = state[1055]
        v48 = state[1046]
        v49 = (state[v48 & 0xFF] + state[(hi_byte16(v48) & 0xFF) + 256]) ^ (
            state[v2 + 514]
            + ror32(state[1048], 24)
            + (ror32(v47, 22) ^ ror32(state[v2 + 515], 9))
        )
        v49 &= 0xFFFFFFFF
        state[v2 + 514] = v49
        state[1042] = v49

        v50 = state[1047]
        v51 = (state[v50 & 0xFF] + state[(hi_byte16(v50) & 0xFF) + 256]) ^ (
            state[v2 + 515]
            + ror32(state[1049], 24)
            + (ror32(state[v2 + 516], 9) ^ ror32(state[1040], 22))
        )
        v51 &= 0xFFFFFFFF
        state[v2 + 515] = v51
        state[1043] = v51

        v52 = state[1048]
        v53 = (state[v52 & 0xFF] + state[(hi_byte16(v52) & 0xFF) + 256]) ^ (
            state[v2 + 516]
            + ror32(state[1050], 24)
            + (ror32(state[v2 + 517], 9) ^ ror32(state[1041], 22))
        )
        v53 &= 0xFFFFFFFF
        state[v2 + 516] = v53
        state[1044] = v53

        v54 = (state[state[1049] & 0xFF] + state[(hi_byte16(state[1049]) & 0xFF) + 256]) ^ (
            state[v2 + 517]
            + ror32(state[1051], 24)
            + (ror32(state[v2 + 518], 9) ^ ror32(state[1042], 22))
        )
        v54 &= 0xFFFFFFFF
        state[v2 + 517] = v54
        state[1045] = v54

        v55 = (state[state[1050] & 0xFF] + state[(hi_byte16(state[1050]) & 0xFF) + 256]) ^ (
            state[v2 + 518]
            + ror32(state[1052], 24)
            + (ror32(state[v2 + 519], 9) ^ ror32(state[1043], 22))
        )
        v55 &= 0xFFFFFFFF
        state[v2 + 518] = v55
        state[1046] = v55

        v56 = state[1051]
        v57 = (state[v56 & 0xFF] + state[(hi_byte16(v56) & 0xFF) + 256]) ^ (
            state[v2 + 519]
            + ror32(state[1053], 24)
            + (ror32(state[v2 + 520], 9) ^ ror32(state[1044], 22))
        )
        v57 &= 0xFFFFFFFF
        state[v2 + 519] = v57
        state[1047] = v57

        v58 = state[1045]
        v59 = state[1052]
        v60 = (state[v59 & 0xFF] + state[(hi_byte16(v59) & 0xFF) + 256]) ^ (
            state[v2 + 520]
            + ror32(state[1054], 24)
            + (ror32(v58, 22) ^ ror32(state[v2 + 521], 9))
        )
        v60 &= 0xFFFFFFFF
        state[v2 + 520] = v60
        state[1048] = v60

        v61 = (state[state[1053] & 0xFF] + state[(hi_byte16(state[1053]) & 0xFF) + 256]) ^ (
            state[v2 + 521]
            + ror32(state[1055], 24)
            + (ror32(state[v2 + 522], 9) ^ ror32(state[1046], 22))
        )
        v61 &= 0xFFFFFFFF
        state[v2 + 521] = v61
        state[1049] = v61

        v62 = (state[state[1054] & 0xFF] + state[(hi_byte16(state[1054]) & 0xFF) + 256]) ^ (
            state[v2 + 522]
            + ror32(state[1040], 24)
            + (ror32(state[v2 + 523], 9) ^ ror32(state[1047], 22))
        )
        v62 &= 0xFFFFFFFF
        state[v2 + 522] = v62
        state[1050] = v62

        v63 = state[1055]
        v64 = (state[v63 & 0xFF] + state[(hi_byte16(v63) & 0xFF) + 256]) ^ (
            state[v2 + 523]
            + ror32(state[1041], 24)
            + (ror32(state[v2 + 524], 9) ^ ror32(state[1048], 22))
        )
        v64 &= 0xFFFFFFFF
        state[v2 + 523] = v64
        state[1051] = v64

        v65 = state[1040]
        v66 = (state[v65 & 0xFF] + state[(hi_byte16(v65) & 0xFF) + 256]) ^ (
            state[v2 + 524]
            + ror32(state[1042], 24)
            + (ror32(state[v2 + 525], 9) ^ ror32(state[1049], 22))
        )
        v66 &= 0xFFFFFFFF
        state[v2 + 524] = v66
        state[1052] = v66

        v67 = (state[state[1041] & 0xFF] + state[(hi_byte16(state[1041]) & 0xFF) + 256]) ^ (
            state[v2 + 525]
            + ror32(state[1043], 24)
            + (ror32(state[v2 + 526], 9) ^ ror32(state[1050], 22))
        )
        v67 &= 0xFFFFFFFF
        state[v2 + 525] = v67
        state[1053] = v67

        v68 = state[1042]
        v69 = (state[v68 & 0xFF] + state[(hi_byte16(v68) & 0xFF) + 256]) ^ (
            state[v2 + 526]
            + ror32(state[1044], 24)
            + (ror32(state[v2 + 527], 9) ^ ror32(state[1051], 22))
        )
        v69 &= 0xFFFFFFFF
        state[v2 + 526] = v69
        state[1054] = v69

        v70 = state[1052]
        v71 = state[1043]
        v72 = ror32(state[1045], 24) + (ror32(v70, 22) ^ ror32(state[v3 + 512], 9))
        v72 &= 0xFFFFFFFF
        result = state[v71 & 0xFF] + state[(hi_byte16(v71) & 0xFF) + 256]
        result &= 0xFFFFFFFF
        v73 = result ^ (state[v2 + 527] + v72)
        v73 &= 0xFFFFFFFF
        state[v2 + 527] = v73
        state[1055] = v73
    else:
        # P-table path (0..511)
        v4 = (state[(state[1028] & 0xFF) + 512] + state[(hi_byte16(state[1028]) & 0xFF) + 768]) ^ (
            state[v2]
            + ror32(state[1030], 8)
            + (ror32(state[1037], 10) ^ ror32(state[v2 + 1], 23))
        )
        v4 &= 0xFFFFFFFF
        state[v2] = v4
        state[1024] = v4

        v5 = state[1038]
        v6 = (state[(state[1029] & 0xFF) + 512] + state[(hi_byte16(state[1029]) & 0xFF) + 768]) ^ (
            state[v2 + 1]
            + ror32(state[1031], 8)
            + (ror32(v5, 10) ^ ror32(state[v2 + 2], 23))
        )
        v6 &= 0xFFFFFFFF
        state[v2 + 1] = v6
        state[1025] = v6

        v7 = state[1030]
        v8 = (state[(v7 & 0xFF) + 512] + state[(hi_byte16(v7) & 0xFF) + 768]) ^ (
            state[v2 + 2]
            + ror32(state[1032], 8)
            + (ror32(state[v2 + 3], 23) ^ ror32(state[1039], 10))
        )
        v8 &= 0xFFFFFFFF
        state[v2 + 2] = v8
        state[1026] = v8

        v9 = state[1024]
        v10 = state[1031]
        v11 = (state[(v10 & 0xFF) + 512] + state[(hi_byte16(v10) & 0xFF) + 768]) ^ (
            state[v2 + 3]
            + ror32(state[1033], 8)
            + (ror32(v9, 10) ^ ror32(state[v2 + 4], 23))
        )
        v11 &= 0xFFFFFFFF
        state[v2 + 3] = v11
        state[1027] = v11

        v12 = state[1032]
        v13 = (state[(v12 & 0xFF) + 512] + state[(hi_byte16(v12) & 0xFF) + 768]) ^ (
            state[v2 + 4]
            + ror32(state[1034], 8)
            + (ror32(state[v2 + 5], 23) ^ ror32(state[1025], 10))
        )
        v13 &= 0xFFFFFFFF
        state[v2 + 4] = v13
        state[1028] = v13

        v14 = state[1026]
        v15 = (state[(state[1033] & 0xFF) + 512] + state[(hi_byte16(state[1033]) & 0xFF) + 768]) ^ (
            state[v2 + 5]
            + ror32(state[1035], 8)
            + (ror32(v14, 10) ^ ror32(state[v2 + 6], 23))
        )
        v15 &= 0xFFFFFFFF
        state[v2 + 5] = v15
        state[1029] = v15

        v16 = state[1034]
        v17 = (state[(v16 & 0xFF) + 512] + state[(hi_byte16(v16) & 0xFF) + 768]) ^ (
            state[v2 + 6]
            + ror32(state[1036], 8)
            + (ror32(state[v2 + 7], 23) ^ ror32(state[1027], 10))
        )
        v17 &= 0xFFFFFFFF
        state[v2 + 6] = v17
        state[1030] = v17

        v18 = state[1028]
        v19 = state[1035]
        v20 = (state[(v19 & 0xFF) + 512] + state[(hi_byte16(v19) & 0xFF) + 768]) ^ (
            state[v2 + 7]
            + ror32(state[1037], 8)
            + (ror32(v18, 10) ^ ror32(state[v2 + 8], 23))
        )
        v20 &= 0xFFFFFFFF
        state[v2 + 7] = v20
        state[1031] = v20

        v21 = state[1029]
        v22 = state[1036]
        v23 = (state[(v22 & 0xFF) + 512] + state[(hi_byte16(v22) & 0xFF) + 768]) ^ (
            state[v2 + 8]
            + ror32(state[1038], 8)
            + (ror32(v21, 10) ^ ror32(state[v2 + 9], 23))
        )
        v23 &= 0xFFFFFFFF
        state[v2 + 8] = v23
        state[1032] = v23

        v24 = state[1030]
        v25 = (state[(state[1037] & 0xFF) + 512] + state[(hi_byte16(state[1037]) & 0xFF) + 768]) ^ (
            state[v2 + 9]
            + ror32(state[1039], 8)
            + (ror32(v24, 10) ^ ror32(state[v2 + 10], 23))
        )
        v25 &= 0xFFFFFFFF
        state[v2 + 9] = v25
        state[1033] = v25

        v26 = state[1031]
        v27 = state[1038]
        v28 = (state[(v27 & 0xFF) + 512] + state[(hi_byte16(v27) & 0xFF) + 768]) ^ (
            state[v2 + 10]
            + ror32(state[1024], 8)
            + (ror32(v26, 10) ^ ror32(state[v2 + 11], 23))
        )
        v28 &= 0xFFFFFFFF
        state[v2 + 10] = v28
        state[1034] = v28

        v29 = state[1032]
        v30 = state[1039]
        v31 = (state[(v30 & 0xFF) + 512] + state[(hi_byte16(v30) & 0xFF) + 768]) ^ (
            state[v2 + 11]
            + ror32(state[1025], 8)
            + (ror32(v29, 10) ^ ror32(state[v2 + 12], 23))
        )
        v31 &= 0xFFFFFFFF
        state[v2 + 11] = v31
        state[1035] = v31

        v32 = state[1033]
        v33 = state[1024]
        v34 = (state[(v33 & 0xFF) + 512] + state[(hi_byte16(v33) & 0xFF) + 768]) ^ (
            state[v2 + 12]
            + ror32(state[1026], 8)
            + (ror32(v32, 10) ^ ror32(state[v2 + 13], 23))
        )
        v34 &= 0xFFFFFFFF
        state[v2 + 12] = v34
        state[1036] = v34

        v35 = state[1034]
        v36 = (state[(state[1025] & 0xFF) + 512] + state[(hi_byte16(state[1025]) & 0xFF) + 768]) ^ (
            state[v2 + 13]
            + ror32(state[1027], 8)
            + (ror32(v35, 10) ^ ror32(state[v2 + 14], 23))
        )
        v36 &= 0xFFFFFFFF
        state[v2 + 13] = v36
        state[1037] = v36

        v37 = state[1035]
        v38 = state[1026]
        v39 = (state[(v38 & 0xFF) + 512] + state[(hi_byte16(v38) & 0xFF) + 768]) ^ (
            state[v2 + 14]
            + ror32(state[1028], 8)
            + (ror32(v37, 10) ^ ror32(state[v2 + 15], 23))
        )
        v39 &= 0xFFFFFFFF
        state[v2 + 14] = v39
        state[1038] = v39

        v40 = state[1036]
        v41 = state[1027]
        v42 = ror32(state[1029], 8) + (ror32(v40, 10) ^ ror32(state[v3], 23))
        v42 &= 0xFFFFFFFF
        result = state[(v41 & 0xFF) + 512] + state[(hi_byte16(v41) & 0xFF) + 768]
        result &= 0xFFFFFFFF
        v44 = result ^ (state[v2 + 15] + v42)
        v44 &= 0xFFFFFFFF
        state[v2 + 15] = v44
        state[1039] = v44

    return result & 0xFFFFFFFF

# --- produce one 16-word (64-byte) keystream block -------------------------
def generate_keystream_block(state, out_words):
    v2 = state[1056]
    v3 = v2 & 0x1FF
    v4 = ((v2 & 0x1FF) + 16) & 0x1FF
    state[1056] = (v2 + 16) & 0x3FF

    if v2 >= 0x200:
        # Q-side outputs
        v22 = state[state[1044] & 0xFF] + state[(hi_byte16(state[1044]) & 0xFF) + 256]
        v22 &= 0xFFFFFFFF
        v23 = state[v3 + 512] + ror32(state[1046], 24) + (ror32(state[1053], 22) ^ ror32(state[v3 + 513], 9))
        v23 &= 0xFFFFFFFF
        state[v3 + 512] = v23
        state[1040] = v23
        out_words[0] = v22 ^ state[v3 + 512]

        v24 = state[state[1045] & 0xFF] + state[(hi_byte16(state[1045]) & 0xFF) + 256]
        v24 &= 0xFFFFFFFF
        state[v3 + 513] = (state[v3 + 513] + ror32(state[1047], 24) + (ror32(state[1054], 22) ^ ror32(state[v3 + 514], 9))) & 0xFFFFFFFF
        state[1041] = state[v3 + 513]
        out_words[1] = v24 ^ state[v3 + 513]

        v25 = state[state[1046] & 0xFF] + state[(hi_byte16(state[1046]) & 0xFF) + 256]
        v25 &= 0xFFFFFFFF
        state[v3 + 514] = (state[v3 + 514] + ror32(state[1048], 24) + (ror32(state[v3 + 515], 9) ^ ror32(state[1055], 22))) & 0xFFFFFFFF
        state[1042] = state[v3 + 514]
        out_words[2] = v25 ^ state[v3 + 514]

        v26 = state[state[1047] & 0xFF] + state[(hi_byte16(state[1047]) & 0xFF) + 256]
        v26 &= 0xFFFFFFFF
        state[v3 + 515] = (state[v3 + 515] + ror32(state[1049], 24) + (ror32(state[1040], 22) ^ ror32(state[v3 + 516], 9))) & 0xFFFFFFFF
        state[1043] = state[v3 + 515]
        out_words[3] = v26 ^ state[v3 + 515]

        v27 = state[state[1048] & 0xFF] + state[(hi_byte16(state[1048]) & 0xFF) + 256]
        v27 &= 0xFFFFFFFF
        state[v3 + 516] = (state[v3 + 516] + ror32(state[1050], 24) + (ror32(state[1041], 22) ^ ror32(state[v3 + 517], 9))) & 0xFFFFFFFF
        state[1044] = state[v3 + 516]
        out_words[4] = v27 ^ state[v3 + 516]

        v28 = state[state[1049] & 0xFF] + state[(hi_byte16(state[1049]) & 0xFF) + 256]
        v28 &= 0xFFFFFFFF
        state[v3 + 517] = (state[v3 + 517] + ror32(state[1051], 24) + (ror32(state[v3 + 518], 9) ^ ror32(state[1042], 22))) & 0xFFFFFFFF
        state[1045] = state[v3 + 517]
        out_words[5] = v28 ^ state[v3 + 517]

        v29 = state[state[1050] & 0xFF] + state[(hi_byte16(state[1050]) & 0xFF) + 256]
        v29 &= 0xFFFFFFFF
        state[v3 + 518] = (state[v3 + 518] + ror32(state[1052], 24) + (ror32(state[v3 + 519], 9) ^ ror32(state[1043], 22))) & 0xFFFFFFFF
        state[1046] = state[v3 + 518]
        out_words[6] = v29 ^ state[v3 + 518]

        v30 = state[state[1051] & 0xFF] + state[(hi_byte16(state[1051]) & 0xFF) + 256]
        v30 &= 0xFFFFFFFF
        state[v3 + 519] = (state[v3 + 519] + ror32(state[1053], 24) + (ror32(state[v3 + 520], 9) ^ ror32(state[1044], 22))) & 0xFFFFFFFF
        state[1047] = state[v3 + 519]
        out_words[7] = v30 ^ state[v3 + 519]

        v31 = state[state[1052] & 0xFF] + state[(hi_byte16(state[1052]) & 0xFF) + 256]
        v31 &= 0xFFFFFFFF
        state[v3 + 520] = (state[v3 + 520] + ror32(state[1054], 24) + (ror32(state[1045], 22) ^ ror32(state[v3 + 521], 9))) & 0xFFFFFFFF
        state[1048] = state[v3 + 520]
        out_words[8] = v31 ^ state[v3 + 520]

        v32 = state[state[1053] & 0xFF] + state[(hi_byte16(state[1053]) & 0xFF) + 256]
        v32 &= 0xFFFFFFFF
        state[v3 + 521] = (state[v3 + 521] + ror32(state[1055], 24) + (ror32(state[1046], 22) ^ ror32(state[v3 + 522], 9))) & 0xFFFFFFFF
        state[1049] = state[v3 + 521]
        out_words[9] = v32 ^ state[v3 + 521]

        v33 = state[state[1054] & 0xFF] + state[(hi_byte16(state[1054]) & 0xFF) + 256]
        v33 &= 0xFFFFFFFF
        state[v3 + 522] = (state[v3 + 522] + ror32(state[1040], 24) + (ror32(state[v3 + 523], 9) ^ ror32(state[1047], 22))) & 0xFFFFFFFF
        state[1050] = state[v3 + 522]
        out_words[10] = v33 ^ state[v3 + 522]

        v34 = state[state[1055] & 0xFF] + state[(hi_byte16(state[1055]) & 0xFF) + 256]
        v34 &= 0xFFFFFFFF
        state[v3 + 523] = (state[v3 + 523] + ror32(state[1041], 24) + (ror32(state[v3 + 524], 9) ^ ror32(state[1048], 22))) & 0xFFFFFFFF
        state[1051] = state[v3 + 523]
        out_words[11] = v34 ^ state[v3 + 523]

        v35 = state[state[1040] & 0xFF] + state[(hi_byte16(state[1040]) & 0xFF) + 256]
        v35 &= 0xFFFFFFFF
        state[v3 + 524] = (state[v3 + 524] + ror32(state[1042], 24) + (ror32(state[v3 + 525], 9) ^ ror32(state[1049], 22))) & 0xFFFFFFFF
        state[1052] = state[v3 + 524]
        out_words[12] = v35 ^ state[v3 + 524]

        v36 = state[state[1041] & 0xFF] + state[(hi_byte16(state[1041]) & 0xFF) + 256]
        v36 &= 0xFFFFFFFF
        state[v3 + 525] = (state[v3 + 525] + ror32(state[1043], 24) + (ror32(state[v3 + 526], 9) ^ ror32(state[1050], 22))) & 0xFFFFFFFF
        state[1053] = state[v3 + 525]
        out_words[13] = v36 ^ state[v3 + 525]

        v37 = state[state[1042] & 0xFF] + state[(hi_byte16(state[1042]) & 0xFF) + 256]
        v37 &= 0xFFFFFFFF
        state[v3 + 526] = (state[v3 + 526] + ror32(state[1044], 24) + (ror32(state[1051], 22) ^ ror32(state[v3 + 527], 9))) & 0xFFFFFFFF
        state[1054] = state[v3 + 526]
        out_words[14] = v37 ^ state[v3 + 526]

        v38 = state[state[1043] & 0xFF] + state[(hi_byte16(state[1043]) & 0xFF) + 256]
        v38 &= 0xFFFFFFFF
        state[v3 + 527] = (state[v3 + 527] + ror32(state[1045], 24) + (ror32(state[1052], 22) ^ ror32(state[v4 + 512], 9))) & 0xFFFFFFFF
        state[1055] = state[v3 + 527]
        result = v38 ^ state[v3 + 527]
    else:
        # P-side outputs
        v5 = state[(state[1028] & 0xFF) + 512] + state[(hi_byte16(state[1028]) & 0xFF) + 768]
        v5 &= 0xFFFFFFFF
        state[v3] = (state[v3] + ror32(state[1030], 8) + (ror32(state[1037], 10) ^ ror32(state[v3 + 1], 23))) & 0xFFFFFFFF
        state[1024] = state[v3]
        out_words[0] = v5 ^ state[v3]

        v6 = state[1038]
        v6 = (state[(state[1029] & 0xFF) + 512] + state[(hi_byte16(state[1029]) & 0xFF) + 768]) & 0xFFFFFFFF
        state[v3 + 1] = (state[v3 + 1] + ror32(state[1031], 8) + (ror32(state[v3 + 2], 23) ^ ror32(state[1038], 10))) & 0xFFFFFFFF
        state[1025] = state[v3 + 1]
        out_words[1] = v6 ^ state[v3 + 1]

        v7 = state[(state[1030] & 0xFF) + 512] + state[(hi_byte16(state[1030]) & 0xFF) + 768]
        v7 &= 0xFFFFFFFF
        state[v3 + 2] = (state[v3 + 2] + ror32(state[1032], 8) + (ror32(state[v3 + 3], 23) ^ ror32(state[1039], 10))) & 0xFFFFFFFF
        state[1026] = state[v3 + 2]
        out_words[2] = v7 ^ state[v3 + 2]

        v8 = state[(state[1031] & 0xFF) + 512] + state[(hi_byte16(state[1031]) & 0xFF) + 768]
        v8 &= 0xFFFFFFFF
        state[v3 + 3] = (state[v3 + 3] + ror32(state[1033], 8) + (ror32(state[v3 + 4], 23) ^ ror32(state[1024], 10))) & 0xFFFFFFFF
        state[1027] = state[v3 + 3]
        out_words[3] = v8 ^ state[v3 + 3]

        v9 = state[(state[1032] & 0xFF) + 512] + state[(hi_byte16(state[1032]) & 0xFF) + 768]
        v9 &= 0xFFFFFFFF
        state[v3 + 4] = (state[v3 + 4] + ror32(state[1034], 8) + (ror32(state[1025], 10) ^ ror32(state[v3 + 5], 23))) & 0xFFFFFFFF
        state[1028] = state[v3 + 4]
        out_words[4] = v9 ^ state[v3 + 4]

        v10 = state[(state[1033] & 0xFF) + 512] + state[(hi_byte16(state[1033]) & 0xFF) + 768]
        v10 &= 0xFFFFFFFF
        state[v3 + 5] = (state[v3 + 5] + ror32(state[1035], 8) + (ror32(state[1026], 10) ^ ror32(state[v3 + 6], 23))) & 0xFFFFFFFF
        state[1029] = state[v3 + 5]
        out_words[5] = v10 ^ state[v3 + 5]

        v11 = state[(state[1034] & 0xFF) + 512] + state[(hi_byte16(state[1034]) & 0xFF) + 768]
        v11 &= 0xFFFFFFFF
        state[v3 + 6] = (state[v3 + 6] + ror32(state[1036], 8) + (ror32(state[1027], 10) ^ ror32(state[v3 + 7], 23))) & 0xFFFFFFFF
        state[1030] = state[v3 + 6]
        out_words[6] = v11 ^ state[v3 + 6]

        v12 = state[(state[1035] & 0xFF) + 512] + state[(hi_byte16(state[1035]) & 0xFF) + 768]
        v12 &= 0xFFFFFFFF
        state[v3 + 7] = (state[v3 + 7] + ror32(state[1037], 8) + (ror32(state[1028], 10) ^ ror32(state[v3 + 8], 23))) & 0xFFFFFFFF
        state[1031] = state[v3 + 7]
        out_words[7] = v12 ^ state[v3 + 7]

        v13 = state[(state[1036] & 0xFF) + 512] + state[(hi_byte16(state[1036]) & 0xFF) + 768]
        v13 &= 0xFFFFFFFF
        state[v3 + 8] = (state[v3 + 8] + ror32(state[1038], 8) + (ror32(state[1029], 10) ^ ror32(state[v3 + 9], 23))) & 0xFFFFFFFF
        state[1032] = state[v3 + 8]
        out_words[8] = v13 ^ state[v3 + 8]

        v14 = state[(state[1037] & 0xFF) + 512] + state[(hi_byte16(state[1037]) & 0xFF) + 768]
        v14 &= 0xFFFFFFFF
        state[v3 + 9] = (state[v3 + 9] + ror32(state[1039], 8) + (ror32(state[1030], 10) ^ ror32(state[v3 + 10], 23))) & 0xFFFFFFFF
        state[1033] = state[v3 + 9]
        out_words[9] = v14 ^ state[v3 + 9]

        v15 = state[(state[1038] & 0xFF) + 512] + state[(hi_byte16(state[1038]) & 0xFF) + 768]
        v15 &= 0xFFFFFFFF
        state[v3 + 10] = (state[v3 + 10] + ror32(state[1024], 8) + (ror32(state[1031], 10) ^ ror32(state[v3 + 11], 23))) & 0xFFFFFFFF
        state[1034] = state[v3 + 10]
        out_words[10] = v15 ^ state[v3 + 10]

        v16 = state[(state[1039] & 0xFF) + 512] + state[(hi_byte16(state[1039]) & 0xFF) + 768]
        v16 &= 0xFFFFFFFF
        state[v3 + 11] = (state[v3 + 11] + ror32(state[1025], 8) + (ror32(state[1032], 10) ^ ror32(state[v3 + 12], 23))) & 0xFFFFFFFF
        state[1035] = state[v3 + 11]
        out_words[11] = v16 ^ state[v3 + 11]

        v17 = state[(state[1024] & 0xFF) + 512] + state[(hi_byte16(state[1024]) & 0xFF) + 768]
        v17 &= 0xFFFFFFFF
        state[v3 + 12] = (state[v3 + 12] + ror32(state[1026], 8) + (ror32(state[v3 + 13], 23) ^ ror32(state[1033], 10))) & 0xFFFFFFFF
        state[1036] = state[v3 + 12]
        out_words[12] = v17 ^ state[v3 + 12]

        v18 = state[(state[1025] & 0xFF) + 512] + state[(hi_byte16(state[1025]) & 0xFF) + 768]
        v18 &= 0xFFFFFFFF
        state[v3 + 13] = (state[v3 + 13] + ror32(state[1027], 8) + (ror32(state[1034], 10) ^ ror32(state[v3 + 14], 23))) & 0xFFFFFFFF
        state[1037] = state[v3 + 13]
        out_words[13] = v18 ^ state[v3 + 13]

        v19 = state[(state[1026] & 0xFF) + 512] + state[(hi_byte16(state[1026]) & 0xFF) + 768]
        v19 &= 0xFFFFFFFF
        state[v3 + 14] = (state[v3 + 14] + ror32(state[1028], 8) + (ror32(state[v3 + 15], 23) ^ ror32(state[1035], 10))) & 0xFFFFFFFF
        state[1038] = state[v3 + 14]
        out_words[14] = v19 ^ state[v3 + 14]

        v20 = state[(state[1027] & 0xFF) + 512] + state[(hi_byte16(state[1027]) & 0xFF) + 768]
        v20 &= 0xFFFFFFFF
        state[v3 + 15] = (state[v3 + 15] + ror32(state[1029], 8) + (ror32(state[1036], 10) ^ ror32(state[v4], 23))) & 0xFFFFFFFF
        state[1039] = state[v3 + 15]
        result = v20 ^ state[v3 + 15]

    out_words[15] = result & 0xFFFFFFFF
    return result & 0xFFFFFFFF

# --- XOR input with keystream (stream XOR) --------------------------------
def xor_keystream(a1_unused, state, src_bytes, out_buffer, length):
    if not isinstance(out_buffer, bytearray):
        raise TypeError("out_buffer must be a bytearray")

    remaining = length
    offset_in = 0
    offset_out = 0

    # process full 64-byte blocks
    if remaining >= 0x40:
        full_blocks = remaining >> 6
        while full_blocks:
            block = [0] * 16
            generate_keystream_block(state, block)
            for i in range(16):
                if offset_in + 4 > len(src_bytes):
                    break
                word = block[i] ^ int.from_bytes(src_bytes[offset_in:offset_in + 4], "little")
                out_buffer[offset_out:offset_out + 4] = word.to_bytes(4, "little")
                offset_in += 4
                offset_out += 4
            remaining -= 64
            full_blocks -= 1

    # tail bytes
    last_byte = 0
    if remaining:
        block = [0] * 16
        generate_keystream_block(state, block)
        keystream = bytearray()
        for w in block:
            keystream.extend(w.to_bytes(4, "little"))
        for i in range(remaining):
            b = keystream[i] ^ src_bytes[offset_in + i]
            out_buffer[offset_out + i] = b
            last_byte = b

    return last_byte

# --- init / keystream convenience wrappers --------------------------------
def hc128_init_from_hex(key_hex, iv_hex):
    """Initialize variant HC-128 state from hex key and IV (16-byte key/IV only)"""
    key = bytes.fromhex(key_hex)
    iv = bytes.fromhex(iv_hex)
    
    # Variant HC-128 requires 16-byte key and IV
    if len(key) != 16 or len(iv) != 16:
        raise ValueError(f"Variant HC-128 requires 16-byte key and IV. Got key={len(key)} bytes, iv={len(iv)} bytes")
    
    # Pad to 32 bytes for internal processing
    key = key + b'\x00' * 16
    iv = iv + b'\x00' * 16
    
    key_bits = 128
    block_bits = 128
    
    key_words = list(struct.unpack("<8I", key))
    iv_words = list(struct.unpack("<8I", iv))
    state = alloc_state()
    load_key_iv(state, key_words, key_bits, block_bits)
    expand_state_and_warmup(state, iv_words)
    return state

def hc128_keystream_bytes(key_hex, iv_hex, nbytes):
    state = hc128_init_from_hex(key_hex, iv_hex)
    zeros = bytes(nbytes)
    out = bytearray(nbytes)
    xor_keystream(None, state, zeros, out, nbytes)
    return bytes(out)

# --- signature verify helper (keeps original behavior) --------------------
def verify_signature(key_hex, iv_hex, expected_hex, prefix_len=None):
    expected = bytes.fromhex(expected_hex)
    if prefix_len is None:
        prefix_len = len(expected)
    ks = hc128_keystream_bytes(key_hex, iv_hex, prefix_len)
    if ks[:prefix_len] == expected[:prefix_len]:
        print(f"[+] Signature match (prefix_len={prefix_len} bytes)")
        return True
    else:
        print(f"[-] Signature mismatch (prefix_len={prefix_len} bytes)", file=sys.stderr)
        print("    expected:", expected[:prefix_len].hex(), file=sys.stderr)
        print("    got     :", ks[:prefix_len].hex(), file=sys.stderr)
        return False

# --- file magic check (unchanged behavior) --------------------------------
def check_output_magic(path):
    try:
        with open(path, "rb") as f:
            head = f.read(16)
    except IOError as e:
        print(f"[-] Signature check failed (file open error: {e})", file=sys.stderr)
        return
    lower = path.lower()
    if lower.endswith((".jpg", ".jpeg")):
        if head.startswith(b"\xFF\xD8\xFF"):
            print("[+] JPEG signature match (FF D8 FF ...)")
        else:
            print("[-] JPEG signature mismatch → decryption may be incorrect", file=sys.stderr)
    elif lower.endswith(".png"):
        if head.startswith(b"\x89PNG\r\n\x1a\n"):
            print("[+] PNG signature match")
        else:
            print("[-] PNG signature mismatch", file=sys.stderr)
    elif lower.endswith((".zip", ".docx", ".xlsx", ".pptx")):
        if head.startswith(b"PK\x03\x04"):
            print("[+] ZIP signature match (PK\\x03\\x04)")
        else:
            print("[-] ZIP signature mismatch", file=sys.stderr)
    else:
        print(f"[*] Unknown extension, header 16 bytes: {head.hex()}")

# --- partial-length policy (unchanged) -----------------------------------
def compute_partial_length(total_size: int) -> int:
    FIVE_MB = 5 * 1024 * 1024
    MB_350 = 350 * 1024 * 1024
    MAX_70M = 70 * 1024 * 1024
    if total_size <= FIVE_MB:
        return total_size
    elif total_size <= MB_350:
        return int(total_size * 0.20)
    else:
        return min(total_size, MAX_70M)

# --- file decrypt function (keeps original flow) -------------------------
def decrypt_file(in_path, out_path, key_hex, iv_hex):
    """Decrypt file using variant HC-128 (uses hc128_init_from_hex for consistency)"""
    # Use hc128_init_from_hex for consistency
    state = hc128_init_from_hex(key_hex, iv_hex)

    with open(in_path, "rb") as f:
        enc = f.read()
    total_size = len(enc)
    dec_len = compute_partial_length(total_size)
    print(f"[*] Total file size: {total_size} bytes")
    print(f"[*] Decrypting top section: {dec_len} bytes")
    out = bytearray(enc)
    if dec_len > 0:
        xor_keystream(None, state, enc[:dec_len], out, dec_len)
    with open(out_path, "wb") as f:
        f.write(out)
    print(f"[+] Decryption complete → {out_path}")
    check_output_magic(out_path)

# --- CLI ------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description="Variant HC-128 keystream generator")
    parser.add_argument("-k", "--key", required=True, help="16-byte key (hex)")
    parser.add_argument("-i", "--iv", required=True, help="16-byte IV (hex)")
    parser.add_argument("-n", "--nbytes", required=True, help="Number of bytes to generate")
    
    args = parser.parse_args()
    
    nbytes = int(args.nbytes, 0)
    ks = hc128_keystream_bytes(args.key, args.iv, nbytes)
    print(ks.hex())

if __name__ == "__main__":
    main()