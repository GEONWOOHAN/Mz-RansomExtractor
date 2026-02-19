#include <pybind11/pybind11.h>
#include <pybind11/stl.h>
#include <vector>
#include <string>
#include <cstdint>
#include <sstream>
#include <iomanip>

namespace py = pybind11;

// AES Constants
constexpr int AES128_KEY_SIZE = 16;
constexpr int AES256_KEY_SIZE = 32;
constexpr int AES128_SCHEDULE_SIZE = 176;
constexpr int AES256_SCHEDULE_SIZE = 240;

// Precomputed AES S-box
static const uint8_t SBOX[256] = {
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
};

// Precomputed Rcon
static const uint8_t RCON[256] = {
    0x8d, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40,
    0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d, 0x9a,
    0x2f, 0x5e, 0xbc, 0x63, 0xc6, 0x97, 0x35, 0x6a,
    0xd4, 0xb3, 0x7d, 0xfa, 0xef, 0xc5, 0x91, 0x39,
    0x72, 0xe4, 0xd3, 0xbd, 0x61, 0xc2, 0x9f, 0x25,
    0x4a, 0x94, 0x33, 0x66, 0xcc, 0x83, 0x1d, 0x3a,
    0x74, 0xe8, 0xcb, 0x8d, 0x01, 0x02, 0x04, 0x08,
    0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8,
    0xab, 0x4d, 0x9a, 0x2f, 0x5e, 0xbc, 0x63, 0xc6,
    0x97, 0x35, 0x6a, 0xd4, 0xb3, 0x7d, 0xfa, 0xef,
    0xc5, 0x91, 0x39, 0x72, 0xe4, 0xd3, 0xbd, 0x61,
    0xc2, 0x9f, 0x25, 0x4a, 0x94, 0x33, 0x66, 0xcc,
    0x83, 0x1d, 0x3a, 0x74, 0xe8, 0xcb, 0x8d, 0x01,
    0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b,
    0x36, 0x6c, 0xd8, 0xab, 0x4d, 0x9a, 0x2f, 0x5e,
    0xbc, 0x63, 0xc6, 0x97, 0x35, 0x6a, 0xd4, 0xb3,
    0x7d, 0xfa, 0xef, 0xc5, 0x91, 0x39, 0x72, 0xe4,
    0xd3, 0xbd, 0x61, 0xc2, 0x9f, 0x25, 0x4a, 0x94,
    0x33, 0x66, 0xcc, 0x83, 0x1d, 0x3a, 0x74, 0xe8,
    0xcb, 0x8d, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20,
    0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d,
    0x9a, 0x2f, 0x5e, 0xbc, 0x63, 0xc6, 0x97, 0x35,
    0x6a, 0xd4, 0xb3, 0x7d, 0xfa, 0xef, 0xc5, 0x91,
    0x39, 0x72, 0xe4, 0xd3, 0xbd, 0x61, 0xc2, 0x9f,
    0x25, 0x4a, 0x94, 0x33, 0x66, 0xcc, 0x83, 0x1d,
    0x3a, 0x74, 0xe8, 0xcb, 0x8d, 0x01, 0x02, 0x04,
    0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c,
    0xd8, 0xab, 0x4d, 0x9a, 0x2f, 0x5e, 0xbc, 0x63,
    0xc6, 0x97, 0x35, 0x6a, 0xd4, 0xb3, 0x7d, 0xfa,
    0xef, 0xc5, 0x91, 0x39, 0x72, 0xe4, 0xd3, 0xbd,
    0x61, 0xc2, 0x9f, 0x25, 0x4a, 0x94, 0x33, 0x66,
    0xcc, 0x83, 0x1d, 0x3a, 0x74, 0xe8, 0xcb, 0x8d
};

// AES Key structure
struct AESKey {
    std::string type;
    uint64_t offset;
    std::string key;
    int key_bytes;
    int schedule_bytes;
};

// Helper: Convert bytes to hex string
std::string to_hex(const uint8_t* data, size_t len) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (size_t i = 0; i < len; ++i) {
        oss << std::setw(2) << static_cast<int>(data[i]);
    }
    return oss.str();
}

// AES key schedule core
inline void schedule_core(uint8_t* word, int round_num) {
    // Rotate left
    uint8_t temp = word[0];
    word[0] = word[1];
    word[1] = word[2];
    word[2] = word[3];
    word[3] = temp;

    // S-box substitution
    word[0] = SBOX[word[0]];
    word[1] = SBOX[word[1]];
    word[2] = SBOX[word[2]];
    word[3] = SBOX[word[3]];

    // XOR with Rcon
    word[0] ^= RCON[round_num];
}

// Cheap check for AES-128 (first 2 rounds only)
bool cheap_aes128_check(const uint8_t* data) {
    uint8_t computed[48];
    memcpy(computed, data, AES128_KEY_SIZE);

    int pos = AES128_KEY_SIZE;
    int round_num = 1;
    constexpr int max_check = 48;

    while (pos < max_check) {
        uint8_t t[4];
        memcpy(t, &computed[pos - 4], 4);

        if (pos % AES128_KEY_SIZE == 0) {
            schedule_core(t, round_num++);
        }

        for (int a = 0; a < 4 && pos < max_check; ++a, ++pos) {
            uint8_t computed_byte = computed[pos - AES128_KEY_SIZE] ^ t[a];
            if (computed_byte != data[pos]) {
                return false;
            }
            computed[pos] = computed_byte;
        }
    }
    return true;
}

// Full AES-128 validation
bool valid_aes128_schedule(const uint8_t* data) {
    uint8_t computed[AES128_SCHEDULE_SIZE];
    memcpy(computed, data, AES128_KEY_SIZE);

    int pos = AES128_KEY_SIZE;
    int round_num = 1;

    while (pos < AES128_SCHEDULE_SIZE) {
        uint8_t t[4];
        memcpy(t, &computed[pos - 4], 4);

        if (pos % AES128_KEY_SIZE == 0) {
            schedule_core(t, round_num++);
        }

        for (int a = 0; a < 4 && pos < AES128_SCHEDULE_SIZE; ++a, ++pos) {
            uint8_t computed_byte = computed[pos - AES128_KEY_SIZE] ^ t[a];
            if (computed_byte != data[pos]) {
                return false;
            }
            computed[pos] = computed_byte;
        }
    }
    return true;
}

// Cheap check for AES-256
bool cheap_aes256_check(const uint8_t* data) {
    uint8_t computed[64];
    memcpy(computed, data, AES256_KEY_SIZE);

    int pos = AES256_KEY_SIZE;
    int round_num = 1;
    constexpr int max_check = 64;

    while (pos < max_check) {
        uint8_t t[4];
        memcpy(t, &computed[pos - 4], 4);

        if (pos % AES256_KEY_SIZE == 0) {
            schedule_core(t, round_num++);
        } else if (pos % AES256_KEY_SIZE == 16) {
            t[0] = SBOX[t[0]];
            t[1] = SBOX[t[1]];
            t[2] = SBOX[t[2]];
            t[3] = SBOX[t[3]];
        }

        for (int a = 0; a < 4 && pos < max_check; ++a, ++pos) {
            uint8_t computed_byte = computed[pos - AES256_KEY_SIZE] ^ t[a];
            if (computed_byte != data[pos]) {
                return false;
            }
            computed[pos] = computed_byte;
        }
    }
    return true;
}

// Full AES-256 validation
bool valid_aes256_schedule(const uint8_t* data) {
    uint8_t computed[AES256_SCHEDULE_SIZE];
    memcpy(computed, data, AES256_KEY_SIZE);

    int pos = AES256_KEY_SIZE;
    int round_num = 1;

    while (pos < AES256_SCHEDULE_SIZE) {
        uint8_t t[4];
        memcpy(t, &computed[pos - 4], 4);

        if (pos % AES256_KEY_SIZE == 0) {
            schedule_core(t, round_num++);
        } else if (pos % AES256_KEY_SIZE == 16) {
            t[0] = SBOX[t[0]];
            t[1] = SBOX[t[1]];
            t[2] = SBOX[t[2]];
            t[3] = SBOX[t[3]];
        }

        for (int a = 0; a < 4 && pos < AES256_SCHEDULE_SIZE; ++a, ++pos) {
            uint8_t computed_byte = computed[pos - AES256_KEY_SIZE] ^ t[a];
            if (computed_byte != data[pos]) {
                return false;
            }
            computed[pos] = computed_byte;
        }
    }
    return true;
}

// Main validation function called from Python
std::vector<AESKey> validate_aes_candidates(
    py::bytes data,
    const std::vector<uint64_t>& positions,
    uint64_t base_offset
) {
    std::vector<AESKey> keys;
    std::string data_str = data;
    const uint8_t* data_ptr = reinterpret_cast<const uint8_t*>(data_str.data());
    size_t data_len = data_str.size();

    for (uint64_t pos : positions) {
        // Try AES-128
        if (pos + AES128_SCHEDULE_SIZE <= data_len) {
            if (cheap_aes128_check(data_ptr + pos)) {
                if (valid_aes128_schedule(data_ptr + pos)) {
                    AESKey key;
                    key.type = "AES-128";
                    key.offset = base_offset + pos;
                    key.key = to_hex(data_ptr + pos, AES128_KEY_SIZE);
                    key.key_bytes = AES128_KEY_SIZE;
                    key.schedule_bytes = AES128_SCHEDULE_SIZE;
                    keys.push_back(key);
                    continue;  // Found AES-128, skip AES-256
                }
            }
        }

        // Try AES-256
        if (pos + AES256_SCHEDULE_SIZE <= data_len) {
            if (cheap_aes256_check(data_ptr + pos)) {
                if (valid_aes256_schedule(data_ptr + pos)) {
                    AESKey key;
                    key.type = "AES-256";
                    key.offset = base_offset + pos;
                    key.key = to_hex(data_ptr + pos, AES256_KEY_SIZE);
                    key.key_bytes = AES256_KEY_SIZE;
                    key.schedule_bytes = AES256_SCHEDULE_SIZE;
                    keys.push_back(key);
                }
            }
        }
    }

    return keys;
}

// Pybind11 module definition
PYBIND11_MODULE(aes_scanner_native, m) {
    m.doc() = "Native C++ AES key scanner for performance";

    py::class_<AESKey>(m, "AESKey")
        .def_readonly("type", &AESKey::type)
        .def_readonly("offset", &AESKey::offset)
        .def_readonly("key", &AESKey::key)
        .def_readonly("key_bytes", &AESKey::key_bytes)
        .def_readonly("schedule_bytes", &AESKey::schedule_bytes);

    m.def("validate_aes_candidates", &validate_aes_candidates,
          "Validate AES key candidates (C++ optimized)",
          py::arg("data"),
          py::arg("positions"),
          py::arg("base_offset") = 0);
}
