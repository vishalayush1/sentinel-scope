#include "sentinel/hash.hpp"

#include <array>
#include <cstddef>
#include <iomanip>
#include <sstream>

namespace sentinel {
namespace {

inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32U - n));
}

inline uint32_t rotl32(uint32_t x, uint32_t n) {
    return (x << n) | (x >> (32U - n));
}

std::string bytes_to_hex(const uint8_t* bytes, std::size_t len) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (std::size_t i = 0; i < len; ++i) {
        oss << std::setw(2) << static_cast<unsigned int>(bytes[i]);
    }
    return oss.str();
}

} // namespace

std::string compute_sha256(const std::vector<uint8_t>& data) {
    static const uint32_t k[64] = {
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
        0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
        0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
        0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
        0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
        0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
        0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
    };

    uint32_t h[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
    };

    std::vector<uint8_t> padded = data;
    const uint64_t bit_len = static_cast<uint64_t>(data.size()) * 8ULL;
    padded.push_back(0x80U);
    while ((padded.size() % 64U) != 56U) {
        padded.push_back(0x00U);
    }
    for (int i = 7; i >= 0; --i) {
        padded.push_back(static_cast<uint8_t>((bit_len >> (i * 8)) & 0xffU));
    }

    for (std::size_t chunk = 0; chunk < padded.size(); chunk += 64U) {
        uint32_t w[64] = {0};
        for (std::size_t i = 0; i < 16U; ++i) {
            const std::size_t idx = chunk + i * 4U;
            w[i] = (static_cast<uint32_t>(padded[idx]) << 24U) |
                   (static_cast<uint32_t>(padded[idx + 1U]) << 16U) |
                   (static_cast<uint32_t>(padded[idx + 2U]) << 8U) |
                   static_cast<uint32_t>(padded[idx + 3U]);
        }
        for (std::size_t i = 16U; i < 64U; ++i) {
            const uint32_t s0 = rotr32(w[i - 15U], 7U) ^ rotr32(w[i - 15U], 18U) ^ (w[i - 15U] >> 3U);
            const uint32_t s1 = rotr32(w[i - 2U], 17U) ^ rotr32(w[i - 2U], 19U) ^ (w[i - 2U] >> 10U);
            w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
        }

        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];

        for (std::size_t i = 0; i < 64U; ++i) {
            const uint32_t S1 = rotr32(e, 6U) ^ rotr32(e, 11U) ^ rotr32(e, 25U);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t temp1 = hh + S1 + ch + k[i] + w[i];
            const uint32_t S0 = rotr32(a, 2U) ^ rotr32(a, 13U) ^ rotr32(a, 22U);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t temp2 = S0 + maj;

            hh = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    uint8_t digest[32];
    for (std::size_t i = 0; i < 8U; ++i) {
        digest[i * 4U] = static_cast<uint8_t>((h[i] >> 24U) & 0xffU);
        digest[i * 4U + 1U] = static_cast<uint8_t>((h[i] >> 16U) & 0xffU);
        digest[i * 4U + 2U] = static_cast<uint8_t>((h[i] >> 8U) & 0xffU);
        digest[i * 4U + 3U] = static_cast<uint8_t>(h[i] & 0xffU);
    }
    return bytes_to_hex(digest, 32U);
}

std::string compute_md5(const std::vector<uint8_t>& data) {
    static const uint32_t s[64] = {
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
    };

    static const uint32_t k[64] = {
        0xd76aa478U, 0xe8c7b756U, 0x242070dbU, 0xc1bdceeeU,
        0xf57c0fafU, 0x4787c62aU, 0xa8304613U, 0xfd469501U,
        0x698098d8U, 0x8b44f7afU, 0xffff5bb1U, 0x895cd7beU,
        0x6b901122U, 0xfd987193U, 0xa679438eU, 0x49b40821U,
        0xf61e2562U, 0xc040b340U, 0x265e5a51U, 0xe9b6c7aaU,
        0xd62f105dU, 0x02441453U, 0xd8a1e681U, 0xe7d3fbc8U,
        0x21e1cde6U, 0xc33707d6U, 0xf4d50d87U, 0x455a14edU,
        0xa9e3e905U, 0xfcefa3f8U, 0x676f02d9U, 0x8d2a4c8aU,
        0xfffa3942U, 0x8771f681U, 0x6d9d6122U, 0xfde5380cU,
        0xa4beea44U, 0x4bdecfa9U, 0xf6bb4b60U, 0xbebfbc70U,
        0x289b7ec6U, 0xeaa127faU, 0xd4ef3085U, 0x04881d05U,
        0xd9d4d039U, 0xe6db99e5U, 0x1fa27cf8U, 0xc4ac5665U,
        0xf4292244U, 0x432aff97U, 0xab9423a7U, 0xfc93a039U,
        0x655b59c3U, 0x8f0ccc92U, 0xffeff47dU, 0x85845dd1U,
        0x6fa87e4fU, 0xfe2ce6e0U, 0xa3014314U, 0x4e0811a1U,
        0xf7537e82U, 0xbd3af235U, 0x2ad7d2bbU, 0xeb86d391U
    };

    uint32_t a0 = 0x67452301U;
    uint32_t b0 = 0xefcdab89U;
    uint32_t c0 = 0x98badcfeU;
    uint32_t d0 = 0x10325476U;

    std::vector<uint8_t> padded = data;
    const uint64_t bit_len = static_cast<uint64_t>(data.size()) * 8ULL;
    padded.push_back(0x80U);
    while ((padded.size() % 64U) != 56U) {
        padded.push_back(0x00U);
    }
    for (int i = 0; i < 8; ++i) {
        padded.push_back(static_cast<uint8_t>((bit_len >> (i * 8)) & 0xffU));
    }

    for (std::size_t chunk = 0; chunk < padded.size(); chunk += 64U) {
        uint32_t m[16] = {0};
        for (std::size_t i = 0; i < 16U; ++i) {
            const std::size_t idx = chunk + i * 4U;
            m[i] = static_cast<uint32_t>(padded[idx]) |
                   (static_cast<uint32_t>(padded[idx + 1U]) << 8U) |
                   (static_cast<uint32_t>(padded[idx + 2U]) << 16U) |
                   (static_cast<uint32_t>(padded[idx + 3U]) << 24U);
        }

        uint32_t a = a0, b = b0, c = c0, d = d0;
        for (uint32_t i = 0; i < 64U; ++i) {
            uint32_t f = 0;
            uint32_t g = 0;
            if (i < 16U) {
                f = (b & c) | ((~b) & d);
                g = i;
            } else if (i < 32U) {
                f = (d & b) | ((~d) & c);
                g = (5U * i + 1U) % 16U;
            } else if (i < 48U) {
                f = b ^ c ^ d;
                g = (3U * i + 5U) % 16U;
            } else {
                f = c ^ (b | (~d));
                g = (7U * i) % 16U;
            }
            const uint32_t temp = d;
            d = c;
            c = b;
            b = b + rotl32(a + f + k[i] + m[g], s[i]);
            a = temp;
        }

        a0 += a; b0 += b; c0 += c; d0 += d;
    }

    const uint32_t state[4] = {a0, b0, c0, d0};
    uint8_t digest[16];
    for (std::size_t i = 0; i < 4U; ++i) {
        digest[i * 4U] = static_cast<uint8_t>(state[i] & 0xffU);
        digest[i * 4U + 1U] = static_cast<uint8_t>((state[i] >> 8U) & 0xffU);
        digest[i * 4U + 2U] = static_cast<uint8_t>((state[i] >> 16U) & 0xffU);
        digest[i * 4U + 3U] = static_cast<uint8_t>((state[i] >> 24U) & 0xffU);
    }
    return bytes_to_hex(digest, 16U);
}

} // namespace sentinel
