#ifndef SENTINEL_ENTROPY_HPP
#define SENTINEL_ENTROPY_HPP

#include <cstddef>
#include <cstdint>
#include <vector>

namespace sentinel {

struct EntropySummary {
    double overall_entropy = 0.0;
    double max_block_entropy = 0.0;
    std::size_t high_entropy_blocks = 0;
    std::size_t total_blocks = 0;
    bool likely_packed_or_encrypted = false;
};

/**
 * Computes Shannon entropy (0.0 to 8.0 bits/byte) for a slice of bytes.
 */
double shannon_entropy(const uint8_t* data, std::size_t length);

/**
 * Computes overall entropy and fixed-block entropy profile for a file buffer.
 */
EntropySummary analyze_entropy(const std::vector<uint8_t>& data, std::size_t block_size = 4096U);

} // namespace sentinel

#endif // SENTINEL_ENTROPY_HPP
