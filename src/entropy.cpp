#include "sentinel/entropy.hpp"

#include <algorithm>
#include <array>
#include <cmath>

namespace sentinel {

double shannon_entropy(const uint8_t* data, std::size_t length) {
    if (data == nullptr || length == 0U) {
        return 0.0;
    }

    std::array<std::size_t, 256> counts;
    counts.fill(0U);
    for (std::size_t i = 0; i < length; ++i) {
        ++counts[data[i]];
    }

    double entropy = 0.0;
    const double total = static_cast<double>(length);
    for (std::size_t count : counts) {
        if (count == 0U) {
            continue;
        }
        const double p = static_cast<double>(count) / total;
        entropy -= p * std::log2(p);
    }
    return entropy;
}

EntropySummary analyze_entropy(const std::vector<uint8_t>& data, std::size_t block_size) {
    EntropySummary summary;
    if (data.empty()) {
        return summary;
    }
    if (block_size == 0U) {
        block_size = 4096U;
    }

    summary.overall_entropy = shannon_entropy(data.data(), data.size());

    for (std::size_t offset = 0; offset < data.size(); offset += block_size) {
        const std::size_t chunk_len = std::min(block_size, data.size() - offset);
        const double block_ent = shannon_entropy(data.data() + offset, chunk_len);
        ++summary.total_blocks;
        if (block_ent > summary.max_block_entropy) {
            summary.max_block_entropy = block_ent;
        }
        if (chunk_len >= 256U && block_ent >= 7.2) {
            ++summary.high_entropy_blocks;
        }
    }

    summary.likely_packed_or_encrypted = (summary.overall_entropy >= 7.0) ||
                                         (summary.high_entropy_blocks > 0U && summary.max_block_entropy >= 7.5);
    return summary;
}

} // namespace sentinel
