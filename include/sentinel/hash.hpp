#ifndef SENTINEL_HASH_HPP
#define SENTINEL_HASH_HPP

#include <cstdint>
#include <string>
#include <vector>

namespace sentinel {

/**
 * Computes the lowercase hexadecimal MD5 digest of the given byte buffer.
 */
std::string compute_md5(const std::vector<uint8_t>& data);

/**
 * Computes the lowercase hexadecimal SHA-256 digest of the given byte buffer.
 */
std::string compute_sha256(const std::vector<uint8_t>& data);

} // namespace sentinel

#endif // SENTINEL_HASH_HPP
