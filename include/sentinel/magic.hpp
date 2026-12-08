#ifndef SENTINEL_MAGIC_HPP
#define SENTINEL_MAGIC_HPP

#include <cstdint>
#include <string>
#include <vector>

namespace sentinel {

struct FileSignatureInfo {
    std::string detected_type;
    std::string category;
    std::string file_extension;
    bool extension_mismatch = false;
};

/**
 * Identifies file format from leading magic bytes and checks for extension spoofing.
 */
FileSignatureInfo identify_file_signature(const std::string& file_path, const std::vector<uint8_t>& data);

} // namespace sentinel

#endif // SENTINEL_MAGIC_HPP
