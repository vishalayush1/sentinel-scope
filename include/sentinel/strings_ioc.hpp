#ifndef SENTINEL_STRINGS_IOC_HPP
#define SENTINEL_STRINGS_IOC_HPP

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace sentinel {

struct IocFindings {
    std::vector<std::string> extracted_strings;
    std::vector<std::string> urls;
    std::vector<std::string> ipv4_addresses;
    std::vector<std::string> registry_keys;
    std::vector<std::string> suspicious_commands;
    std::size_t total_strings_found = 0;
};

/**
 * Extracts ASCII and UTF-16LE printable strings and scans them for network,
 * persistence, and execution IOCs.
 */
IocFindings extract_strings_and_iocs(const std::vector<uint8_t>& data,
                                     std::size_t min_length = 5U,
                                     std::size_t max_stored_strings = 200U);

} // namespace sentinel

#endif // SENTINEL_STRINGS_IOC_HPP
