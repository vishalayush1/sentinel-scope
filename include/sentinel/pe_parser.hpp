#ifndef SENTINEL_PE_PARSER_HPP
#define SENTINEL_PE_PARSER_HPP

#include <cstdint>
#include <string>
#include <vector>

namespace sentinel {

struct PeSectionInfo {
    std::string name;
    uint32_t virtual_size = 0;
    uint32_t virtual_address = 0;
    uint32_t raw_size = 0;
    uint32_t raw_offset = 0;
    uint32_t characteristics = 0;
    double entropy = 0.0;
    bool executable = false;
    bool writable = false;
    bool readable = false;
    bool suspicious_name = false;
};

struct PeImportEntry {
    std::string dll_name;
    std::vector<std::string> functions;
};

struct PeAnalysis {
    bool is_pe = false;
    bool valid = false;
    bool is_64bit = false;
    bool is_dll = false;
    bool has_aslr = false;
    bool has_dep = false;
    bool has_cfg = false;
    bool has_rwx_section = false;
    bool has_overlay = false;
    uint64_t overlay_size = 0;
    uint16_t machine = 0;
    uint32_t timestamp = 0;
    uint32_t entry_point_rva = 0;
    uint64_t image_base = 0;
    uint16_t subsystem = 0;
    std::string machine_name;
    std::string subsystem_name;
    std::vector<PeSectionInfo> sections;
    std::vector<PeImportEntry> imports;
    std::vector<std::string> suspicious_apis;
    std::vector<std::string> warnings;
};

/**
 * Safely parses PE32 / PE32+ headers, sections, and import tables from raw bytes.
 */
PeAnalysis parse_pe_file(const std::vector<uint8_t>& data);

} // namespace sentinel

#endif // SENTINEL_PE_PARSER_HPP
