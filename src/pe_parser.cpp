#include "sentinel/pe_parser.hpp"
#include "sentinel/entropy.hpp"

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <set>

namespace sentinel {
namespace {

bool read_u16(const std::vector<uint8_t>& data, std::size_t offset, uint16_t& out) {
    if (offset > data.size() || data.size() - offset < 2U) {
        return false;
    }
    out = static_cast<uint16_t>(data[offset]) |
          (static_cast<uint16_t>(data[offset + 1U]) << 8U);
    return true;
}

bool read_u32(const std::vector<uint8_t>& data, std::size_t offset, uint32_t& out) {
    if (offset > data.size() || data.size() - offset < 4U) {
        return false;
    }
    out = static_cast<uint32_t>(data[offset]) |
          (static_cast<uint32_t>(data[offset + 1U]) << 8U) |
          (static_cast<uint32_t>(data[offset + 2U]) << 16U) |
          (static_cast<uint32_t>(data[offset + 3U]) << 24U);
    return true;
}

bool read_u64(const std::vector<uint8_t>& data, std::size_t offset, uint64_t& out) {
    uint32_t lo = 0;
    uint32_t hi = 0;
    if (!read_u32(data, offset, lo) || !read_u32(data, offset + 4U, hi)) {
        return false;
    }
    out = static_cast<uint64_t>(lo) | (static_cast<uint64_t>(hi) << 32U);
    return true;
}

std::string read_c_string(const std::vector<uint8_t>& data, std::size_t offset, std::size_t max_len) {
    if (offset >= data.size()) {
        return "";
    }
    std::string out;
    const std::size_t limit = std::min(data.size() - offset, max_len);
    for (std::size_t i = 0; i < limit; ++i) {
        const uint8_t b = data[offset + i];
        if (b == 0U) {
            break;
        }
        if (b >= 0x20U && b <= 0x7eU) {
            out.push_back(static_cast<char>(b));
        }
    }
    return out;
}

std::string to_lower_ascii(std::string s) {
    for (char& ch : s) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return s;
}

std::string machine_to_string(uint16_t machine) {
    switch (machine) {
        case 0x014cU: return "x86 (IMAGE_FILE_MACHINE_I386)";
        case 0x8664U: return "x64 (IMAGE_FILE_MACHINE_AMD64)";
        case 0x01c0U: return "ARM";
        case 0x01c4U: return "ARMv7 Thumb-2";
        case 0xaa64U: return "ARM64";
        default: return "Unknown";
    }
}

std::string subsystem_to_string(uint16_t subsystem) {
    switch (subsystem) {
        case 1U: return "Native";
        case 2U: return "Windows GUI";
        case 3U: return "Windows Console";
        case 9U: return "Windows CE GUI";
        case 10U: return "EFI Application";
        case 11U: return "EFI Boot Service Driver";
        case 12U: return "EFI Runtime Driver";
        default: return "Unknown";
    }
}

bool is_standard_section_name(const std::string& name) {
    static const char* kStandard[] = {
        ".text", ".rdata", ".data", ".pdata", ".xdata", ".rsrc", ".reloc",
        ".idata", ".edata", ".tls", ".bss", ".CRT", ".debug", ".gfids"
    };
    for (const char* std_name : kStandard) {
        if (name == std_name) {
            return true;
        }
    }
    return false;
}

bool is_suspicious_api_name(const std::string& func) {
    static const char* kWatchedApis[] = {
        "virtualalloc", "virtualallocex", "virtualprotect", "virtualprotectex",
        "writeprocessmemory", "readprocessmemory", "createremotethread",
        "createremotethreadex", "ntunmapviewofsection", "zwunmapviewofsection",
        "queueuserapc", "setthreadcontext", "resumeThread", "openprocess",
        "winexec", "shellexecute", "shellexecutea", "shellexecutew",
        "createprocessa", "createprocessw", "urldownloadtofile",
        "internetopen", "internetopenurl", "httpopenrequest", "httpsendrequest",
        "wsastartup", "connect", "send", "recv",
        "regsetvalueex", "regcreatekeyex", "createservice", "startservice",
        "cryptencrypt", "cryptdecrypt", "bcryptencrypt",
        "isdebuggerpresent", "checkremotedebuggerpresent", "gettickcount",
        "setwindowshookex", "getasynckeystate"
    };
    const std::string lower = to_lower_ascii(func);
    for (const char* api : kWatchedApis) {
        if (lower.find(to_lower_ascii(api)) != std::string::npos) {
            return true;
        }
    }
    return false;
}

bool rva_to_offset(uint32_t rva, const std::vector<PeSectionInfo>& sections, uint32_t& out_offset) {
    for (const PeSectionInfo& sec : sections) {
        const uint32_t span = std::max(sec.virtual_size, sec.raw_size);
        if (rva >= sec.virtual_address &&
            static_cast<uint64_t>(rva) < static_cast<uint64_t>(sec.virtual_address) + span) {
            const uint32_t delta = rva - sec.virtual_address;
            if (delta < sec.raw_size) {
                out_offset = sec.raw_offset + delta;
                return true;
            }
        }
    }
    return false;
}

} // namespace

PeAnalysis parse_pe_file(const std::vector<uint8_t>& data) {
    PeAnalysis result;
    if (data.size() < 64U || data[0] != 0x4dU || data[1] != 0x5aU) {
        return result;
    }

    result.is_pe = true;
    uint32_t pe_offset = 0;
    if (!read_u32(data, 0x3cU, pe_offset) ||
        static_cast<std::size_t>(pe_offset) + 24U > data.size()) {
        result.warnings.push_back("Invalid e_lfanew offset outside file bounds");
        return result;
    }

    if (data[pe_offset] != 'P' || data[pe_offset + 1U] != 'E' ||
        data[pe_offset + 2U] != 0U || data[pe_offset + 3U] != 0U) {
        result.warnings.push_back("Missing PE\\0\\0 signature at e_lfanew");
        return result;
    }

    const std::size_t coff_offset = static_cast<std::size_t>(pe_offset) + 4U;
    uint16_t num_sections = 0;
    uint16_t opt_header_size = 0;
    uint16_t characteristics = 0;

    if (!read_u16(data, coff_offset, result.machine) ||
        !read_u16(data, coff_offset + 2U, num_sections) ||
        !read_u32(data, coff_offset + 4U, result.timestamp) ||
        !read_u16(data, coff_offset + 16U, opt_header_size) ||
        !read_u16(data, coff_offset + 18U, characteristics)) {
        result.warnings.push_back("Truncated COFF file header");
        return result;
    }

    result.machine_name = machine_to_string(result.machine);
    result.is_dll = (characteristics & 0x2000U) != 0U;

    const std::size_t opt_offset = coff_offset + 20U;
    if (opt_offset + opt_header_size > data.size() || opt_header_size < 24U) {
        result.warnings.push_back("Optional header extends past end of file");
        return result;
    }

    uint16_t magic = 0;
    if (!read_u16(data, opt_offset, magic)) {
        return result;
    }
    if (magic == 0x20bU) {
        result.is_64bit = true;
    } else if (magic == 0x10bU) {
        result.is_64bit = false;
    } else {
        result.warnings.push_back("Unsupported PE optional header magic");
        return result;
    }

    read_u32(data, opt_offset + 16U, result.entry_point_rva);

    uint16_t dll_chars = 0;
    uint32_t num_rva_and_sizes = 0;
    std::size_t data_dir_offset = 0;

    if (result.is_64bit) {
        if (opt_header_size < 112U) {
            result.warnings.push_back("Truncated PE32+ optional header");
            return result;
        }
        read_u64(data, opt_offset + 24U, result.image_base);
        read_u16(data, opt_offset + 68U, result.subsystem);
        read_u16(data, opt_offset + 70U, dll_chars);
        read_u32(data, opt_offset + 108U, num_rva_and_sizes);
        data_dir_offset = opt_offset + 112U;
    } else {
        if (opt_header_size < 96U) {
            result.warnings.push_back("Truncated PE32 optional header");
            return result;
        }
        uint32_t base32 = 0;
        read_u32(data, opt_offset + 28U, base32);
        result.image_base = base32;
        read_u16(data, opt_offset + 68U, result.subsystem);
        read_u16(data, opt_offset + 70U, dll_chars);
        read_u32(data, opt_offset + 92U, num_rva_and_sizes);
        data_dir_offset = opt_offset + 96U;
    }

    result.subsystem_name = subsystem_to_string(result.subsystem);
    result.has_aslr = (dll_chars & 0x0040U) != 0U;
    result.has_dep = (dll_chars & 0x0100U) != 0U;
    result.has_cfg = (dll_chars & 0x4000U) != 0U;

    if (!result.has_aslr) {
        result.warnings.push_back("DYNAMIC_BASE (ASLR) is disabled");
    }
    if (!result.has_dep) {
        result.warnings.push_back("NX_COMPAT (DEP) is disabled");
    }

    const std::size_t section_table_offset = opt_offset + opt_header_size;
    const std::size_t capped_sections = std::min<std::size_t>(num_sections, 96U);
    std::size_t max_section_end = section_table_offset;

    for (std::size_t i = 0; i < capped_sections; ++i) {
        const std::size_t sec_off = section_table_offset + i * 40U;
        if (sec_off + 40U > data.size()) {
            result.warnings.push_back("Section table truncated before declared section count");
            break;
        }

        PeSectionInfo sec;
        sec.name = read_c_string(data, sec_off, 8U);
        read_u32(data, sec_off + 8U, sec.virtual_size);
        read_u32(data, sec_off + 12U, sec.virtual_address);
        read_u32(data, sec_off + 16U, sec.raw_size);
        read_u32(data, sec_off + 20U, sec.raw_offset);
        read_u32(data, sec_off + 36U, sec.characteristics);

        sec.executable = (sec.characteristics & 0x20000000U) != 0U;
        sec.readable = (sec.characteristics & 0x40000000U) != 0U;
        sec.writable = (sec.characteristics & 0x80000000U) != 0U;
        sec.suspicious_name = !sec.name.empty() && !is_standard_section_name(sec.name);

        if (sec.executable && sec.writable) {
            result.has_rwx_section = true;
            result.warnings.push_back("Section '" + sec.name + "' is both writable and executable (RWX)");
        }
        if (sec.raw_size == 0U && sec.virtual_size > 0U && sec.executable) {
            result.warnings.push_back("Executable section '" + sec.name + "' has zero raw size (possible unpacker stub)");
        }

        if (sec.raw_offset < data.size() && sec.raw_size > 0U) {
            const std::size_t avail = std::min<std::size_t>(sec.raw_size, data.size() - sec.raw_offset);
            sec.entropy = shannon_entropy(data.data() + sec.raw_offset, avail);
            max_section_end = std::max(max_section_end, static_cast<std::size_t>(sec.raw_offset) + avail);
            if (sec.entropy >= 7.2) {
                result.warnings.push_back("High entropy (" + std::to_string(sec.entropy).substr(0, 4) +
                                          ") in section '" + sec.name + "'");
            }
        }

        result.sections.push_back(sec);
    }

    if (max_section_end < data.size()) {
        result.overlay_size = static_cast<uint64_t>(data.size() - max_section_end);
        result.has_overlay = result.overlay_size > 512U;
        if (result.has_overlay) {
            result.warnings.push_back("Trailing overlay data detected (" +
                                      std::to_string(result.overlay_size) + " bytes)");
        }
    }

    // Parse Import Directory (DataDirectory[1]) if present and within bounds
    if (num_rva_and_sizes >= 2U && data_dir_offset + 16U <= opt_offset + opt_header_size) {
        uint32_t import_rva = 0;
        uint32_t import_size = 0;
        read_u32(data, data_dir_offset + 8U, import_rva);
        read_u32(data, data_dir_offset + 12U, import_size);

        uint32_t import_offset = 0;
        if (import_rva != 0U && import_size > 0U &&
            rva_to_offset(import_rva, result.sections, import_offset)) {
            std::set<std::string> watched_found;
            for (std::size_t idx = 0; idx < 128U; ++idx) {
                const std::size_t desc_off = static_cast<std::size_t>(import_offset) + idx * 20U;
                if (desc_off + 20U > data.size()) {
                    break;
                }
                uint32_t orig_first_thunk = 0;
                uint32_t name_rva = 0;
                uint32_t first_thunk = 0;
                read_u32(data, desc_off, orig_first_thunk);
                read_u32(data, desc_off + 12U, name_rva);
                read_u32(data, desc_off + 16U, first_thunk);

                if (orig_first_thunk == 0U && name_rva == 0U && first_thunk == 0U) {
                    break;
                }

                uint32_t name_off = 0;
                if (!rva_to_offset(name_rva, result.sections, name_off)) {
                    continue;
                }

                PeImportEntry entry;
                entry.dll_name = read_c_string(data, name_off, 128U);
                if (entry.dll_name.empty()) {
                    continue;
                }

                const uint32_t thunk_rva = (orig_first_thunk != 0U) ? orig_first_thunk : first_thunk;
                uint32_t thunk_off = 0;
                if (thunk_rva != 0U && rva_to_offset(thunk_rva, result.sections, thunk_off)) {
                    const std::size_t step = result.is_64bit ? 8U : 4U;
                    for (std::size_t t = 0; t < 256U; ++t) {
                        const std::size_t cur = static_cast<std::size_t>(thunk_off) + t * step;
                        if (cur + step > data.size()) {
                            break;
                        }
                        uint64_t val = 0;
                        if (result.is_64bit) {
                            read_u64(data, cur, val);
                            if (val == 0U) {
                                break;
                            }
                            if ((val & (1ULL << 63U)) != 0U) {
                                entry.functions.push_back("Ordinal#" + std::to_string(val & 0xffffULL));
                                continue;
                            }
                        } else {
                            uint32_t v32 = 0;
                            read_u32(data, cur, v32);
                            if (v32 == 0U) {
                                break;
                            }
                            if ((v32 & 0x80000000U) != 0U) {
                                entry.functions.push_back("Ordinal#" + std::to_string(v32 & 0xffffU));
                                continue;
                            }
                            val = v32;
                        }

                        uint32_t hint_name_off = 0;
                        if (rva_to_offset(static_cast<uint32_t>(val & 0x7fffffffULL), result.sections, hint_name_off) &&
                            static_cast<std::size_t>(hint_name_off) + 2U < data.size()) {
                            const std::string fn = read_c_string(data, static_cast<std::size_t>(hint_name_off) + 2U, 128U);
                            if (!fn.empty()) {
                                entry.functions.push_back(fn);
                                if (is_suspicious_api_name(fn)) {
                                    watched_found.insert(fn);
                                }
                            }
                        }
                    }
                }
                result.imports.push_back(entry);
            }
            for (const std::string& api : watched_found) {
                result.suspicious_apis.push_back(api);
            }
        }
    }

    result.valid = true;
    return result;
}

} // namespace sentinel
