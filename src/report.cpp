#include "sentinel/report.hpp"
#include "sentinel/hash.hpp"

#include <algorithm>
#include <iomanip>
#include <sstream>

namespace sentinel {
namespace {

std::string json_escape(const std::string& s) {
    std::ostringstream oss;
    for (unsigned char c : s) {
        switch (c) {
            case '"':  oss << "\\\""; break;
            case '\\': oss << "\\\\"; break;
            case '\b': oss << "\\b"; break;
            case '\f': oss << "\\f"; break;
            case '\n': oss << "\\n"; break;
            case '\r': oss << "\\r"; break;
            case '\t': oss << "\\t"; break;
            default:
                if (c < 0x20U) {
                    oss << "\\u00" << std::hex << std::setw(2) << std::setfill('0')
                        << static_cast<unsigned int>(c) << std::dec;
                } else {
                    oss << static_cast<char>(c);
                }
                break;
        }
    }
    return oss.str();
}

std::string format_double(double v, int precision = 3) {
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(precision) << v;
    return oss.str();
}

void add_factor(AnalysisReport& report,
                const std::string& id,
                const std::string& severity,
                int points,
                const std::string& desc) {
    RiskFactor rf;
    rf.rule_id = id;
    rf.severity = severity;
    rf.points = points;
    rf.description = desc;
    report.risk_factors.push_back(rf);
    report.risk_score += points;
}

void write_json_string_array(std::ostringstream& oss,
                             const std::vector<std::string>& items,
                             int indent) {
    if (items.empty()) {
        oss << "[]";
        return;
    }
    const std::string pad(static_cast<std::size_t>(indent), ' ');
    oss << "[\n";
    for (std::size_t i = 0; i < items.size(); ++i) {
        oss << pad << "  \"" << json_escape(items[i]) << "\"";
        if (i + 1U < items.size()) {
            oss << ",";
        }
        oss << "\n";
    }
    oss << pad << "]";
}

} // namespace

AnalysisReport analyze_buffer(const std::string& file_path,
                              const std::vector<uint8_t>& data,
                              const AnalyzeOptions& options) {
    AnalysisReport report;
    report.file_path = file_path;
    report.file_size = static_cast<uint64_t>(data.size());
    report.md5 = compute_md5(data);
    report.sha256 = compute_sha256(data);
    report.signature = identify_file_signature(file_path, data);
    report.entropy = analyze_entropy(data);
    report.pe = parse_pe_file(data);
    report.iocs = extract_strings_and_iocs(data, options.min_string_length, options.max_stored_strings);

    if (report.signature.extension_mismatch) {
        add_factor(report, "SIG-MISMATCH", "HIGH", 25,
                   "File extension '" + report.signature.file_extension +
                   "' does not match detected magic type '" + report.signature.detected_type + "'");
    }

    if (report.entropy.likely_packed_or_encrypted) {
        add_factor(report, "ENT-PACKED", "MEDIUM", 20,
                   "High Shannon entropy detected (overall=" + format_double(report.entropy.overall_entropy) +
                   ", max_block=" + format_double(report.entropy.max_block_entropy) + ")");
    }

    if (report.pe.is_pe) {
        if (!report.pe.valid) {
            add_factor(report, "PE-MALFORMED", "MEDIUM", 15,
                       "PE header failed strict structural validation");
        } else {
            if (report.pe.has_rwx_section) {
                add_factor(report, "PE-RWX", "HIGH", 20,
                           "Executable contains a section marked both writable and executable (RWX)");
            }
            if (!report.pe.has_aslr || !report.pe.has_dep) {
                add_factor(report, "PE-HARDENING", "LOW", 10,
                           "Binary is missing ASLR and/or DEP mitigation flags");
            }
            if (report.pe.has_overlay) {
                add_factor(report, "PE-OVERLAY", "LOW", 10,
                           "PE file contains trailing overlay data (" +
                           std::to_string(report.pe.overlay_size) + " bytes)");
            }
            if (!report.pe.suspicious_apis.empty()) {
                const int pts = std::min<int>(25, static_cast<int>(report.pe.suspicious_apis.size()) * 5);
                add_factor(report, "PE-APIS", "HIGH", pts,
                           "Imports " + std::to_string(report.pe.suspicious_apis.size()) +
                           " security-sensitive Windows API(s)");
            }
        }
    }

    if (!report.iocs.urls.empty()) {
        add_factor(report, "IOC-URLS", "MEDIUM", 10,
                   "Contains " + std::to_string(report.iocs.urls.size()) + " embedded URL(s)");
    }
    if (!report.iocs.ipv4_addresses.empty()) {
        add_factor(report, "IOC-IPV4", "MEDIUM", 10,
                   "Contains " + std::to_string(report.iocs.ipv4_addresses.size()) + " embedded IPv4 address(es)");
    }
    if (!report.iocs.registry_keys.empty()) {
        add_factor(report, "IOC-REG", "MEDIUM", 10,
                   "References " + std::to_string(report.iocs.registry_keys.size()) + " Windows persistence/registry path(s)");
    }
    if (!report.iocs.suspicious_commands.empty()) {
        add_factor(report, "IOC-CMD", "HIGH", 15,
                   "Contains " + std::to_string(report.iocs.suspicious_commands.size()) + " shell/LOLBin command pattern(s)");
    }

    report.risk_score = std::min(100, report.risk_score);
    if (report.risk_score >= 70) {
        report.verdict = "CRITICAL";
    } else if (report.risk_score >= 45) {
        report.verdict = "HIGH";
    } else if (report.risk_score >= 20) {
        report.verdict = "MEDIUM";
    } else {
        report.verdict = "LOW";
    }

    return report;
}

std::string format_report_text(const AnalysisReport& report, bool include_strings) {
    std::ostringstream oss;
    oss << "====================================================================\n";
    oss << " SentinelScope Static Triage Report\n";
    oss << "====================================================================\n";
    oss << "File Path       : " << report.file_path << "\n";
    oss << "File Size       : " << report.file_size << " bytes\n";
    oss << "Detected Type   : " << report.signature.detected_type
        << " (" << report.signature.category << ")\n";
    oss << "MD5             : " << report.md5 << "\n";
    oss << "SHA-256         : " << report.sha256 << "\n";
    oss << "Overall Entropy : " << format_double(report.entropy.overall_entropy) << " bits/byte\n";
    oss << "Max Block Ent.  : " << format_double(report.entropy.max_block_entropy) << " bits/byte\n";
    oss << "Risk Score      : " << report.risk_score << "/100 [" << report.verdict << "]\n\n";

    oss << "[Heuristic Findings]\n";
    if (report.risk_factors.empty()) {
        oss << "  - None triggered.\n";
    } else {
        for (const RiskFactor& rf : report.risk_factors) {
            oss << "  - [" << rf.severity << "] (" << rf.rule_id << ", +" << rf.points << ") "
                << rf.description << "\n";
        }
    }

    if (report.pe.is_pe) {
        oss << "\n[PE Metadata]\n";
        oss << "  Valid PE      : " << (report.pe.valid ? "Yes" : "No") << "\n";
        if (report.pe.valid) {
            oss << "  Architecture  : " << report.pe.machine_name
                << (report.pe.is_64bit ? " (PE32+)" : " (PE32)") << "\n";
            oss << "  Subsystem     : " << report.pe.subsystem_name << "\n";
            oss << "  Image Base    : 0x" << std::hex << report.pe.image_base << std::dec << "\n";
            oss << "  Entry RVA     : 0x" << std::hex << report.pe.entry_point_rva << std::dec << "\n";
            oss << "  Mitigations   : ASLR=" << (report.pe.has_aslr ? "On" : "Off")
                << ", DEP=" << (report.pe.has_dep ? "On" : "Off")
                << ", CFG=" << (report.pe.has_cfg ? "On" : "Off") << "\n";

            if (!report.pe.sections.empty()) {
                oss << "  Sections (" << report.pe.sections.size() << "):\n";
                for (const PeSectionInfo& sec : report.pe.sections) {
                    oss << "    * " << std::left << std::setw(10) << sec.name << std::right
                        << " VirtSize=0x" << std::hex << sec.virtual_size
                        << " RawSize=0x" << sec.raw_size << std::dec
                        << " Ent=" << format_double(sec.entropy, 2)
                        << " Perms=" << (sec.readable ? "R" : "-")
                        << (sec.writable ? "W" : "-")
                        << (sec.executable ? "X" : "-") << "\n";
                }
            }
            if (!report.pe.suspicious_apis.empty()) {
                oss << "  Watched APIs  : ";
                for (std::size_t i = 0; i < report.pe.suspicious_apis.size(); ++i) {
                    if (i > 0U) {
                        oss << ", ";
                    }
                    oss << report.pe.suspicious_apis[i];
                }
                oss << "\n";
            }
        }
    }

    oss << "\n[IOC Summary]\n";
    oss << "  Total Strings : " << report.iocs.total_strings_found << "\n";
    oss << "  URLs          : " << report.iocs.urls.size() << "\n";
    for (const std::string& u : report.iocs.urls) {
        oss << "    * " << u << "\n";
    }
    oss << "  IPv4s         : " << report.iocs.ipv4_addresses.size() << "\n";
    for (const std::string& ip : report.iocs.ipv4_addresses) {
        oss << "    * " << ip << "\n";
    }
    oss << "  Registry Keys : " << report.iocs.registry_keys.size() << "\n";
    for (const std::string& rk : report.iocs.registry_keys) {
        oss << "    * " << rk << "\n";
    }
    oss << "  Commands      : " << report.iocs.suspicious_commands.size() << "\n";
    for (const std::string& cmd : report.iocs.suspicious_commands) {
        oss << "    * " << cmd << "\n";
    }

    if (include_strings && !report.iocs.extracted_strings.empty()) {
        oss << "\n[Extracted Strings (first " << report.iocs.extracted_strings.size() << ")]\n";
        for (const std::string& s : report.iocs.extracted_strings) {
            oss << "  " << s << "\n";
        }
    }

    return oss.str();
}

std::string format_report_json(const AnalysisReport& report, bool include_strings) {
    std::ostringstream oss;
    oss << "{\n";
    oss << "  \"file_path\": \"" << json_escape(report.file_path) << "\",\n";
    oss << "  \"file_size\": " << report.file_size << ",\n";
    oss << "  \"hashes\": {\n";
    oss << "    \"md5\": \"" << report.md5 << "\",\n";
    oss << "    \"sha256\": \"" << report.sha256 << "\"\n";
    oss << "  },\n";
    oss << "  \"signature\": {\n";
    oss << "    \"detected_type\": \"" << json_escape(report.signature.detected_type) << "\",\n";
    oss << "    \"category\": \"" << json_escape(report.signature.category) << "\",\n";
    oss << "    \"extension\": \"" << json_escape(report.signature.file_extension) << "\",\n";
    oss << "    \"extension_mismatch\": " << (report.signature.extension_mismatch ? "true" : "false") << "\n";
    oss << "  },\n";
    oss << "  \"entropy\": {\n";
    oss << "    \"overall\": " << format_double(report.entropy.overall_entropy, 4) << ",\n";
    oss << "    \"max_block\": " << format_double(report.entropy.max_block_entropy, 4) << ",\n";
    oss << "    \"high_entropy_blocks\": " << report.entropy.high_entropy_blocks << ",\n";
    oss << "    \"total_blocks\": " << report.entropy.total_blocks << ",\n";
    oss << "    \"likely_packed_or_encrypted\": " << (report.entropy.likely_packed_or_encrypted ? "true" : "false") << "\n";
    oss << "  },\n";
    oss << "  \"risk\": {\n";
    oss << "    \"score\": " << report.risk_score << ",\n";
    oss << "    \"verdict\": \"" << report.verdict << "\",\n";
    oss << "    \"factors\": [";
    if (!report.risk_factors.empty()) {
        oss << "\n";
        for (std::size_t i = 0; i < report.risk_factors.size(); ++i) {
            const RiskFactor& rf = report.risk_factors[i];
            oss << "      {\"rule_id\": \"" << json_escape(rf.rule_id)
                << "\", \"severity\": \"" << json_escape(rf.severity)
                << "\", \"points\": " << rf.points
                << ", \"description\": \"" << json_escape(rf.description) << "\"}";
            if (i + 1U < report.risk_factors.size()) {
                oss << ",";
            }
            oss << "\n";
        }
        oss << "    ";
    }
    oss << "]\n";
    oss << "  },\n";
    oss << "  \"pe\": {\n";
    oss << "    \"is_pe\": " << (report.pe.is_pe ? "true" : "false") << ",\n";
    oss << "    \"valid\": " << (report.pe.valid ? "true" : "false") << ",\n";
    oss << "    \"is_64bit\": " << (report.pe.is_64bit ? "true" : "false") << ",\n";
    oss << "    \"machine\": \"" << json_escape(report.pe.machine_name) << "\",\n";
    oss << "    \"subsystem\": \"" << json_escape(report.pe.subsystem_name) << "\",\n";
    oss << "    \"has_aslr\": " << (report.pe.has_aslr ? "true" : "false") << ",\n";
    oss << "    \"has_dep\": " << (report.pe.has_dep ? "true" : "false") << ",\n";
    oss << "    \"has_rwx_section\": " << (report.pe.has_rwx_section ? "true" : "false") << ",\n";
    oss << "    \"suspicious_apis\": ";
    write_json_string_array(oss, report.pe.suspicious_apis, 4);
    oss << "\n  },\n";
    oss << "  \"iocs\": {\n";
    oss << "    \"total_strings_found\": " << report.iocs.total_strings_found << ",\n";
    oss << "    \"urls\": ";
    write_json_string_array(oss, report.iocs.urls, 4);
    oss << ",\n    \"ipv4_addresses\": ";
    write_json_string_array(oss, report.iocs.ipv4_addresses, 4);
    oss << ",\n    \"registry_keys\": ";
    write_json_string_array(oss, report.iocs.registry_keys, 4);
    oss << ",\n    \"suspicious_commands\": ";
    write_json_string_array(oss, report.iocs.suspicious_commands, 4);
    if (include_strings) {
        oss << ",\n    \"extracted_strings\": ";
        write_json_string_array(oss, report.iocs.extracted_strings, 4);
    }
    oss << "\n  }\n";
    oss << "}\n";
    return oss.str();
}

std::string format_report_markdown(const AnalysisReport& report, bool include_strings) {
    std::ostringstream oss;
    oss << "# SentinelScope Triage Report\n\n";
    oss << "- **File:** `" << report.file_path << "`\n";
    oss << "- **Size:** " << report.file_size << " bytes\n";
    oss << "- **Detected Type:** " << report.signature.detected_type << " (`" << report.signature.category << "`)\n";
    oss << "- **MD5:** `" << report.md5 << "`\n";
    oss << "- **SHA-256:** `" << report.sha256 << "`\n";
    oss << "- **Entropy:** " << format_double(report.entropy.overall_entropy)
        << " bits/byte (max block: " << format_double(report.entropy.max_block_entropy) << ")\n";
    oss << "- **Risk Verdict:** **" << report.verdict << "** (" << report.risk_score << "/100)\n\n";

    oss << "## Heuristic Findings\n\n";
    if (report.risk_factors.empty()) {
        oss << "No heuristic flags triggered.\n\n";
    } else {
        oss << "| Rule ID | Severity | Points | Description |\n";
        oss << "| --- | --- | ---: | --- |\n";
        for (const RiskFactor& rf : report.risk_factors) {
            oss << "| `" << rf.rule_id << "` | " << rf.severity << " | +" << rf.points
                << " | " << rf.description << " |\n";
        }
        oss << "\n";
    }

    if (report.pe.is_pe && report.pe.valid) {
        oss << "## PE Section Summary\n\n";
        oss << "| Section | Virtual Size | Raw Size | Entropy | Permissions |\n";
        oss << "| --- | ---: | ---: | ---: | --- |\n";
        for (const PeSectionInfo& sec : report.pe.sections) {
            oss << "| `" << sec.name << "` | " << sec.virtual_size << " | " << sec.raw_size
                << " | " << format_double(sec.entropy, 2) << " | "
                << (sec.readable ? "R" : "-") << (sec.writable ? "W" : "-") << (sec.executable ? "X" : "-") << " |\n";
        }
        oss << "\n";
    }

    if (include_strings && !report.iocs.extracted_strings.empty()) {
        oss << "## Extracted Strings\n\n```text\n";
        for (const std::string& s : report.iocs.extracted_strings) {
            oss << s << "\n";
        }
        oss << "```\n";
    }

    return oss.str();
}

} // namespace sentinel
