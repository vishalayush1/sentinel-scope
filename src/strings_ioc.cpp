#include "sentinel/strings_ioc.hpp"

#include <algorithm>
#include <cctype>
#include <set>

namespace sentinel {
namespace {

bool is_printable_ascii(uint8_t b) {
    return b >= 0x20U && b <= 0x7eU;
}

std::string to_lower_ascii(std::string s) {
    for (char& ch : s) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return s;
}

void extract_urls(const std::string& text, std::set<std::string>& out) {
    const std::string lower = to_lower_ascii(text);
    const char* schemes[] = {"http://", "https://", "ftp://"};
    for (const char* scheme : schemes) {
        std::size_t pos = lower.find(scheme);
        while (pos != std::string::npos) {
            std::size_t end = pos;
            while (end < text.size()) {
                const char c = text[end];
                if (c == ' ' || c == '"' || c == '\'' || c == '<' || c == '>' ||
                    c == ')' || c == ']' || c == '\r' || c == '\n' || c == '\t') {
                    break;
                }
                ++end;
            }
            if (end > pos + std::char_traits<char>::length(scheme) + 2U) {
                out.insert(text.substr(pos, end - pos));
            }
            pos = lower.find(scheme, end);
        }
    }
}

bool is_valid_ipv4_token(const std::string& token) {
    int parts = 0;
    std::size_t i = 0;
    while (i < token.size()) {
        if (!std::isdigit(static_cast<unsigned char>(token[i]))) {
            return false;
        }
        int val = 0;
        std::size_t digits = 0;
        while (i < token.size() && std::isdigit(static_cast<unsigned char>(token[i]))) {
            val = val * 10 + (token[i] - '0');
            ++digits;
            ++i;
            if (digits > 3U || val > 255) {
                return false;
            }
        }
        ++parts;
        if (i < token.size()) {
            if (token[i] != '.') {
                return false;
            }
            ++i;
            if (i == token.size()) {
                return false;
            }
        }
    }
    return parts == 4;
}

void extract_ipv4(const std::string& text, std::set<std::string>& out) {
    std::size_t i = 0;
    while (i < text.size()) {
        if (!std::isdigit(static_cast<unsigned char>(text[i]))) {
            ++i;
            continue;
        }
        std::size_t start = i;
        while (i < text.size() &&
               (std::isdigit(static_cast<unsigned char>(text[i])) || text[i] == '.')) {
            ++i;
        }
        const std::string candidate = text.substr(start, i - start);
        if (is_valid_ipv4_token(candidate) && candidate != "0.0.0.0" && candidate != "127.0.0.1") {
            out.insert(candidate);
        }
    }
}

bool contains_any_keyword(const std::string& lower, const std::vector<std::string>& keywords) {
    for (const std::string& kw : keywords) {
        if (lower.find(kw) != std::string::npos) {
            return true;
        }
    }
    return false;
}

} // namespace

IocFindings extract_strings_and_iocs(const std::vector<uint8_t>& data,
                                     std::size_t min_length,
                                     std::size_t max_stored_strings) {
    IocFindings findings;
    if (min_length < 3U) {
        min_length = 3U;
    }

    std::vector<std::string> all_strings;
    std::set<std::string> seen;

    auto push_candidate = [&](const std::string& s) {
        if (s.size() >= min_length && seen.insert(s).second) {
            all_strings.push_back(s);
        }
    };

    // Pass 1: ASCII strings
    std::string current;
    for (uint8_t b : data) {
        if (is_printable_ascii(b)) {
            current.push_back(static_cast<char>(b));
        } else {
            if (current.size() >= min_length) {
                push_candidate(current);
            }
            current.clear();
        }
    }
    if (current.size() >= min_length) {
        push_candidate(current);
    }

    // Pass 2: UTF-16LE strings
    for (std::size_t start_parity = 0U; start_parity < 2U; ++start_parity) {
        std::string utf16_str;
        for (std::size_t i = start_parity; i + 1U < data.size(); i += 2U) {
            if (is_printable_ascii(data[i]) && data[i + 1U] == 0x00U) {
                utf16_str.push_back(static_cast<char>(data[i]));
            } else {
                if (utf16_str.size() >= min_length) {
                    push_candidate(utf16_str);
                }
                utf16_str.clear();
            }
        }
        if (utf16_str.size() >= min_length) {
            push_candidate(utf16_str);
        }
    }

    findings.total_strings_found = all_strings.size();
    const std::size_t store_count = std::min(all_strings.size(), max_stored_strings);
    findings.extracted_strings.assign(all_strings.begin(), all_strings.begin() + store_count);

    static const std::vector<std::string> kRegistryIndicators = {
        "currentversion\\run", "currentversion\\runonce", "software\\microsoft\\windows\\currentversion",
        "system\\currentcontrolset\\services", "winlogon\\shell", "hkey_local_machine",
        "hkey_current_user", "hkcu\\", "hklm\\"
    };

    static const std::vector<std::string> kCommandIndicators = {
        "powershell", "-encodedcommand", " -enc ", "cmd.exe", "certutil",
        "bitsadmin", "mshta", "wscript", "cscript", "regsvr32",
        "rundll32", "vssadmin", "bcdedit", "wbadmin", "schtasks",
        "chmod +x", "/bin/sh", "/bin/bash", "curl ", "wget "
    };

    std::set<std::string> url_set;
    std::set<std::string> ip_set;
    std::set<std::string> reg_set;
    std::set<std::string> cmd_set;

    for (const std::string& s : all_strings) {
        extract_urls(s, url_set);
        extract_ipv4(s, ip_set);
        const std::string lower = to_lower_ascii(s);
        if (contains_any_keyword(lower, kRegistryIndicators)) {
            reg_set.insert(s);
        }
        if (contains_any_keyword(lower, kCommandIndicators)) {
            cmd_set.insert(s);
        }
    }

    findings.urls.assign(url_set.begin(), url_set.end());
    findings.ipv4_addresses.assign(ip_set.begin(), ip_set.end());
    findings.registry_keys.assign(reg_set.begin(), reg_set.end());
    findings.suspicious_commands.assign(cmd_set.begin(), cmd_set.end());

    return findings;
}

} // namespace sentinel
