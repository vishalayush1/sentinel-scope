#include "sentinel/magic.hpp"

#include <algorithm>
#include <cctype>
#include <cstddef>

namespace sentinel {
namespace {

bool starts_with(const std::vector<uint8_t>& data, const std::vector<uint8_t>& prefix) {
    if (data.size() < prefix.size()) {
        return false;
    }
    return std::equal(prefix.begin(), prefix.end(), data.begin());
}

std::string to_lower_ascii(std::string value) {
    for (char& ch : value) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return value;
}

std::string extract_extension(const std::string& path) {
    const std::size_t slash = path.find_last_of("/\\");
    const std::size_t dot = path.find_last_of('.');
    if (dot == std::string::npos || (slash != std::string::npos && dot < slash)) {
        return "";
    }
    return to_lower_ascii(path.substr(dot));
}

bool is_mostly_printable_text(const std::vector<uint8_t>& data) {
    if (data.empty()) {
        return false;
    }
    const std::size_t sample_len = std::min<std::size_t>(data.size(), 512U);
    std::size_t printable = 0U;
    for (std::size_t i = 0; i < sample_len; ++i) {
        const uint8_t b = data[i];
        if ((b >= 0x20U && b <= 0x7eU) || b == '\n' || b == '\r' || b == '\t') {
            ++printable;
        }
    }
    return (printable * 100U / sample_len) >= 90U;
}

bool extension_matches_list(const std::string& ext, const std::vector<std::string>& allowed) {
    if (ext.empty()) {
        return true;
    }
    return std::find(allowed.begin(), allowed.end(), ext) != allowed.end();
}

} // namespace

FileSignatureInfo identify_file_signature(const std::string& file_path, const std::vector<uint8_t>& data) {
    FileSignatureInfo info;
    info.file_extension = extract_extension(file_path);

    if (starts_with(data, {0x4dU, 0x5aU})) {
        info.detected_type = "Windows PE (MZ)";
        info.category = "executable";
        info.extension_mismatch = !extension_matches_list(
            info.file_extension, {".exe", ".dll", ".sys", ".ocx", ".scr", ".cpl", ".drv", ".efi", ".bin"});
    } else if (starts_with(data, {0x7fU, 0x45U, 0x4cU, 0x46U})) {
        info.detected_type = "ELF Binary";
        info.category = "executable";
        info.extension_mismatch = !extension_matches_list(
            info.file_extension, {".elf", ".so", ".o", ".bin", ".out"});
    } else if (starts_with(data, {0xfeU, 0xedU, 0xfaU, 0xceU}) ||
               starts_with(data, {0xfeU, 0xedU, 0xfaU, 0xcfU}) ||
               starts_with(data, {0xcaU, 0xfeU, 0xbaU, 0xbeU})) {
        info.detected_type = "Mach-O / Java Class Binary";
        info.category = "executable";
        info.extension_mismatch = !extension_matches_list(
            info.file_extension, {".macho", ".dylib", ".class", ".bin", ".out"});
    } else if (starts_with(data, {0x25U, 0x50U, 0x44U, 0x46U, 0x2dU})) {
        info.detected_type = "PDF Document";
        info.category = "document";
        info.extension_mismatch = !extension_matches_list(info.file_extension, {".pdf"});
    } else if (starts_with(data, {0x50U, 0x4bU, 0x03U, 0x04U})) {
        info.detected_type = "ZIP / Office OpenXML Archive";
        info.category = "archive";
        info.extension_mismatch = !extension_matches_list(
            info.file_extension, {".zip", ".jar", ".apk", ".docx", ".xlsx", ".pptx", ".odt"});
    } else if (starts_with(data, {0x52U, 0x61U, 0x72U, 0x21U, 0x1aU, 0x07U})) {
        info.detected_type = "RAR Archive";
        info.category = "archive";
        info.extension_mismatch = !extension_matches_list(info.file_extension, {".rar"});
    } else if (starts_with(data, {0x37U, 0x7aU, 0xbcU, 0xafU, 0x27U, 0x1cU})) {
        info.detected_type = "7-Zip Archive";
        info.category = "archive";
        info.extension_mismatch = !extension_matches_list(info.file_extension, {".7z"});
    } else if (starts_with(data, {0x1fU, 0x8bU})) {
        info.detected_type = "GZIP Compressed Stream";
        info.category = "archive";
        info.extension_mismatch = !extension_matches_list(info.file_extension, {".gz", ".tgz"});
    } else if (starts_with(data, {0x89U, 0x50U, 0x4eU, 0x47U, 0x0dU, 0x0aU, 0x1aU, 0x0aU})) {
        info.detected_type = "PNG Image";
        info.category = "image";
        info.extension_mismatch = !extension_matches_list(info.file_extension, {".png"});
    } else if (starts_with(data, {0xffU, 0xd8U, 0xffU})) {
        info.detected_type = "JPEG Image";
        info.category = "image";
        info.extension_mismatch = !extension_matches_list(info.file_extension, {".jpg", ".jpeg"});
    } else if (starts_with(data, {0x23U, 0x21U})) {
        info.detected_type = "Script with Shebang (#!)";
        info.category = "script";
    } else if (is_mostly_printable_text(data)) {
        info.detected_type = "Plain Text / Script";
        info.category = "text";
    } else {
        info.detected_type = "Unknown Binary Data";
        info.category = "unknown";
    }

    return info;
}

} // namespace sentinel
