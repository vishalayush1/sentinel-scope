#include "sentinel/entropy.hpp"
#include "sentinel/hash.hpp"
#include "sentinel/magic.hpp"
#include "sentinel/pe_parser.hpp"
#include "sentinel/report.hpp"
#include "sentinel/strings_ioc.hpp"

#include <cassert>
#include <cmath>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

namespace {

std::vector<uint8_t> to_bytes(const std::string& s) {
    return std::vector<uint8_t>(s.begin(), s.end());
}

void write_le16(std::vector<uint8_t>& buf, std::size_t off, uint16_t v) {
    buf[off] = static_cast<uint8_t>(v & 0xffU);
    buf[off + 1U] = static_cast<uint8_t>((v >> 8U) & 0xffU);
}

void write_le32(std::vector<uint8_t>& buf, std::size_t off, uint32_t v) {
    buf[off] = static_cast<uint8_t>(v & 0xffU);
    buf[off + 1U] = static_cast<uint8_t>((v >> 8U) & 0xffU);
    buf[off + 2U] = static_cast<uint8_t>((v >> 16U) & 0xffU);
    buf[off + 3U] = static_cast<uint8_t>((v >> 24U) & 0xffU);
}

void test_hashes() {
    // Standard RFC 1321 MD5 & NIST SHA-256 test vectors
    assert(sentinel::compute_md5(to_bytes("")) == "d41d8cd98f00b204e9800998ecf8427e");
    assert(sentinel::compute_md5(to_bytes("abc")) == "900150983cd24fb0d6963f7d28e17f72");

    assert(sentinel::compute_sha256(to_bytes("")) ==
           "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    assert(sentinel::compute_sha256(to_bytes("abc")) ==
           "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

void test_entropy() {
    std::vector<uint8_t> zeros(1024U, 0U);
    const sentinel::EntropySummary z_ent = sentinel::analyze_entropy(zeros);
    assert(std::fabs(z_ent.overall_entropy) < 1e-6);
    assert(!z_ent.likely_packed_or_encrypted);

    std::vector<uint8_t> uniform(256U);
    for (std::size_t i = 0; i < 256U; ++i) {
        uniform[i] = static_cast<uint8_t>(i);
    }
    const sentinel::EntropySummary u_ent = sentinel::analyze_entropy(uniform);
    assert(std::fabs(u_ent.overall_entropy - 8.0) < 1e-6);
}

void test_magic_detection() {
    std::vector<uint8_t> mz_data = {0x4dU, 0x5aU, 0x90U, 0x00U};
    const sentinel::FileSignatureInfo ok_sig = sentinel::identify_file_signature("sample.exe", mz_data);
    assert(ok_sig.category == "executable");
    assert(!ok_sig.extension_mismatch);

    const sentinel::FileSignatureInfo spoof_sig = sentinel::identify_file_signature("invoice.pdf", mz_data);
    assert(spoof_sig.extension_mismatch);
}

void test_synthetic_pe() {
    std::vector<uint8_t> pe(512U, 0U);
    pe[0] = 'M';
    pe[1] = 'Z';
    write_le32(pe, 0x3cU, 0x80U);
    pe[0x80U] = 'P';
    pe[0x81U] = 'E';

    const std::size_t coff = 0x84U;
    write_le16(pe, coff, 0x8664U);       // AMD64
    write_le16(pe, coff + 2U, 1U);       // 1 section
    write_le16(pe, coff + 16U, 112U);    // OptionalHeader size
    write_le16(pe, coff + 18U, 0x0022U); // Characteristics

    const std::size_t opt = coff + 20U;
    write_le16(pe, opt, 0x20bU);         // PE32+
    write_le32(pe, opt + 16U, 0x1000U);  // EntryPoint RVA
    write_le16(pe, opt + 68U, 3U);       // Console subsystem
    write_le16(pe, opt + 70U, 0x0140U);  // ASLR + DEP

    const std::size_t sec = opt + 112U;
    const std::string sec_name = ".text";
    for (std::size_t i = 0; i < sec_name.size(); ++i) {
        pe[sec + i] = static_cast<uint8_t>(sec_name[i]);
    }
    write_le32(pe, sec + 8U, 0x100U);
    write_le32(pe, sec + 12U, 0x1000U);
    write_le32(pe, sec + 16U, 0x40U);
    write_le32(pe, sec + 20U, 0x1b0U);
    write_le32(pe, sec + 36U, 0xe0000020U); // RWX

    const sentinel::PeAnalysis parsed = sentinel::parse_pe_file(pe);
    assert(parsed.is_pe);
    assert(parsed.valid);
    assert(parsed.is_64bit);
    assert(parsed.has_aslr);
    assert(parsed.has_dep);
    assert(parsed.has_rwx_section);
    assert(parsed.sections.size() == 1U);
    assert(parsed.sections[0].name == ".text");
}

void test_strings_and_iocs() {
    const std::string payload = "cmd.exe /c powershell -enc AAA https://example.org/payload 192.168.10.50 HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    const sentinel::IocFindings iocs = sentinel::extract_strings_and_iocs(to_bytes(payload));
    assert(!iocs.urls.empty());
    assert(!iocs.ipv4_addresses.empty());
    assert(!iocs.registry_keys.empty());
    assert(!iocs.suspicious_commands.empty());

    const sentinel::AnalysisReport rep = sentinel::analyze_buffer("dropper.jpg", to_bytes(payload));
    assert(rep.risk_score > 0);
    const std::string json = sentinel::format_report_json(rep);
    assert(json.find("\"sha256\"") != std::string::npos);
}

} // namespace

int main() {
    test_hashes();
    test_entropy();
    test_magic_detection();
    test_synthetic_pe();
    test_strings_and_iocs();
    std::cout << "All SentinelScope unit tests passed.\n";
    return 0;
}
