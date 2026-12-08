#ifndef SENTINEL_REPORT_HPP
#define SENTINEL_REPORT_HPP

#include "sentinel/entropy.hpp"
#include "sentinel/magic.hpp"
#include "sentinel/pe_parser.hpp"
#include "sentinel/strings_ioc.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace sentinel {

struct RiskFactor {
    std::string rule_id;
    std::string severity; // INFO, LOW, MEDIUM, HIGH
    int points = 0;
    std::string description;
};

struct AnalysisReport {
    std::string file_path;
    uint64_t file_size = 0;
    std::string md5;
    std::string sha256;
    FileSignatureInfo signature;
    EntropySummary entropy;
    PeAnalysis pe;
    IocFindings iocs;
    int risk_score = 0; // 0 to 100
    std::string verdict; // LOW, MEDIUM, HIGH, CRITICAL
    std::vector<RiskFactor> risk_factors;
};

struct AnalyzeOptions {
    std::size_t min_string_length = 5U;
    std::size_t max_stored_strings = 200U;
    bool include_strings = false;
};

/**
 * Runs the full static analysis pipeline over a byte buffer.
 */
AnalysisReport analyze_buffer(const std::string& file_path,
                              const std::vector<uint8_t>& data,
                              const AnalyzeOptions& options = AnalyzeOptions());

/**
 * Renders the analysis report in human-readable text format.
 */
std::string format_report_text(const AnalysisReport& report, bool include_strings = false);

/**
 * Renders the analysis report as valid JSON.
 */
std::string format_report_json(const AnalysisReport& report, bool include_strings = false);

/**
 * Renders the analysis report as Markdown.
 */
std::string format_report_markdown(const AnalysisReport& report, bool include_strings = false);

} // namespace sentinel

#endif // SENTINEL_REPORT_HPP
