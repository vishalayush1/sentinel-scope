#include "sentinel/report.hpp"

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>

namespace {

void print_usage(const char* prog) {
    std::cout << "SentinelScope v1.0.0 - Static Binary & Malware Triage Analyzer\n\n"
              << "Usage:\n"
              << "  " << prog << " <file_path> [options]\n\n"
              << "Options:\n"
              << "  --format <text|json|md>   Output report format (default: text)\n"
              << "  --output <path>           Write report to a file instead of stdout\n"
              << "  --min-str <n>             Minimum extracted string length (default: 5)\n"
              << "  --max-strings <n>         Max strings stored in report (default: 200)\n"
              << "  --strings                 Include extracted strings list in output\n"
              << "  --version                 Show version information\n"
              << "  --help                    Show this help message\n";
}

bool read_file_bytes(const std::string& path, std::vector<uint8_t>& out, std::string& err) {
    std::ifstream ifs(path, std::ios::binary | std::ios::ate);
    if (!ifs) {
        err = "Failed to open input file: " + path;
        return false;
    }
    const std::ifstream::pos_type size = ifs.tellg();
    if (size < 0) {
        err = "Failed to determine file size: " + path;
        return false;
    }
    out.resize(static_cast<std::size_t>(size));
    ifs.seekg(0, std::ios::beg);
    if (size > 0 && !ifs.read(reinterpret_cast<char*>(out.data()), size)) {
        err = "Failed to read file contents: " + path;
        return false;
    }
    return true;
}

} // namespace

int main(int argc, char* argv[]) {
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    std::string input_path;
    std::string format = "text";
    std::string output_path;
    sentinel::AnalyzeOptions options;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--help" || arg == "-h") {
            print_usage(argv[0]);
            return 0;
        } else if (arg == "--version" || arg == "-v") {
            std::cout << "SentinelScope 1.0.0\n";
            return 0;
        } else if (arg == "--strings") {
            options.include_strings = true;
        } else if (arg == "--format" && i + 1 < argc) {
            format = argv[++i];
        } else if (arg == "--output" && i + 1 < argc) {
            output_path = argv[++i];
        } else if (arg == "--min-str" && i + 1 < argc) {
            options.min_string_length = static_cast<std::size_t>(std::strtoul(argv[++i], nullptr, 10));
        } else if (arg == "--max-strings" && i + 1 < argc) {
            options.max_stored_strings = static_cast<std::size_t>(std::strtoul(argv[++i], nullptr, 10));
        } else if (!arg.empty() && arg[0] == '-') {
            std::cerr << "Unknown or incomplete option: " << arg << "\n";
            return 1;
        } else if (input_path.empty()) {
            input_path = arg;
        } else {
            std::cerr << "Unexpected positional argument: " << arg << "\n";
            return 1;
        }
    }

    if (input_path.empty()) {
        std::cerr << "Error: missing input file path.\n";
        return 1;
    }

    std::vector<uint8_t> data;
    std::string err;
    if (!read_file_bytes(input_path, data, err)) {
        std::cerr << "Error: " << err << "\n";
        return 1;
    }

    const sentinel::AnalysisReport report = sentinel::analyze_buffer(input_path, data, options);

    std::string rendered;
    if (format == "text") {
        rendered = sentinel::format_report_text(report, options.include_strings);
    } else if (format == "json") {
        rendered = sentinel::format_report_json(report, options.include_strings);
    } else if (format == "md" || format == "markdown") {
        rendered = sentinel::format_report_markdown(report, options.include_strings);
    } else {
        std::cerr << "Error: unsupported format '" << format << "'. Use text, json, or md.\n";
        return 1;
    }

    if (output_path.empty()) {
        std::cout << rendered;
    } else {
        std::ofstream ofs(output_path, std::ios::binary);
        if (!ofs) {
            std::cerr << "Error: unable to write output file: " << output_path << "\n";
            return 1;
        }
        ofs << rendered;
    }

    return 0;
}
