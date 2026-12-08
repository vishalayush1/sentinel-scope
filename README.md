# SentinelScope

**SentinelScope** is a zero-dependency, portable **C++14 static binary and malware triage analyzer**. It inspects suspicious files safely without executing them—computing cryptographic hashes, measuring Shannon entropy, verifying magic bytes against file extensions, parsing Windows PE32/PE32+ structures, extracting ASCII/UTF-16LE indicators of compromise (IOCs), and generating explainable risk-scored reports in Text, JSON, or Markdown.

---

## Key Features

- **Zero External Dependencies:** Written in standard C++14; compiles cleanly with GCC, Clang, or MSVC without OpenSSL or third-party parsing libraries.
- **Built-in Cryptographic Hashing:** Computes **MD5** and **SHA-256** digests from scratch for threat-intelligence and IOC lookups.
- **Entropy & Packer Triage:** Calculates whole-file and 4 KB block-level **Shannon entropy** (0.0–8.0 bits/byte) to highlight packed, compressed, or encrypted payloads.
- **Magic-Byte & Spoofing Detection:** Identifies PE/MZ, ELF, Mach-O/Java Class, PDF, ZIP/Office OpenXML, RAR, 7z, GZIP, PNG, JPEG, shebang scripts, and plain text—flagging mismatched extensions (e.g., an executable disguised as `.pdf` or `.jpg`).
- **Bounds-Checked PE32 / PE32+ Parser:**
  - Validates DOS `MZ` headers, `e_lfanew`, and `PE\0\0` signatures.
  - Reports target architecture, subsystem, image base, entry point RVA, and exploit mitigations (**ASLR**, **DEP**, **CFG**).
  - Inspects section tables for per-section entropy, **RWX** (`READ | WRITE | EXECUTE`) permissions, zero-raw-size executable stubs, and trailing overlay data.
  - Traverses the Import Directory via bounds-checked RVA-to-offset mapping and highlights security-sensitive Windows APIs (e.g., `VirtualAlloc`, `WriteProcessMemory`, `CreateRemoteThread`, `URLDownloadToFile`, `IsDebuggerPresent`).
- **String & IOC Extraction:** Extracts printable **ASCII** and **UTF-16LE** strings and detects embedded URLs, IPv4 addresses, Windows registry persistence keys, and suspicious shell/LOLBin command patterns.
- **Explainable Heuristic Scoring:** Produces a `0–100` risk score and verdict (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) where every point maps to a named rule ID (`SIG-MISMATCH`, `ENT-PACKED`, `PE-RWX`, `PE-APIS`, `IOC-CMD`, etc.).
- **Multiple Output Formats:** Render reports as console **text**, automation-ready **JSON**, or **Markdown**.

---

## Project Structure

```text
sentinel-scope/
├── CMakeLists.txt
├── Makefile
├── LICENSE
├── README.md
├── .gitignore
├── .github/
│   └── workflows/
│       └── ci.yml
├── include/
│   └── sentinel/
│       ├── entropy.hpp
│       ├── hash.hpp
│       ├── magic.hpp
│       ├── pe_parser.hpp
│       ├── report.hpp
│       └── strings_ioc.hpp
├── src/
│   ├── entropy.cpp
│   ├── hash.cpp
│   ├── magic.cpp
│   ├── main.cpp
│   ├── pe_parser.cpp
│   ├── report.cpp
│   └── strings_ioc.cpp
└── tests/
    └── test_main.cpp
```

---

## Building

### Option 1: CMake (Cross-Platform)

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build --output-on-failure
```

### Option 2: Make / MinGW / GCC / Clang

```bash
make
make test
```

### Option 3: Direct `g++` Invocation (Windows or Linux)

```bash
g++ -std=c++14 -O2 -Wall -Wextra -Wpedantic -Iinclude \
  src/hash.cpp src/entropy.cpp src/magic.cpp src/pe_parser.cpp \
  src/strings_ioc.cpp src/report.cpp src/main.cpp -o sentinel-scope
```

To compile and run the unit test suite directly:

```bash
g++ -std=c++14 -O2 -Wall -Wextra -Wpedantic -Iinclude \
  src/hash.cpp src/entropy.cpp src/magic.cpp src/pe_parser.cpp \
  src/strings_ioc.cpp src/report.cpp tests/test_main.cpp -o sentinel_tests
./sentinel_tests
```

---

## Usage

```text
sentinel-scope <file_path> [options]
```

### CLI Options

| Flag | Description | Default |
| --- | --- | --- |
| `--format <text\|json\|md>` | Report output format | `text` |
| `--output <path>` | Write report to a file instead of `stdout` | `stdout` |
| `--min-str <n>` | Minimum extracted string length | `5` |
| `--max-strings <n>` | Maximum extracted strings retained in report | `200` |
| `--strings` | Include extracted strings list in output | Off |
| `--version`, `-v` | Print version string | — |
| `--help`, `-h` | Print CLI help | — |

### Examples

Analyze a binary and print a text summary:

```bash
./sentinel-scope suspicious.exe
```

Generate a JSON triage report including extracted strings:

```bash
./sentinel-scope sample.bin --format json --strings --output sample.report.json
```

Generate a Markdown report with a higher minimum string threshold:

```bash
./sentinel-scope invoice.pdf --format md --min-str 8 --output invoice.report.md
```

---

## Heuristic Rules

| Rule ID | Severity | Max Points | Trigger Condition |
| --- | --- | ---: | --- |
| `SIG-MISMATCH` | HIGH | 25 | File extension does not match leading magic-byte signature |
| `ENT-PACKED` | MEDIUM | 20 | Overall entropy `>= 7.0` or high-entropy block `>= 7.5` |
| `PE-MALFORMED` | MEDIUM | 15 | `MZ` file fails PE header or bounds validation |
| `PE-RWX` | HIGH | 20 | PE section has both `WRITE` and `EXECUTE` flags |
| `PE-HARDENING` | LOW | 10 | PE binary lacks `DYNAMIC_BASE` (ASLR) and/or `NX_COMPAT` (DEP) |
| `PE-OVERLAY` | LOW | 10 | Trailing data (`> 512` bytes) exists past the last PE section |
| `PE-APIS` | HIGH | 25 | Imports watched process-injection, network, crypto, or anti-debug APIs |
| `IOC-URLS` | MEDIUM | 10 | Embedded `http://`, `https://`, or `ftp://` URLs found |
| `IOC-IPV4` | MEDIUM | 10 | Embedded non-loopback IPv4 addresses found |
| `IOC-REG` | MEDIUM | 10 | Windows autorun/service registry paths found |
| `IOC-CMD` | HIGH | 15 | Suspicious shell or LOLBin command strings found |

### Verdict Thresholds

- `0–19`: **LOW**
- `20–44`: **MEDIUM**
- `45–69`: **HIGH**
- `70–100`: **CRITICAL**

---

## Safety & Disclaimer

SentinelScope performs **purely static byte inspection**—it never loads, executes, or dynamically instruments target binaries. Heuristic scores are triage indicators to assist security analysts and incident responders, not definitive malware verdicts. Always handle untrusted samples inside an isolated analysis environment.

---

## License

Released under the [MIT License](LICENSE).
