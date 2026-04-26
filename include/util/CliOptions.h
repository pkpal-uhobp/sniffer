#pragma once

#include <cstdint>
#include <optional>
#include <string>

enum class ProtocolFilter {
    Any,
    Tcp,
    Udp,
    Icmp
};

enum class PayloadFormat {
    Hex,
    Ascii
};

enum class ExportFormat {
    None,
    Pcap,
    Csv,
    Txt
};

struct CliOptions {
    bool listInterfaces = false;
    std::string interfaceName;
    std::optional<std::string> ipFilter;
    std::optional<uint16_t> portFilter;
    ProtocolFilter protocol = ProtocolFilter::Any;
    PayloadFormat payloadFormat = PayloadFormat::Hex;
    ExportFormat exportFormat = ExportFormat::None;
    std::string outputFile;
    int packetCount = -1;
    int snapLen = 65535;
    int timeoutMs = 1000;
    size_t payloadLen = 128;
    bool promiscuous = true;
};

bool parseCli(int argc, char** argv, CliOptions& options, std::string& error);
void printUsage();
