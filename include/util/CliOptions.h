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
    None,
    Hex,
    Ascii
};

struct CliOptions {
    bool listInterfaces = false;
    std::string interfaceName;
    std::optional<std::string> srcIpFilter;
    std::optional<std::string> dstIpFilter;
    std::optional<uint16_t> srcPortFilter;
    std::optional<uint16_t> dstPortFilter;
    ProtocolFilter protocol = ProtocolFilter::Any;
    PayloadFormat payloadFormat = PayloadFormat::None;
    std::string exportTxtFile;
    std::string exportCsvFile;
    int packetCount = -1;
    int snapLen = 65535;
    int timeoutMs = 1000;
    size_t payloadLen = 128;
    bool promiscuous = true;
};

bool parseCli(int argc, char** argv, CliOptions& options, std::string& error);
void printUsage();
