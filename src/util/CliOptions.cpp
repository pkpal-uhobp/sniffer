#include "util/CliOptions.h"

#include <cstdint>
#include <cstdlib>
#include <iostream>

namespace {

bool parseUint16(const char* value, uint16_t& out) {
    char* end = nullptr;
    unsigned long parsed = std::strtoul(value, &end, 10);
    if (end == value || *end != '\0' || parsed > 65535) {
        return false;
    }
    out = static_cast<uint16_t>(parsed);
    return true;
}

bool parseInt(const char* value, int& out) {
    char* end = nullptr;
    long parsed = std::strtol(value, &end, 10);
    if (end == value || *end != '\0') {
        return false;
    }
    out = static_cast<int>(parsed);
    return true;
}

bool parseSize(const char* value, size_t& out) {
    char* end = nullptr;
    unsigned long long parsed = std::strtoull(value, &end, 10);
    if (end == value || *end != '\0') {
        return false;
    }
    out = static_cast<size_t>(parsed);
    return true;
}

} // namespace

bool parseCli(int argc, char** argv, CliOptions& options, std::string& error) {
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--help" || arg == "-h") {
            return false;
        }
        if (arg == "--list-interfaces" || arg == "--list") {
            options.listInterfaces = true;
            continue;
        }
        if ((arg == "--interface" || arg == "--iface") && i + 1 < argc) {
            options.interfaceName = argv[++i];
            continue;
        }
        if (arg == "--src-ip" && i + 1 < argc) {
            options.srcIpFilter = std::string(argv[++i]);
            continue;
        }
        if (arg == "--dst-ip" && i + 1 < argc) {
            options.dstIpFilter = std::string(argv[++i]);
            continue;
        }
        if (arg == "--src-port" && i + 1 < argc) {
            uint16_t port = 0;
            if (!parseUint16(argv[++i], port)) {
                error = "Invalid source port value";
                return false;
            }
            options.srcPortFilter = port;
            continue;
        }
        if (arg == "--dst-port" && i + 1 < argc) {
            uint16_t port = 0;
            if (!parseUint16(argv[++i], port)) {
                error = "Invalid destination port value";
                return false;
            }
            options.dstPortFilter = port;
            continue;
        }
        if (arg == "--protocol" && i + 1 < argc) {
            std::string proto = argv[++i];
            if (proto == "tcp") {
                options.protocol = ProtocolFilter::Tcp;
            } else if (proto == "udp") {
                options.protocol = ProtocolFilter::Udp;
            } else if (proto == "icmp") {
                options.protocol = ProtocolFilter::Icmp;
            } else {
                error = "Unknown protocol: " + proto;
                return false;
            }
            continue;
        }
        if (arg == "--payload" && i + 1 < argc) {
            std::string fmt = argv[++i];
            if (fmt == "hex") {
                options.payloadFormat = PayloadFormat::Hex;
            } else if (fmt == "ascii") {
                options.payloadFormat = PayloadFormat::Ascii;
            } else if (fmt == "none") {
                options.payloadFormat = PayloadFormat::None;
            } else {
                error = "Unknown payload format: " + fmt;
                return false;
            }
            continue;
        }
        if (arg == "--export" && i + 1 < argc) {
            options.exportTxtFile = argv[++i];
            continue;
        }
        if (arg == "--export-csv" && i + 1 < argc) {
            options.exportCsvFile = argv[++i];
            continue;
        }
        if (arg == "--count" && i + 1 < argc) {
            int count = 0;
            if (!parseInt(argv[++i], count)) {
                error = "Invalid packet count";
                return false;
            }
            options.packetCount = count;
            continue;
        }
        if (arg == "--snaplen" && i + 1 < argc) {
            int snap = 0;
            if (!parseInt(argv[++i], snap)) {
                error = "Invalid snaplen";
                return false;
            }
            options.snapLen = snap;
            continue;
        }
        if (arg == "--timeout" && i + 1 < argc) {
            int timeout = 0;
            if (!parseInt(argv[++i], timeout)) {
                error = "Invalid timeout";
                return false;
            }
            options.timeoutMs = timeout;
            continue;
        }
        if (arg == "--payload-len" && i + 1 < argc) {
            size_t len = 0;
            if (!parseSize(argv[++i], len)) {
                error = "Invalid payload length";
                return false;
            }
            options.payloadLen = len;
            continue;
        }
        if (arg == "--no-promisc") {
            options.promiscuous = false;
            continue;
        }
        error = "Unknown argument: " + arg;
        return false;
    }

    return true;
}

void printUsage() {
    std::cout << "Traffic Analyzer MVP\n";
    std::cout << "Usage: target_exec --interface <name> [options]\n\n";
    std::cout << "Options:\n";
    std::cout << "  --list-interfaces       List interfaces\n";
    std::cout << "  --interface <name>      Capture interface\n";
    std::cout << "  --protocol <tcp|udp|icmp>\n";
    std::cout << "  --src-ip <addr>         Source IP filter\n";
    std::cout << "  --dst-ip <addr>         Destination IP filter\n";
    std::cout << "  --src-port <n>          Source port filter\n";
    std::cout << "  --dst-port <n>          Destination port filter\n";
    std::cout << "  --payload <hex|ascii|none>\n";
    std::cout << "  --payload-len <n>        Max payload bytes to print\n";
    std::cout << "  --export <file.txt>      Export TXT report\n";
    std::cout << "  --export-csv <file.csv>  Export CSV report\n";
    std::cout << "  --count <n>              Stop after N packets\n";
    std::cout << "  --snaplen <n>            Capture snap length\n";
    std::cout << "  --timeout <ms>           Capture timeout\n";
    std::cout << "  --no-promisc             Disable promiscuous mode\n";
    std::cout << "  --help                   Show this help\n";
}
