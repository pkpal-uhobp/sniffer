#include "core/PacketManager.h"

#include "util/ByteUtils.h"

#include <algorithm>
#include <iostream>

namespace {

std::string protocolToString(uint8_t proto) {
    switch (proto) {
        case 6: return "TCP";
        case 17: return "UDP";
        case 1: return "ICMP";
        default: return "OTHER";
    }
}

} // namespace

PacketManager::PacketManager(const CliOptions& options) : options_(options) {}

int PacketManager::run() {
    std::string error;
    if (!engine_.open(options_.interfaceName, options_.snapLen, options_.promiscuous, options_.timeoutMs, error)) {
        std::cerr << "Failed to open interface: " << error << "\n";
        return 1;
    }

    if (options_.protocol == ProtocolFilter::Icmp && options_.portFilter) {
        std::cerr << "Warning: port filter is ignored for ICMP.\n";
    }

    std::string bpf = buildBpfFilter();
    if (!engine_.setFilter(bpf, error)) {
        std::cerr << "Failed to set BPF filter: " << error << "\n";
        return 1;
    }

    if (options_.exportFormat == ExportFormat::Pcap) {
        pcapDumper_ = engine_.openDumper(options_.outputFile, error);
        if (!pcapDumper_) {
            std::cerr << "Failed to open pcap output: " << error << "\n";
            return 1;
        }
    } else if (options_.exportFormat == ExportFormat::Csv) {
        logWriter_ = std::make_unique<CsvLogWriter>(options_.outputFile);
    } else if (options_.exportFormat == ExportFormat::Txt) {
        logWriter_ = std::make_unique<TxtLogWriter>(options_.outputFile);
    }

    if (!engine_.startCapture(options_.packetCount, &PacketManager::onPacket, reinterpret_cast<u_char*>(this), error)) {
        std::cerr << "Capture failed: " << error << "\n";
        return 1;
    }

    if (pcapDumper_) {
        engine_.closeDumper(pcapDumper_);
        pcapDumper_ = nullptr;
    }

    return 0;
}

void PacketManager::onPacket(u_char* user, const pcap_pkthdr* header, const u_char* data) {
    auto* self = reinterpret_cast<PacketManager*>(user);
    self->handlePacket(header, data);
}

void PacketManager::handlePacket(const pcap_pkthdr* header, const uint8_t* data) {
    if (pcapDumper_) {
        pcap_dump(reinterpret_cast<u_char*>(pcapDumper_), header, data);
    }

    EthernetPacket packet(header, data);
    if (!packet.parse()) {
        return;
    }

    const IPPacket* ipPacket = packet.ipPacket();
    const TcpUdpPacket* transport = ipPacket ? ipPacket->transportPacket() : nullptr;

    size_t payloadOffset = 0;
    size_t payloadLength = 0;
    if (transport) {
        payloadOffset = transport->payloadOffset();
        payloadLength = transport->payloadLength();
    } else if (ipPacket) {
        payloadOffset = ipPacket->payloadOffset();
        payloadLength = ipPacket->payloadLength();
    }

    printPacket(packet, ipPacket, transport, payloadOffset, payloadLength);
    writeLog(packet, ipPacket, transport);

    stats_.addPacket(header->caplen);
    maybeReportStats();
}

std::string PacketManager::buildBpfFilter() const {
    std::string filter;
    auto append = [&filter](const std::string& part) {
        if (!filter.empty()) {
            filter += " and ";
        }
        filter += part;
    };

    switch (options_.protocol) {
        case ProtocolFilter::Tcp:
            append("tcp");
            break;
        case ProtocolFilter::Udp:
            append("udp");
            break;
        case ProtocolFilter::Icmp:
            append("icmp");
            break;
        default:
            break;
    }

    if (options_.ipFilter) {
        append("host " + *options_.ipFilter);
    }

    if (options_.portFilter && options_.protocol != ProtocolFilter::Icmp) {
        append("port " + std::to_string(*options_.portFilter));
    }

    return filter;
}

void PacketManager::printPacket(const EthernetPacket& packet, const IPPacket* ipPacket,
                                const TcpUdpPacket* transport, size_t payloadOffset,
                                size_t payloadLength) const {
    std::cout << "[" << ByteUtils::formatTimestamp(packet.timestamp()) << "] ";

    if (ipPacket) {
        std::cout << ipPacket->srcIp();
        if (transport && (transport->protocol() == 6 || transport->protocol() == 17)) {
            std::cout << ':' << transport->srcPort();
        }
        std::cout << " -> " << ipPacket->dstIp();
        if (transport && (transport->protocol() == 6 || transport->protocol() == 17)) {
            std::cout << ':' << transport->dstPort();
        }
        std::cout << " | " << protocolToString(ipPacket->protocol())
                  << " | ttl=" << static_cast<int>(ipPacket->ttl());
        if (transport && transport->protocol() == 6) {
            std::cout << " | flags=" << transport->flagsToString();
        }
    } else {
        std::cout << packet.srcMac() << " -> " << packet.dstMac() << " | proto=UNKNOWN";
    }

    std::cout << " | len=" << packet.length() << "\n";

    if (payloadLength > 0) {
        const auto& raw = packet.rawPayload();
        size_t safeOffset = payloadOffset;
        if (safeOffset < raw.size()) {
            size_t available = raw.size() - safeOffset;
            size_t toPrint = std::min(available, std::min(payloadLength, options_.payloadLen));
            if (options_.payloadFormat == PayloadFormat::Hex) {
                std::cout << "Payload(hex): " << ByteUtils::hexDump(raw.data() + safeOffset, toPrint) << "\n";
            } else {
                std::cout << "Payload(ascii): " << ByteUtils::asciiDump(raw.data() + safeOffset, toPrint) << "\n";
            }
        }
    }
}

void PacketManager::maybeReportStats() {
    auto now = std::chrono::steady_clock::now();
    if (stats_.shouldReport(now)) {
        std::cout << stats_.reportLine(now) << "\n";
        stats_.markReported(now);
    }
}

void PacketManager::writeLog(const EthernetPacket& packet, const IPPacket* ipPacket, const TcpUdpPacket* transport) const {
    if (!logWriter_) {
        return;
    }

    PacketSummary summary;
    summary.timestamp = ByteUtils::formatTimestamp(packet.timestamp());
    summary.srcMac = packet.srcMac();
    summary.dstMac = packet.dstMac();
    summary.length = packet.length();

    if (ipPacket) {
        summary.srcIp = ipPacket->srcIp();
        summary.dstIp = ipPacket->dstIp();
        summary.protocol = protocolToString(ipPacket->protocol());
    }

    if (transport && (transport->protocol() == 6 || transport->protocol() == 17)) {
        summary.srcPort = std::to_string(transport->srcPort());
        summary.dstPort = std::to_string(transport->dstPort());
        summary.tcpFlags = transport->flagsToString();
    }

    logWriter_->writeRecord(summary);
}





