#include "core/PacketManager.h"

#include "util/ByteUtils.h"

#include <algorithm>
#include <csignal>
#include <iostream>

namespace {

PacketManager* g_activeManager = nullptr;

void handleSigint(int) {
    if (g_activeManager) {
        g_activeManager->requestStop();
    }
}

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

void PacketManager::requestStop() {
    interrupted_ = true;
    engine_.stopCapture();
}

int PacketManager::run() {
    std::string error;
    if (!engine_.open(options_.interfaceName, options_.snapLen, options_.promiscuous, options_.timeoutMs, error)) {
        std::cerr << "Failed to open interface: " << error << "\n";
        return 1;
    }

    if (options_.protocol == ProtocolFilter::Icmp && (options_.srcPortFilter || options_.dstPortFilter)) {
        std::cerr << "Warning: port filters are ignored for ICMP.\n";
    }

    std::string bpf = buildBpfFilter();
    if (!engine_.setFilter(bpf, error)) {
        std::cerr << "Failed to set BPF filter: " << error << "\n";
        return 1;
    }

    if (!options_.exportTxtFile.empty()) {
        logWriters_.push_back(std::make_unique<TxtLogWriter>(options_.exportTxtFile));
    }
    if (!options_.exportCsvFile.empty()) {
        logWriters_.push_back(std::make_unique<CsvLogWriter>(options_.exportCsvFile));
    }

    g_activeManager = this;
    std::signal(SIGINT, handleSigint);

    if (!engine_.startCapture(options_.packetCount, &PacketManager::onPacket, reinterpret_cast<u_char*>(this), error)) {
        std::cerr << "Capture failed: " << error << "\n";
        return 1;
    }

    printFinalReport();
    for (const auto& writer : logWriters_) {
        writer->writeSummary(stats_);
    }

    return 0;
}

void PacketManager::onPacket(u_char* user, const pcap_pkthdr* header, const u_char* data) {
    auto* self = reinterpret_cast<PacketManager*>(user);
    self->handlePacket(header, data);
}

void PacketManager::handlePacket(const pcap_pkthdr* header, const uint8_t* data) {
    EthernetPacket packet(header, data);
    if (!packet.parse()) {
        stats_.addPacket(header->caplen, 0, "", "");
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
    writeLog(packet, ipPacket, transport, payloadLength);

    uint8_t proto = ipPacket ? ipPacket->protocol() : 0;
    stats_.addPacket(header->caplen, proto,
                     ipPacket ? ipPacket->srcIp() : "",
                     ipPacket ? ipPacket->dstIp() : "");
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

    if (options_.srcIpFilter) {
        append("src host " + *options_.srcIpFilter);
    }

    if (options_.dstIpFilter) {
        append("dst host " + *options_.dstIpFilter);
    }

    if (options_.protocol != ProtocolFilter::Icmp) {
        if (options_.srcPortFilter) {
            append("src port " + std::to_string(*options_.srcPortFilter));
        }
        if (options_.dstPortFilter) {
            append("dst port " + std::to_string(*options_.dstPortFilter));
        }
    }

    return filter;
}

void PacketManager::printPacket(const EthernetPacket& packet, const IPPacket* ipPacket,
                                const TcpUdpPacket* transport, size_t payloadOffset,
                                size_t payloadLength) const {
    std::cout << "[" << ByteUtils::formatTimestamp(packet.timestamp()) << "] "
              << packet.srcMac() << " -> " << packet.dstMac();

    if (ipPacket) {
        std::cout << " | " << ipPacket->srcIp();
        if (transport && (transport->protocol() == 6 || transport->protocol() == 17)) {
            std::cout << ':' << transport->srcPort();
        }
        std::cout << " -> " << ipPacket->dstIp();
        if (transport && (transport->protocol() == 6 || transport->protocol() == 17)) {
            std::cout << ':' << transport->dstPort();
        }
        std::cout << " | proto=" << protocolToString(ipPacket->protocol())
                  << " | ttl=" << static_cast<int>(ipPacket->ttl());
        if (transport && transport->protocol() == 6) {
            std::cout << " | flags=" << transport->flagsToString();
        }
    } else {
        std::cout << " | - -> - | proto=OTHER";
    }

    std::cout << " | len=" << packet.length() << " | payload_len=" << payloadLength << "\n";

    if (payloadLength > 0 && options_.payloadFormat != PayloadFormat::None) {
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

void PacketManager::writeLog(const EthernetPacket& packet, const IPPacket* ipPacket, const TcpUdpPacket* transport,
                             size_t payloadLength) const {
    if (logWriters_.empty()) {
        return;
    }

    PacketSummary summary;
    summary.timestamp = ByteUtils::formatTimestamp(packet.timestamp());
    summary.srcMac = packet.srcMac();
    summary.dstMac = packet.dstMac();
    summary.length = packet.length();
    summary.payloadLength = static_cast<uint32_t>(payloadLength);
    summary.protocol = ipPacket ? protocolToString(ipPacket->protocol()) : "OTHER";

    if (ipPacket) {
        summary.srcIp = ipPacket->srcIp();
        summary.dstIp = ipPacket->dstIp();
    } else {
        summary.srcIp = "-";
        summary.dstIp = "-";
    }

    if (transport && (transport->protocol() == 6 || transport->protocol() == 17)) {
        summary.srcPort = std::to_string(transport->srcPort());
        summary.dstPort = std::to_string(transport->dstPort());
    } else {
        summary.srcPort = "-";
        summary.dstPort = "-";
    }

    summary.tcpFlags = (transport && transport->protocol() == 6) ? transport->flagsToString() : "-";

    for (const auto& writer : logWriters_) {
        writer->writeRecord(summary);
    }
}

void PacketManager::printFinalReport() const {
    std::cout << "\n=== Session Summary ===\n" << stats_.summaryText();
    if (interrupted_) {
        std::cout << "Capture stopped by user.\n";
    }
}
