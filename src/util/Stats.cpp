#include "util/Stats.h"

#include <algorithm>
#include <sstream>

TrafficStats::TrafficStats() {
    start_ = std::chrono::steady_clock::now();
    lastReport_ = start_;
}

void TrafficStats::addPacket(uint32_t bytes, uint8_t protocol, const std::string& srcIp, const std::string& dstIp) {
    ++packetCount_;
    totalBytes_ += bytes;

    switch (protocol) {
        case 6: ++tcpCount_; break;
        case 17: ++udpCount_; break;
        case 1: ++icmpCount_; break;
        default: ++otherCount_; break;
    }

    if (!srcIp.empty()) {
        auto& stats = ipStats_[srcIp];
        ++stats.packets;
        stats.bytes += bytes;
    }
    if (!dstIp.empty()) {
        auto& stats = ipStats_[dstIp];
        ++stats.packets;
        stats.bytes += bytes;
    }
}

bool TrafficStats::shouldReport(std::chrono::steady_clock::time_point now) const {
    return std::chrono::duration_cast<std::chrono::seconds>(now - lastReport_).count() >= 1;
}

std::string TrafficStats::reportLine(std::chrono::steady_clock::time_point now) const {
    auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(now - start_).count();
    if (elapsed == 0) {
        elapsed = 1;
    }
    uint64_t pps = packetCount_ / static_cast<uint64_t>(elapsed);
    uint64_t bps = totalBytes_ / static_cast<uint64_t>(elapsed);

    std::ostringstream out;
    out << "Stats: packets=" << packetCount_ << " bytes=" << totalBytes_
        << " avg_pps=" << pps << " avg_bps=" << bps
        << " tcp=" << tcpCount_ << " udp=" << udpCount_ << " icmp=" << icmpCount_
        << " other=" << otherCount_;
    return out.str();
}

void TrafficStats::markReported(std::chrono::steady_clock::time_point now) {
    lastReport_ = now;
}

std::vector<std::pair<std::string, std::string>> TrafficStats::summaryMetrics() const {
    std::vector<std::pair<std::string, std::string>> metrics;
    metrics.emplace_back("total_packets", std::to_string(packetCount_));
    metrics.emplace_back("total_bytes", std::to_string(totalBytes_));
    metrics.emplace_back("tcp_packets", std::to_string(tcpCount_));
    metrics.emplace_back("udp_packets", std::to_string(udpCount_));
    metrics.emplace_back("icmp_packets", std::to_string(icmpCount_));
    metrics.emplace_back("other_packets", std::to_string(otherCount_));

    std::vector<std::pair<std::string, IpStats>> ips(ipStats_.begin(), ipStats_.end());
    std::sort(ips.begin(), ips.end(), [](const auto& a, const auto& b) {
        return a.second.bytes > b.second.bytes;
    });

    size_t limit = std::min<size_t>(10, ips.size());
    for (size_t i = 0; i < limit; ++i) {
        metrics.emplace_back("top_ip_" + std::to_string(i + 1),
                             ips[i].first + " bytes=" + std::to_string(ips[i].second.bytes)
                             + " packets=" + std::to_string(ips[i].second.packets));
    }

    return metrics;
}

std::string TrafficStats::summaryText() const {
    std::ostringstream out;
    out << "Packets: " << packetCount_ << "\n";
    out << "Bytes: " << totalBytes_ << "\n";
    out << "TCP: " << tcpCount_ << " UDP: " << udpCount_ << " ICMP: " << icmpCount_ << " OTHER: " << otherCount_ << "\n";

    std::vector<std::pair<std::string, IpStats>> ips(ipStats_.begin(), ipStats_.end());
    std::sort(ips.begin(), ips.end(), [](const auto& a, const auto& b) {
        return a.second.bytes > b.second.bytes;
    });

    out << "Top IPs (by bytes, src+dst):\n";
    size_t limit = std::min<size_t>(10, ips.size());
    for (size_t i = 0; i < limit; ++i) {
        out << "  " << (i + 1) << ") " << ips[i].first
            << " bytes=" << ips[i].second.bytes
            << " packets=" << ips[i].second.packets << "\n";
    }

    return out.str();
}
