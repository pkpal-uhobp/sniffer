#pragma once

#include <chrono>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

class TrafficStats {
public:
    TrafficStats();

    void addPacket(uint32_t bytes, uint8_t protocol, const std::string& srcIp, const std::string& dstIp);
    bool shouldReport(std::chrono::steady_clock::time_point now) const;
    std::string reportLine(std::chrono::steady_clock::time_point now) const;
    void markReported(std::chrono::steady_clock::time_point now);
    std::string summaryText() const;
    std::vector<std::pair<std::string, std::string>> summaryMetrics() const;

private:
    struct IpStats {
        uint64_t packets = 0;
        uint64_t bytes = 0;
    };

    uint64_t packetCount_ = 0;
    uint64_t totalBytes_ = 0;
    uint64_t tcpCount_ = 0;
    uint64_t udpCount_ = 0;
    uint64_t icmpCount_ = 0;
    uint64_t otherCount_ = 0;
    std::unordered_map<std::string, IpStats> ipStats_;
    std::chrono::steady_clock::time_point start_;
    std::chrono::steady_clock::time_point lastReport_;
};
