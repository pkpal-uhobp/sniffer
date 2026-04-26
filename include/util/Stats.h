#pragma once

#include <chrono>
#include <cstdint>
#include <string>

class TrafficStats {
public:
    TrafficStats();

    void addPacket(uint32_t bytes);
    bool shouldReport(std::chrono::steady_clock::time_point now) const;
    std::string reportLine(std::chrono::steady_clock::time_point now) const;
    void markReported(std::chrono::steady_clock::time_point now);

private:
    uint64_t packetCount_ = 0;
    uint64_t totalBytes_ = 0;
    std::chrono::steady_clock::time_point start_;
    std::chrono::steady_clock::time_point lastReport_;
};


