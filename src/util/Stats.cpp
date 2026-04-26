#include "util/Stats.h"

#include <sstream>

TrafficStats::TrafficStats() {
    start_ = std::chrono::steady_clock::now();
    lastReport_ = start_;
}

void TrafficStats::addPacket(uint32_t bytes) {
    ++packetCount_;
    totalBytes_ += bytes;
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
        << " avg_pps=" << pps << " avg_bps=" << bps;
    return out.str();
}

void TrafficStats::markReported(std::chrono::steady_clock::time_point now) {
    lastReport_ = now;
}


