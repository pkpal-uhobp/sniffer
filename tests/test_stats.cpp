#include <catch2/catch_test_macros.hpp>

#include "util/Stats.h"

#include <chrono>

TEST_CASE("TrafficStats addPacket counts protocols") {
    TrafficStats stats;
    stats.addPacket(10, 6, "1.1.1.1", "2.2.2.2");
    stats.addPacket(20, 17, "1.1.1.1", "2.2.2.2");
    stats.addPacket(30, 1, "1.1.1.1", "2.2.2.2");
    stats.addPacket(40, 99, "1.1.1.1", "2.2.2.2");
    auto text = stats.summaryText();
    REQUIRE(text.find("TCP: 1") != std::string::npos);
    REQUIRE(text.find("UDP: 1") != std::string::npos);
    REQUIRE(text.find("ICMP: 1") != std::string::npos);
    REQUIRE(text.find("OTHER: 1") != std::string::npos);
}

TEST_CASE("TrafficStats addPacket counts bytes") {
    TrafficStats stats;
    stats.addPacket(10, 6, "", "");
    stats.addPacket(20, 6, "", "");
    auto text = stats.summaryText();
    REQUIRE(text.find("Bytes: 30") != std::string::npos);
}

TEST_CASE("TrafficStats tracks top ips by bytes") {
    TrafficStats stats;
    stats.addPacket(10, 6, "1.1.1.1", "");
    stats.addPacket(50, 6, "2.2.2.2", "");
    auto metrics = stats.summaryMetrics();
    bool found = false;
    for (const auto& m : metrics) {
        if (m.first == "top_ip_1") {
            REQUIRE(m.second.find("2.2.2.2") != std::string::npos);
            found = true;
        }
    }
    REQUIRE(found);
}

TEST_CASE("TrafficStats counts both src and dst ips") {
    TrafficStats stats;
    stats.addPacket(10, 6, "1.1.1.1", "2.2.2.2");
    auto metrics = stats.summaryMetrics();
    bool src = false;
    bool dst = false;
    for (const auto& m : metrics) {
        if (m.second.find("1.1.1.1") != std::string::npos) src = true;
        if (m.second.find("2.2.2.2") != std::string::npos) dst = true;
    }
    REQUIRE(src);
    REQUIRE(dst);
}

TEST_CASE("TrafficStats shouldReport after one second") {
    TrafficStats stats;
    auto now = std::chrono::steady_clock::now();
    REQUIRE_FALSE(stats.shouldReport(now));
    REQUIRE(stats.shouldReport(now + std::chrono::seconds(1)));
}

TEST_CASE("TrafficStats markReported resets timer") {
    TrafficStats stats;
    auto now = std::chrono::steady_clock::now();
    stats.markReported(now);
    REQUIRE_FALSE(stats.shouldReport(now + std::chrono::milliseconds(500)));
    REQUIRE(stats.shouldReport(now + std::chrono::seconds(1)));
}

TEST_CASE("TrafficStats reportLine contains totals") {
    TrafficStats stats;
    stats.addPacket(10, 6, "", "");
    auto now = std::chrono::steady_clock::now() + std::chrono::seconds(1);
    auto line = stats.reportLine(now);
    REQUIRE(line.find("packets=") != std::string::npos);
    REQUIRE(line.find("bytes=") != std::string::npos);
    REQUIRE(line.find("tcp=") != std::string::npos);
}

TEST_CASE("TrafficStats reportLine contains averages") {
    TrafficStats stats;
    stats.addPacket(10, 6, "", "");
    auto now = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    auto line = stats.reportLine(now);
    REQUIRE(line.find("avg_pps=") != std::string::npos);
    REQUIRE(line.find("avg_bps=") != std::string::npos);
}

TEST_CASE("TrafficStats summaryMetrics includes totals") {
    TrafficStats stats;
    stats.addPacket(10, 6, "", "");
    auto metrics = stats.summaryMetrics();
    bool found = false;
    for (const auto& m : metrics) {
        if (m.first == "total_packets") {
            found = true;
        }
    }
    REQUIRE(found);
}

TEST_CASE("TrafficStats summaryText includes top header") {
    TrafficStats stats;
    stats.addPacket(10, 6, "1.1.1.1", "2.2.2.2");
    auto text = stats.summaryText();
    REQUIRE(text.find("Top IPs") != std::string::npos);
}
