#include <catch2/catch_test_macros.hpp>

#include "util/OutputWriters.h"
#include "util/Stats.h"

#include <filesystem>
#include <fstream>

namespace {

std::string readAll(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::in | std::ios::binary);
    std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    return content;
}

PacketSummary sampleSummary() {
    PacketSummary s;
    s.timestamp = "2026-01-01 00:00:00.000000";
    s.srcMac = "aa:bb:cc:dd:ee:ff";
    s.dstMac = "11:22:33:44:55:66";
    s.srcIp = "1.1.1.1";
    s.dstIp = "2.2.2.2";
    s.protocol = "TCP";
    s.srcPort = "123";
    s.dstPort = "456";
    s.tcpFlags = "SYN";
    s.length = 64;
    s.payloadLength = 10;
    return s;
}

}

TEST_CASE("CsvLogWriter writes header") {
    auto path = std::filesystem::temp_directory_path() / "sniffer_test_csv_header.csv";
    CsvLogWriter writer(path.string());
    auto content = readAll(path);
    REQUIRE(content.find("record_type,timestamp") == 0);
}

TEST_CASE("CsvLogWriter writes record") {
    auto path = std::filesystem::temp_directory_path() / "sniffer_test_csv_record.csv";
    CsvLogWriter writer(path.string());
    writer.writeRecord(sampleSummary());
    auto content = readAll(path);
    REQUIRE(content.find("packet,2026-01-01") != std::string::npos);
}

TEST_CASE("CsvLogWriter writes summary metrics") {
    auto path = std::filesystem::temp_directory_path() / "sniffer_test_csv_summary.csv";
    CsvLogWriter writer(path.string());
    TrafficStats stats;
    stats.addPacket(10, 6, "1.1.1.1", "2.2.2.2");
    writer.writeSummary(stats);
    auto content = readAll(path);
    REQUIRE(content.find("summary") != std::string::npos);
}

TEST_CASE("TxtLogWriter writes record") {
    auto path = std::filesystem::temp_directory_path() / "sniffer_test_txt_record.txt";
    TxtLogWriter writer(path.string());
    writer.writeRecord(sampleSummary());
    auto content = readAll(path);
    REQUIRE(content.find("aa:bb:cc:dd:ee:ff") != std::string::npos);
}

TEST_CASE("TxtLogWriter writes summary") {
    auto path = std::filesystem::temp_directory_path() / "sniffer_test_txt_summary.txt";
    TxtLogWriter writer(path.string());
    TrafficStats stats;
    stats.addPacket(10, 6, "1.1.1.1", "2.2.2.2");
    writer.writeSummary(stats);
    auto content = readAll(path);
    REQUIRE(content.find("Summary") != std::string::npos);
}

