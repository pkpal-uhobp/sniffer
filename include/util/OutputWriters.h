#pragma once

#include <fstream>
#include <string>
#include <cstdint>

class TrafficStats;

struct PacketSummary {
    std::string recordType = "packet";
    std::string timestamp;
    std::string srcMac;
    std::string dstMac;
    std::string srcIp;
    std::string dstIp;
    std::string protocol;
    std::string srcPort;
    std::string dstPort;
    std::string tcpFlags;
    uint32_t length = 0;
    uint32_t payloadLength = 0;
};

class LogWriter {
public:
    virtual ~LogWriter() = default;
    virtual void writeRecord(const PacketSummary& summary) = 0;
    virtual void writeSummary(const TrafficStats& stats) = 0;
};

class CsvLogWriter final : public LogWriter {
public:
    explicit CsvLogWriter(const std::string& path);
    void writeRecord(const PacketSummary& summary) override;
    void writeSummary(const TrafficStats& stats) override;

private:
    std::ofstream out_;
};

class TxtLogWriter final : public LogWriter {
public:
    explicit TxtLogWriter(const std::string& path);
    void writeRecord(const PacketSummary& summary) override;
    void writeSummary(const TrafficStats& stats) override;

private:
    std::ofstream out_;
};
