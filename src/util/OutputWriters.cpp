#include "util/OutputWriters.h"

#include "util/Stats.h"

namespace {

std::string safeField(const std::string& value) {
    std::string out = value;
    for (char& c : out) {
        if (c == '\n' || c == '\r') {
            c = ' ';
        }
    }
    return out;
}

} // namespace

CsvLogWriter::CsvLogWriter(const std::string& path) : out_(path, std::ios::out | std::ios::trunc) {
    out_ << "record_type,timestamp,src_mac,dst_mac,src_ip,dst_ip,protocol,src_port,dst_port,tcp_flags,length,payload_len,summary_metric,summary_value\n";
    out_.flush();
}

void CsvLogWriter::writeRecord(const PacketSummary& summary) {
    out_ << safeField(summary.recordType) << ','
         << safeField(summary.timestamp) << ','
         << safeField(summary.srcMac) << ','
         << safeField(summary.dstMac) << ','
         << safeField(summary.srcIp) << ','
         << safeField(summary.dstIp) << ','
         << safeField(summary.protocol) << ','
         << safeField(summary.srcPort) << ','
         << safeField(summary.dstPort) << ','
         << safeField(summary.tcpFlags) << ','
         << summary.length << ','
         << summary.payloadLength << ",,\n";
    out_.flush();
}

void CsvLogWriter::writeSummary(const TrafficStats& stats) {
    for (const auto& entry : stats.summaryMetrics()) {
        out_ << "summary,,,,,,,,,,," << safeField(entry.first) << ',' << safeField(entry.second) << '\n';
    }
    out_.flush();
}

TxtLogWriter::TxtLogWriter(const std::string& path) : out_(path, std::ios::out | std::ios::trunc) {}

void TxtLogWriter::writeRecord(const PacketSummary& summary) {
    out_ << summary.timestamp << ' '
         << summary.srcMac << " -> " << summary.dstMac
         << " | " << summary.srcIp << ':' << summary.srcPort
         << " -> " << summary.dstIp << ':' << summary.dstPort
         << " | " << summary.protocol
         << " | flags=" << summary.tcpFlags
         << " | len=" << summary.length
         << " | payload_len=" << summary.payloadLength
         << '\n';
    out_.flush();
}

void TxtLogWriter::writeSummary(const TrafficStats& stats) {
    out_ << "\n=== Summary ===\n" << stats.summaryText();
    out_.flush();
}
