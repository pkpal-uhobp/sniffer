#include "util/OutputWriters.h"
#include "util/Stats.h"

#include <iostream>

int main() {
    PacketSummary summary;
    summary.timestamp = "2026-01-01 00:00:00.000000";
    summary.srcMac = "aa:bb:cc:dd:ee:ff";
    summary.dstMac = "11:22:33:44:55:66";
    summary.srcIp = "1.1.1.1";
    summary.dstIp = "2.2.2.2";
    summary.protocol = "TCP";
    summary.srcPort = "123";
    summary.dstPort = "456";
    summary.tcpFlags = "SYN";
    summary.length = 64;
    summary.payloadLength = 10;

    TrafficStats stats;
    stats.addPacket(64, 6, "1.1.1.1", "2.2.2.2");

    TxtLogWriter txt("scenario_stats.txt");
    CsvLogWriter csv("scenario_stats.csv");

    txt.writeRecord(summary);
    csv.writeRecord(summary);

    txt.writeSummary(stats);
    csv.writeSummary(stats);

    std::cout << "Wrote scenario_stats.txt and scenario_stats.csv\n";
    return 0;
}
