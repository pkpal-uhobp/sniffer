#pragma once

#include "capture/PacketCaptureEngine.h"
#include "packet/EthernetPacket.h"
#include "util/CliOptions.h"
#include "util/OutputWriters.h"
#include "util/Stats.h"

#include <memory>
#include <vector>

class PacketManager {
public:
    explicit PacketManager(const CliOptions& options);

    int run();
    void requestStop();

#ifdef UNIT_TESTS
    std::string buildBpfForTests() const { return buildBpfFilter(); }
#endif

private:
    static void onPacket(u_char* user, const pcap_pkthdr* header, const u_char* data);
    void handlePacket(const pcap_pkthdr* header, const uint8_t* data);

    std::string buildBpfFilter() const;
    void printPacket(const EthernetPacket& packet, const IPPacket* ipPacket, const TcpUdpPacket* transport,
                     size_t payloadOffset, size_t payloadLength) const;
    void maybeReportStats();
    void writeLog(const EthernetPacket& packet, const IPPacket* ipPacket, const TcpUdpPacket* transport,
                  size_t payloadLength) const;
    void printFinalReport() const;

    CliOptions options_;
    PacketCaptureEngine engine_;
    std::vector<std::unique_ptr<LogWriter>> logWriters_;
    TrafficStats stats_;
    bool interrupted_ = false;
};
