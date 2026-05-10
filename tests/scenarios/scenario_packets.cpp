#include "packet/EthernetPacket.h"

#include <iostream>
#include <pcap.h>
#include <vector>

namespace {

pcap_pkthdr makeHeader(uint32_t caplen) {
    pcap_pkthdr hdr{};
    hdr.caplen = caplen;
    hdr.len = caplen;
    hdr.ts.tv_sec = 1;
    hdr.ts.tv_usec = 2;
    return hdr;
}

std::vector<uint8_t> buildTcpFrame() {
    std::vector<uint8_t> buf(14 + 20 + 20, 0);
    for (int i = 0; i < 6; ++i) {
        buf[i] = static_cast<uint8_t>(i + 1);
        buf[i + 6] = static_cast<uint8_t>(10 + i);
    }
    buf[12] = 0x08;
    buf[13] = 0x00;
    size_t ip = 14;
    buf[ip + 0] = 0x45;
    uint16_t totalLen = 40;
    buf[ip + 2] = static_cast<uint8_t>((totalLen >> 8) & 0xff);
    buf[ip + 3] = static_cast<uint8_t>(totalLen & 0xff);
    buf[ip + 8] = 64;
    buf[ip + 9] = 6;
    buf[ip + 12] = 10;
    buf[ip + 13] = 0;
    buf[ip + 14] = 0;
    buf[ip + 15] = 1;
    buf[ip + 16] = 10;
    buf[ip + 17] = 0;
    buf[ip + 18] = 0;
    buf[ip + 19] = 2;

    size_t tcp = 14 + 20;
    buf[tcp + 0] = 0x00;
    buf[tcp + 1] = 0x50;
    buf[tcp + 2] = 0x01;
    buf[tcp + 3] = 0xbb;
    buf[tcp + 12] = 0x50;
    buf[tcp + 13] = 0x18;
    return buf;
}

}

int main() {
    auto frame = buildTcpFrame();
    pcap_pkthdr hdr = makeHeader(static_cast<uint32_t>(frame.size()));
    EthernetPacket packet(&hdr, frame.data());
    if (!packet.parse()) {
        std::cout << "parse failed\n";
        return 1;
    }
    auto ip = packet.ipPacket();
    if (!ip) {
        std::cout << "no ip\n";
        return 1;
    }
    auto l4 = ip->transportPacket();
    std::cout << "src-mac=" << packet.srcMac() << " dst-mac=" << packet.dstMac() << "\n";
    std::cout << "src-ip=" << ip->srcIp() << " dst-ip=" << ip->dstIp() << " proto=" << static_cast<int>(ip->protocol()) << "\n";
    if (l4) {
        std::cout << "src-port=" << l4->srcPort() << " dst-port=" << l4->dstPort() << " flags=" << l4->flagsToString() << "\n";
    }
    return 0;
}
