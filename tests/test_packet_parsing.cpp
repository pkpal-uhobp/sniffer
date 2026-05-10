#include <catch2/catch_test_macros.hpp>

#include "packet/EthernetPacket.h"
#include "packet/IPPacket.h"
#include "packet/TcpUdpPacket.h"

#include <pcap.h>

namespace {

pcap_pkthdr makeHeader(uint32_t caplen) {
    pcap_pkthdr hdr{};
    hdr.caplen = caplen;
    hdr.len = caplen;
    hdr.ts.tv_sec = 1;
    hdr.ts.tv_usec = 2;
    return hdr;
}

std::vector<uint8_t> buildEtherIpv4(uint8_t proto, const std::vector<uint8_t>& l4) {
    std::vector<uint8_t> buf;
    buf.resize(14 + 20 + l4.size());
    for (int i = 0; i < 6; ++i) {
        buf[i] = static_cast<uint8_t>(i + 1);
        buf[i + 6] = static_cast<uint8_t>(10 + i);
    }
    buf[12] = 0x08;
    buf[13] = 0x00;

    size_t ip = 14;
    buf[ip + 0] = 0x45;
    uint16_t totalLen = static_cast<uint16_t>(20 + l4.size());
    buf[ip + 2] = static_cast<uint8_t>((totalLen >> 8) & 0xff);
    buf[ip + 3] = static_cast<uint8_t>(totalLen & 0xff);
    buf[ip + 8] = 64;
    buf[ip + 9] = proto;
    buf[ip + 12] = 192;
    buf[ip + 13] = 168;
    buf[ip + 14] = 0;
    buf[ip + 15] = 1;
    buf[ip + 16] = 192;
    buf[ip + 17] = 168;
    buf[ip + 18] = 0;
    buf[ip + 19] = 2;

    std::copy(l4.begin(), l4.end(), buf.begin() + 14 + 20);
    return buf;
}

std::vector<uint8_t> buildTcp() {
    std::vector<uint8_t> tcp(20, 0);
    tcp[0] = 0x00;
    tcp[1] = 0x50;
    tcp[2] = 0x01;
    tcp[3] = 0xbb;
    tcp[12] = 0x50;
    tcp[13] = 0x18;
    return tcp;
}

std::vector<uint8_t> buildUdp() {
    std::vector<uint8_t> udp(8, 0);
    udp[0] = 0x13;
    udp[1] = 0x88;
    udp[2] = 0x00;
    udp[3] = 0x35;
    return udp;
}

std::vector<uint8_t> buildIcmp() {
    std::vector<uint8_t> icmp(8, 0);
    icmp[0] = 8;
    icmp[1] = 0;
    return icmp;
}

}

TEST_CASE("EthernetPacket parse fails on short frame") {
    pcap_pkthdr hdr = makeHeader(5);
    uint8_t data[5] = {0};
    EthernetPacket packet(&hdr, data);
    REQUIRE_FALSE(packet.parse());
}

TEST_CASE("EthernetPacket parse succeeds on non-ip") {
    std::vector<uint8_t> buf(14, 0);
    buf[12] = 0x08;
    buf[13] = 0x06;
    pcap_pkthdr hdr = makeHeader(static_cast<uint32_t>(buf.size()));
    EthernetPacket packet(&hdr, buf.data());
    REQUIRE(packet.parse());
    REQUIRE(packet.ipPacket() == nullptr);
}

TEST_CASE("EthernetPacket parse exposes macs") {
    auto buf = buildEtherIpv4(6, buildTcp());
    pcap_pkthdr hdr = makeHeader(static_cast<uint32_t>(buf.size()));
    EthernetPacket packet(&hdr, buf.data());
    REQUIRE(packet.parse());
    REQUIRE(packet.srcMac() == "0a:0b:0c:0d:0e:0f");
    REQUIRE(packet.dstMac() == "01:02:03:04:05:06");
}

TEST_CASE("IPPacket parse fails on short header") {
    uint8_t data[10] = {0};
    IPPacket ip(data, sizeof(data), 0);
    REQUIRE_FALSE(ip.parse());
}

TEST_CASE("IPPacket parse fails on non-ipv4") {
    uint8_t data[20] = {0};
    data[0] = 0x65;
    IPPacket ip(data, sizeof(data), 0);
    REQUIRE_FALSE(ip.parse());
}

TEST_CASE("IPPacket parse accepts valid header") {
    auto buf = buildEtherIpv4(6, buildTcp());
    IPPacket ip(buf.data() + 14, buf.size() - 14, 14);
    REQUIRE(ip.parse());
    REQUIRE(ip.srcIp() == "192.168.0.1");
    REQUIRE(ip.dstIp() == "192.168.0.2");
    REQUIRE(ip.protocol() == 6);
}

TEST_CASE("TcpUdpPacket parse tcp sets ports") {
    auto tcp = buildTcp();
    TcpUdpPacket pkt(tcp.data(), tcp.size(), 34, 6, tcp.size());
    REQUIRE(pkt.parse());
    REQUIRE(pkt.srcPort() == 80);
    REQUIRE(pkt.dstPort() == 443);
}

TEST_CASE("TcpUdpPacket parse tcp rejects short") {
    uint8_t data[5] = {0};
    TcpUdpPacket pkt(data, sizeof(data), 34, 6, sizeof(data));
    REQUIRE_FALSE(pkt.parse());
}

TEST_CASE("TcpUdpPacket parse tcp rejects bad data offset") {
    auto tcp = buildTcp();
    tcp[12] = 0xF0;
    TcpUdpPacket pkt(tcp.data(), tcp.size(), 34, 6, tcp.size());
    REQUIRE_FALSE(pkt.parse());
}

TEST_CASE("TcpUdpPacket parse udp sets ports") {
    auto udp = buildUdp();
    TcpUdpPacket pkt(udp.data(), udp.size(), 34, 17, udp.size());
    REQUIRE(pkt.parse());
    REQUIRE(pkt.srcPort() == 5000);
    REQUIRE(pkt.dstPort() == 53);
}

TEST_CASE("TcpUdpPacket parse udp rejects short") {
    uint8_t data[4] = {0};
    TcpUdpPacket pkt(data, sizeof(data), 34, 17, sizeof(data));
    REQUIRE_FALSE(pkt.parse());
}

TEST_CASE("TcpUdpPacket parse icmp sets payload") {
    auto icmp = buildIcmp();
    TcpUdpPacket pkt(icmp.data(), icmp.size(), 34, 1, icmp.size());
    REQUIRE(pkt.parse());
    REQUIRE(pkt.payloadLength() == 0);
}

TEST_CASE("EthernetPacket parse builds transport") {
    auto buf = buildEtherIpv4(6, buildTcp());
    pcap_pkthdr hdr = makeHeader(static_cast<uint32_t>(buf.size()));
    EthernetPacket packet(&hdr, buf.data());
    REQUIRE(packet.parse());
    auto ip = packet.ipPacket();
    REQUIRE(ip != nullptr);
    auto transport = ip->transportPacket();
    REQUIRE(transport != nullptr);
    REQUIRE(transport->protocol() == 6);
}
