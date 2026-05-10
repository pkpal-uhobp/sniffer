#include <catch2/catch_test_macros.hpp>

#include "packet/Packet.h"

#include <pcap.h>

namespace {

class DummyPacket : public Packet {
public:
    DummyPacket(const pcap_pkthdr* header, const uint8_t* data) : Packet(header, data) {}
    bool parse() override { return true; }
};

}

TEST_CASE("Packet copies header length") {
    pcap_pkthdr hdr{};
    hdr.caplen = 4;
    uint8_t data[4] = {1, 2, 3, 4};
    DummyPacket pkt(&hdr, data);
    REQUIRE(pkt.length() == 4);
}

TEST_CASE("Packet copies payload bytes") {
    pcap_pkthdr hdr{};
    hdr.caplen = 3;
    uint8_t data[3] = {9, 8, 7};
    DummyPacket pkt(&hdr, data);
    REQUIRE(pkt.rawPayload().size() == 3);
    REQUIRE(pkt.rawPayload()[0] == 9);
}

TEST_CASE("Packet handles null header") {
    DummyPacket pkt(nullptr, nullptr);
    REQUIRE(pkt.length() == 0);
    REQUIRE(pkt.rawPayload().empty());
}

TEST_CASE("Packet stores timestamp") {
    pcap_pkthdr hdr{};
    hdr.caplen = 1;
    hdr.ts.tv_sec = 123;
    hdr.ts.tv_usec = 456;
    uint8_t data[1] = {0};
    DummyPacket pkt(&hdr, data);
    REQUIRE(pkt.timestamp().tv_sec == 123);
    REQUIRE(pkt.timestamp().tv_usec == 456);
}

TEST_CASE("Packet handles zero length") {
    pcap_pkthdr hdr{};
    hdr.caplen = 0;
    uint8_t data[1] = {0};
    DummyPacket pkt(&hdr, data);
    REQUIRE(pkt.rawPayload().empty());
}

