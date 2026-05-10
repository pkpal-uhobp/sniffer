#include <catch2/catch_test_macros.hpp>

#include "core/PacketManager.h"

TEST_CASE("PacketManager builds empty filter") {
    CliOptions options;
    PacketManager manager(options);
    REQUIRE(manager.buildBpfForTests().empty());
}

TEST_CASE("PacketManager builds protocol filter") {
    CliOptions options;
    options.protocol = ProtocolFilter::Tcp;
    PacketManager manager(options);
    REQUIRE(manager.buildBpfForTests() == "tcp");
}

TEST_CASE("PacketManager builds src and dst ip filter") {
    CliOptions options;
    options.srcIpFilter = "1.1.1.1";
    options.dstIpFilter = "2.2.2.2";
    PacketManager manager(options);
    REQUIRE(manager.buildBpfForTests() == "src host 1.1.1.1 and dst host 2.2.2.2");
}

TEST_CASE("PacketManager builds port filters") {
    CliOptions options;
    options.srcPortFilter = 1234;
    options.dstPortFilter = 80;
    PacketManager manager(options);
    REQUIRE(manager.buildBpfForTests() == "src port 1234 and dst port 80");
}

TEST_CASE("PacketManager builds combined filter") {
    CliOptions options;
    options.protocol = ProtocolFilter::Udp;
    options.srcIpFilter = "10.0.0.1";
    options.dstPortFilter = 53;
    PacketManager manager(options);
    REQUIRE(manager.buildBpfForTests() == "udp and src host 10.0.0.1 and dst port 53");
}

TEST_CASE("PacketManager ignores ports for icmp") {
    CliOptions options;
    options.protocol = ProtocolFilter::Icmp;
    options.srcPortFilter = 1;
    options.dstPortFilter = 2;
    PacketManager manager(options);
    REQUIRE(manager.buildBpfForTests() == "icmp");
}
