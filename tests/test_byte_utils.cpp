#include <catch2/catch_test_macros.hpp>

#include "util/ByteUtils.h"

#include <pcap.h>

TEST_CASE("ByteUtils::formatMac formats zeros") {
    const uint8_t mac[6] = {0, 0, 0, 0, 0, 0};
    REQUIRE(ByteUtils::formatMac(mac) == "00:00:00:00:00:00");
}

TEST_CASE("ByteUtils::formatMac formats ff") {
    const uint8_t mac[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    REQUIRE(ByteUtils::formatMac(mac) == "ff:ff:ff:ff:ff:ff");
}

TEST_CASE("ByteUtils::formatMac formats mixed bytes") {
    const uint8_t mac[6] = {0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc};
    REQUIRE(ByteUtils::formatMac(mac) == "12:34:56:78:9a:bc");
}

TEST_CASE("ByteUtils::formatMac pads single hex digits") {
    const uint8_t mac[6] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06};
    REQUIRE(ByteUtils::formatMac(mac) == "01:02:03:04:05:06");
}

TEST_CASE("ByteUtils::formatMac formats last byte") {
    const uint8_t mac[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01};
    REQUIRE(ByteUtils::formatMac(mac) == "aa:bb:cc:dd:ee:01");
}

TEST_CASE("ByteUtils::formatIPv4 formats zeros") {
    const uint8_t ip[4] = {0, 0, 0, 0};
    REQUIRE(ByteUtils::formatIPv4(ip) == "0.0.0.0");
}

TEST_CASE("ByteUtils::formatIPv4 formats max") {
    const uint8_t ip[4] = {255, 255, 255, 255};
    REQUIRE(ByteUtils::formatIPv4(ip) == "255.255.255.255");
}

TEST_CASE("ByteUtils::formatIPv4 formats private address") {
    const uint8_t ip[4] = {192, 168, 1, 10};
    REQUIRE(ByteUtils::formatIPv4(ip) == "192.168.1.10");
}

TEST_CASE("ByteUtils::formatIPv4 formats loopback") {
    const uint8_t ip[4] = {127, 0, 0, 1};
    REQUIRE(ByteUtils::formatIPv4(ip) == "127.0.0.1");
}

TEST_CASE("ByteUtils::formatIPv4 formats mixed") {
    const uint8_t ip[4] = {10, 0, 255, 1};
    REQUIRE(ByteUtils::formatIPv4(ip) == "10.0.255.1");
}

TEST_CASE("ByteUtils::formatTimestamp includes usec") {
    timeval tv{};
    tv.tv_sec = 0;
    tv.tv_usec = 1;
    auto ts = ByteUtils::formatTimestamp(tv);
    REQUIRE(ts.size() == 26);
    REQUIRE(ts[19] == '.');
}

TEST_CASE("ByteUtils::formatTimestamp formats zeros usec") {
    timeval tv{};
    tv.tv_sec = 1;
    tv.tv_usec = 0;
    auto ts = ByteUtils::formatTimestamp(tv);
    REQUIRE(ts.size() == 26);
    REQUIRE(ts.substr(ts.size() - 6) == "000000");
}

TEST_CASE("ByteUtils::formatTimestamp formats large usec") {
    timeval tv{};
    tv.tv_sec = 1;
    tv.tv_usec = 999999;
    auto ts = ByteUtils::formatTimestamp(tv);
    REQUIRE(ts.substr(ts.size() - 6) == "999999");
}

TEST_CASE("ByteUtils::formatTimestamp has date separators") {
    timeval tv{};
    tv.tv_sec = 1;
    tv.tv_usec = 123;
    auto ts = ByteUtils::formatTimestamp(tv);
    REQUIRE(ts[4] == '-');
    REQUIRE(ts[7] == '-');
    REQUIRE(ts[10] == ' ');
    REQUIRE(ts[13] == ':');
    REQUIRE(ts[16] == ':');
}

TEST_CASE("ByteUtils::formatTimestamp is stable length") {
    timeval tv{};
    tv.tv_sec = 100;
    tv.tv_usec = 42;
    REQUIRE(ByteUtils::formatTimestamp(tv).size() == 26);
}

TEST_CASE("ByteUtils::hexDump handles empty") {
    const uint8_t data[] = {0};
    REQUIRE(ByteUtils::hexDump(data, 0).empty());
}

TEST_CASE("ByteUtils::hexDump formats single byte") {
    const uint8_t data[] = {0x0f};
    REQUIRE(ByteUtils::hexDump(data, 1) == "0f");
}

TEST_CASE("ByteUtils::hexDump formats multiple bytes") {
    const uint8_t data[] = {0x00, 0x10, 0xff};
    REQUIRE(ByteUtils::hexDump(data, 3) == "00 10 ff");
}

TEST_CASE("ByteUtils::hexDump preserves order") {
    const uint8_t data[] = {0xaa, 0xbb, 0xcc};
    REQUIRE(ByteUtils::hexDump(data, 3) == "aa bb cc");
}

TEST_CASE("ByteUtils::hexDump uses lowercase") {
    const uint8_t data[] = {0xAB};
    REQUIRE(ByteUtils::hexDump(data, 1) == "ab");
}

TEST_CASE("ByteUtils::asciiDump handles empty") {
    const uint8_t data[] = {0};
    REQUIRE(ByteUtils::asciiDump(data, 0).empty());
}

TEST_CASE("ByteUtils::asciiDump keeps printable") {
    const uint8_t data[] = {'A', 'b', '3', ' '};
    REQUIRE(ByteUtils::asciiDump(data, 4) == "Ab3 ");
}

TEST_CASE("ByteUtils::asciiDump replaces control") {
    const uint8_t data[] = {0x00, 0x1f, 0x7f};
    REQUIRE(ByteUtils::asciiDump(data, 3) == "...");
}

TEST_CASE("ByteUtils::asciiDump keeps punctuation") {
    const uint8_t data[] = {'[', ']', '{', '}'};
    REQUIRE(ByteUtils::asciiDump(data, 4) == "[]{}");
}

TEST_CASE("ByteUtils::asciiDump replaces high bytes") {
    const uint8_t data[] = {0x80, 0x90, 0xff};
    REQUIRE(ByteUtils::asciiDump(data, 3) == "...");
}
