#include <catch2/catch_test_macros.hpp>

#include "capture/PacketCaptureEngine.h"

TEST_CASE("PacketCaptureEngine startCapture fails without handle") {
    PacketCaptureEngine engine;
    std::string error;
    REQUIRE_FALSE(engine.startCapture(1, nullptr, nullptr, error));
    REQUIRE_FALSE(error.empty());
}

TEST_CASE("PacketCaptureEngine openDumper fails without handle") {
    PacketCaptureEngine engine;
    std::string error;
    REQUIRE(engine.openDumper("dummy.pcap", error) == nullptr);
    REQUIRE_FALSE(error.empty());
}

TEST_CASE("PacketCaptureEngine closeDumper handles null") {
    PacketCaptureEngine engine;
    REQUIRE_NOTHROW(engine.closeDumper(nullptr));
}

TEST_CASE("PacketCaptureEngine listDevices does not throw") {
    std::vector<std::string> devices;
    std::string error;
    REQUIRE_NOTHROW(PacketCaptureEngine::listDevices(devices, error));
}

TEST_CASE("PacketCaptureEngine open fails on invalid device") {
    PacketCaptureEngine engine;
    std::string error;
    REQUIRE_FALSE(engine.open("", 64, false, 1000, error));
    REQUIRE_FALSE(error.empty());
}
