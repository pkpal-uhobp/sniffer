#include <catch2/catch_test_macros.hpp>

#include "app/SnifferApp.h"
#include "capture/PacketCaptureEngine.h"

#include <string>
#include <vector>

namespace {

struct Args {
    std::vector<std::string> storage;
    std::vector<char*> argv;

    explicit Args(std::initializer_list<std::string> args) : storage(args) {
        argv.reserve(storage.size());
        for (auto& s : storage) {
            argv.push_back(s.data());
        }
    }
};

}

TEST_CASE("SnifferApp returns 0 on --help") {
    Args args{"app", "--help"};
    SnifferApp app;
    REQUIRE(app.run(static_cast<int>(args.argv.size()), args.argv.data()) == 0);
}

TEST_CASE("SnifferApp returns 0 on -h") {
    Args args{"app", "-h"};
    SnifferApp app;
    REQUIRE(app.run(static_cast<int>(args.argv.size()), args.argv.data()) == 0);
}

TEST_CASE("SnifferApp returns 1 on unknown argument") {
    Args args{"app", "--unknown"};
    SnifferApp app;
    REQUIRE(app.run(static_cast<int>(args.argv.size()), args.argv.data()) == 1);
}

TEST_CASE("SnifferApp returns 1 when interface missing") {
    Args args{"app"};
    SnifferApp app;
    REQUIRE(app.run(static_cast<int>(args.argv.size()), args.argv.data()) == 1);
}

TEST_CASE("SnifferApp list-interfaces returns based on availability") {
    Args args{"app", "--list-interfaces"};
    SnifferApp app;
    std::vector<std::string> devices;
    std::string error;
    bool ok = PacketCaptureEngine::listDevices(devices, error);
    int code = app.run(static_cast<int>(args.argv.size()), args.argv.data());
    REQUIRE(code == (ok ? 0 : 1));
}
