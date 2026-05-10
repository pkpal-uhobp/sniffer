#include <catch2/catch_test_macros.hpp>

#include "util/CliOptions.h"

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

TEST_CASE("parseCli returns false on help") {
    Args args{"app", "--help"};
    CliOptions options;
    std::string error;
    REQUIRE_FALSE(parseCli(static_cast<int>(args.argv.size()), args.argv.data(), options, error));
    REQUIRE(error.empty());
}

TEST_CASE("parseCli sets list interfaces") {
    Args args{"app", "--list-interfaces"};
    CliOptions options;
    std::string error;
    REQUIRE(parseCli(static_cast<int>(args.argv.size()), args.argv.data(), options, error));
    REQUIRE(options.listInterfaces);
}

TEST_CASE("parseCli sets interface name") {
    Args args{"app", "--interface", "eth0"};
    CliOptions options;
    std::string error;
    REQUIRE(parseCli(static_cast<int>(args.argv.size()), args.argv.data(), options, error));
    REQUIRE(options.interfaceName == "eth0");
}

TEST_CASE("parseCli sets iface alias") {
    Args args{"app", "--iface", "eth1"};
    CliOptions options;
    std::string error;
    REQUIRE(parseCli(static_cast<int>(args.argv.size()), args.argv.data(), options, error));
    REQUIRE(options.interfaceName == "eth1");
}

TEST_CASE("parseCli handles protocol tcp") {
    Args args{"app", "--protocol", "tcp"};
    CliOptions options;
    std::string error;
    REQUIRE(parseCli(static_cast<int>(args.argv.size()), args.argv.data(), options, error));
    REQUIRE(options.protocol == ProtocolFilter::Tcp);
}

TEST_CASE("parseCli handles protocol udp") {
    Args args{"app", "--protocol", "udp"};
    CliOptions options;
    std::string error;
    REQUIRE(parseCli(static_cast<int>(args.argv.size()), args.argv.data(), options, error));
    REQUIRE(options.protocol == ProtocolFilter::Udp);
}

TEST_CASE("parseCli handles protocol icmp") {
    Args args{"app", "--protocol", "icmp"};
    CliOptions options;
    std::string error;
    REQUIRE(parseCli(static_cast<int>(args.argv.size()), args.argv.data(), options, error));
    REQUIRE(options.protocol == ProtocolFilter::Icmp);
}

TEST_CASE("parseCli rejects unknown protocol") {
    Args args{"app", "--protocol", "foo"};
    CliOptions options;
    std::string error;
    REQUIRE_FALSE(parseCli(static_cast<int>(args.argv.size()), args.argv.data(), options, error));
    REQUIRE_FALSE(error.empty());
}

TEST_CASE("parseCli sets src and dst ip") {
    Args args{"app", "--src-ip", "1.2.3.4", "--dst-ip", "5.6.7.8"};
    CliOptions options;
    std::string error;
    REQUIRE(parseCli(static_cast<int>(args.argv.size()), args.argv.data(), options, error));
    REQUIRE(options.srcIpFilter == "1.2.3.4");
    REQUIRE(options.dstIpFilter == "5.6.7.8");
}

TEST_CASE("parseCli sets src and dst port") {
    Args args{"app", "--src-port", "123", "--dst-port", "456"};
    CliOptions options;
    std::string error;
    REQUIRE(parseCli(static_cast<int>(args.argv.size()), args.argv.data(), options, error));
    REQUIRE(options.srcPortFilter == 123);
    REQUIRE(options.dstPortFilter == 456);
}

TEST_CASE("parseCli rejects invalid src port") {
    Args args{"app", "--src-port", "99999"};
    CliOptions options;
    std::string error;
    REQUIRE_FALSE(parseCli(static_cast<int>(args.argv.size()), args.argv.data(), options, error));
}

TEST_CASE("parseCli rejects invalid dst port") {
    Args args{"app", "--dst-port", "-1"};
    CliOptions options;
    std::string error;
    REQUIRE_FALSE(parseCli(static_cast<int>(args.argv.size()), args.argv.data(), options, error));
}

TEST_CASE("parseCli handles payload formats") {
    {
        Args args{"app", "--payload", "hex"};
        CliOptions options;
        std::string error;
        REQUIRE(parseCli(static_cast<int>(args.argv.size()), args.argv.data(), options, error));
        REQUIRE(options.payloadFormat == PayloadFormat::Hex);
    }
    {
        Args args{"app", "--payload", "ascii"};
        CliOptions options;
        std::string error;
        REQUIRE(parseCli(static_cast<int>(args.argv.size()), args.argv.data(), options, error));
        REQUIRE(options.payloadFormat == PayloadFormat::Ascii);
    }
    {
        Args args{"app", "--payload", "none"};
        CliOptions options;
        std::string error;
        REQUIRE(parseCli(static_cast<int>(args.argv.size()), args.argv.data(), options, error));
        REQUIRE(options.payloadFormat == PayloadFormat::None);
    }
}

TEST_CASE("parseCli rejects invalid payload format") {
    Args args{"app", "--payload", "bin"};
    CliOptions options;
    std::string error;
    REQUIRE_FALSE(parseCli(static_cast<int>(args.argv.size()), args.argv.data(), options, error));
}

TEST_CASE("parseCli sets export paths") {
    Args args{"app", "--export", "out.txt", "--export-csv", "out.csv"};
    CliOptions options;
    std::string error;
    REQUIRE(parseCli(static_cast<int>(args.argv.size()), args.argv.data(), options, error));
    REQUIRE(options.exportTxtFile == "out.txt");
    REQUIRE(options.exportCsvFile == "out.csv");
}

TEST_CASE("parseCli sets counts and lengths") {
    Args args{"app", "--count", "10", "--snaplen", "512", "--timeout", "200", "--payload-len", "64"};
    CliOptions options;
    std::string error;
    REQUIRE(parseCli(static_cast<int>(args.argv.size()), args.argv.data(), options, error));
    REQUIRE(options.packetCount == 10);
    REQUIRE(options.snapLen == 512);
    REQUIRE(options.timeoutMs == 200);
    REQUIRE(options.payloadLen == 64);
}

TEST_CASE("parseCli handles no-promisc") {
    Args args{"app", "--no-promisc"};
    CliOptions options;
    std::string error;
    REQUIRE(parseCli(static_cast<int>(args.argv.size()), args.argv.data(), options, error));
    REQUIRE(options.promiscuous == false);
}

TEST_CASE("parseCli rejects unknown argument") {
    Args args{"app", "--unknown"};
    CliOptions options;
    std::string error;
    REQUIRE_FALSE(parseCli(static_cast<int>(args.argv.size()), args.argv.data(), options, error));
    REQUIRE_FALSE(error.empty());
}
