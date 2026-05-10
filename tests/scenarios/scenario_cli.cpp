#include "util/CliOptions.h"

#include <iostream>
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

int main() {
    Args args{"app", "--interface", "eth0", "--protocol", "tcp", "--src-ip", "1.2.3.4", "--dst-port", "443"};
    CliOptions options;
    std::string error;
    bool ok = parseCli(static_cast<int>(args.argv.size()), args.argv.data(), options, error);
    std::cout << "ok=" << (ok ? "true" : "false") << " error=" << error << "\n";
    std::cout << "iface=" << options.interfaceName << " protocol=" << static_cast<int>(options.protocol) << "\n";
    if (options.srcIpFilter) {
        std::cout << "src-ip=" << *options.srcIpFilter << "\n";
    }
    if (options.dstPortFilter) {
        std::cout << "dst-port=" << *options.dstPortFilter << "\n";
    }
    return 0;
}

