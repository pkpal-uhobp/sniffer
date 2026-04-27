#include "app/SnifferApp.h"

#include "capture/PacketCaptureEngine.h"
#include "core/PacketManager.h"
#include "util/AdminCheck.h"
#include "util/CliOptions.h"

#include <iostream>
#include <vector>

int SnifferApp::run(int argc, char** argv) {
    CliOptions options;
    std::string error;
    if (!parseCli(argc, argv, options, error)) {
        if (!error.empty()) {
            std::cerr << "Error: " << error << "\n";
        }
        printUsage();
        return error.empty() ? 0 : 1;
    }

    if (options.listInterfaces) {
        return showInterfaces() ? 0 : 1;
    }

    if (!ensureAdmin()) {
        return 1;
    }

    if (options.interfaceName.empty()) {
        std::cerr << "Error: --interface is required\n";
        printUsage();
        return 1;
    }

    PacketManager manager(options);
    return manager.run();
}

bool SnifferApp::showInterfaces() const {
    std::vector<std::string> devices;
    std::string error;
    if (!PacketCaptureEngine::listDevices(devices, error)) {
        std::cerr << "Failed to list interfaces: " << error << "\n";
        return false;
    }

    std::cout << "Available interfaces:\n";
    for (const auto& dev : devices) {
        std::cout << "  " << dev << "\n";
    }
    return true;
}

bool SnifferApp::ensureAdmin() const {
    if (!AdminCheck::isElevated()) {
        std::cerr << "Error: Administrator/root privileges are required to capture packets.\n"
                  << "Windows: run PowerShell as Administrator.\n"
                  << "Linux: use sudo ./target_exec --interface <name>\n";
        return false;
    }
    return true;
}

