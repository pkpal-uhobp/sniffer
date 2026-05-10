#include "util/Stats.h"

#include <iostream>

int main() {
    TrafficStats stats;
    stats.addPacket(100, 6, "1.1.1.1", "2.2.2.2");
    stats.addPacket(200, 17, "1.1.1.1", "3.3.3.3");
    stats.addPacket(50, 1, "4.4.4.4", "1.1.1.1");

    std::cout << "Summary:\n";
    std::cout << stats.summaryText();

    auto metrics = stats.summaryMetrics();
    for (const auto& m : metrics) {
        std::cout << m.first << "=" << m.second << "\n";
    }
    return 0;
}
