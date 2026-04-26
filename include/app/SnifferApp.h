#pragma once

#include "util/CliOptions.h"

class SnifferApp {
public:
    int run(int argc, char** argv);

private:
    bool showInterfaces() const;
    bool ensureAdmin() const;
};

