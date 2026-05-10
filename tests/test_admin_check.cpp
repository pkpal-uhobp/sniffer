#include <catch2/catch_test_macros.hpp>

#include "util/AdminCheck.h"

#include <type_traits>

TEST_CASE("AdminCheck returns a bool") {
    auto elevated = AdminCheck::isElevated();
    REQUIRE(std::is_same_v<decltype(elevated), bool>);
}

TEST_CASE("AdminCheck is stable across calls") {
    bool first = AdminCheck::isElevated();
    bool second = AdminCheck::isElevated();
    REQUIRE(first == second);
}

TEST_CASE("AdminCheck can be called multiple times") {
    CHECK_NOTHROW(AdminCheck::isElevated());
    CHECK_NOTHROW(AdminCheck::isElevated());
    CHECK_NOTHROW(AdminCheck::isElevated());
}

TEST_CASE("AdminCheck does not throw") {
    REQUIRE_NOTHROW(AdminCheck::isElevated());
}

TEST_CASE("AdminCheck returns consistent type") {
    auto value = AdminCheck::isElevated();
    REQUIRE(std::is_same_v<decltype(value), bool>);
}
