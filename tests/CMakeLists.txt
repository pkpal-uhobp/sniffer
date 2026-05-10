add_executable(unit_tests
        test_admin_check.cpp
        test_byte_utils.cpp
        test_capture_engine.cpp
        test_cli_options.cpp
        test_output_writers.cpp
        test_packet_base.cpp
        test_packet_manager.cpp
        test_packet_parsing.cpp
        test_sniffer_app.cpp
        test_stats.cpp
)

target_link_libraries(unit_tests PRIVATE Catch2::Catch2WithMain sniffer_lib)

target_compile_definitions(unit_tests PRIVATE UNIT_TESTS)

set_target_properties(unit_tests PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests"
        RUNTIME_OUTPUT_DIRECTORY_DEBUG "${CMAKE_BINARY_DIR}/tests"
        RUNTIME_OUTPUT_DIRECTORY_RELEASE "${CMAKE_BINARY_DIR}/tests"
)

include(Catch)
catch_discover_tests(unit_tests)

add_executable(scenario_cli scenarios/scenario_cli.cpp)
target_link_libraries(scenario_cli PRIVATE sniffer_lib)

add_executable(scenario_packets scenarios/scenario_packets.cpp)
target_link_libraries(scenario_packets PRIVATE sniffer_lib)

add_executable(scenario_stats scenarios/scenario_stats.cpp)
target_link_libraries(scenario_stats PRIVATE sniffer_lib)

add_executable(scenario_export scenarios/scenario_export.cpp)
target_link_libraries(scenario_export PRIVATE sniffer_lib)

set_target_properties(scenario_cli scenario_packets scenario_stats scenario_export PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests/scenarios"
        RUNTIME_OUTPUT_DIRECTORY_DEBUG "${CMAKE_BINARY_DIR}/tests/scenarios"
        RUNTIME_OUTPUT_DIRECTORY_RELEASE "${CMAKE_BINARY_DIR}/tests/scenarios"
)


