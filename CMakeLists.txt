cmake_minimum_required(VERSION 3.25)

project(militantyx VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(spdlog CONFIG REQUIRED)

add_library(militantyx_logger
    sources/core/src/logging/logger.cpp
)
add_library(militantyx::Logger ALIAS militantyx_logger)

target_include_directories(militantyx_logger
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/sources/core/include/militantyx/logging
)

target_link_libraries(militantyx_logger
    PUBLIC
        spdlog::spdlog
)

if(MSVC)
    target_compile_options(militantyx_logger PRIVATE /W4 /permissive-)
else()
    target_compile_options(militantyx_logger PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_library(militantyx_capture sources/core/src/capture/pcap_file_source.cpp
    sources/core/src/parsing/packet_decoder.cpp
    sources/core/src/flow/flow_table.cpp)
add_library(militantyx::Capture ALIAS militantyx_capture)
target_include_directories(militantyx_capture PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/sources/core/include)
if(MSVC)
    target_compile_options(militantyx_capture PRIVATE /W4 /permissive-)
else()
    target_compile_options(militantyx_capture PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_library(militantyx_graph
    sources/core/src/graph/sha256.cpp
    sources/core/src/graph/target_matcher.cpp
    sources/core/src/graph/window_graph.cpp
    sources/core/src/graph/exporter.cpp)
add_library(militantyx::Graph ALIAS militantyx_graph)
target_link_libraries(militantyx_graph PUBLIC militantyx::Capture)
if(MSVC)
    target_compile_options(militantyx_graph PRIVATE /W4 /permissive-)
else()
    target_compile_options(militantyx_graph PRIVATE -Wall -Wextra -Wpedantic)
endif()

option(MILITANTYX_ENABLE_LIVE "Build libpcap live capture adapter" OFF)
if(MILITANTYX_ENABLE_LIVE)
    find_library(PCAP_LIBRARY NAMES pcap REQUIRED)
    add_library(militantyx_live sources/core/src/capture/live_packet_source.cpp)
    target_link_libraries(militantyx_live PUBLIC militantyx::Capture PRIVATE ${PCAP_LIBRARY})
endif()

add_executable(militantyx sources/core/src/app/main.cpp)
target_link_libraries(militantyx PRIVATE militantyx::Logger militantyx::Graph)
if(MILITANTYX_ENABLE_LIVE)
    target_link_libraries(militantyx PRIVATE militantyx_live)
    target_compile_definitions(militantyx PRIVATE MILITANTYX_ENABLE_LIVE=1)
endif()

include(CTest)

if(BUILD_TESTING)
    find_package(Python3 COMPONENTS Interpreter REQUIRED)
    add_test(NAME cli_offline COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/sources/core/tests/app/test_cli.py $<TARGET_FILE:militantyx>)
    find_package(Catch2 3 CONFIG REQUIRED)
    include(Catch)

    add_executable(logger_smoke_test
        sources/core/tests/logging/logger_smoke_test.cpp
    )
    target_link_libraries(logger_smoke_test PRIVATE militantyx::Logger)
    add_test(NAME logger_smoke_test COMMAND logger_smoke_test)

    add_executable(pcap_file_source_test
        sources/core/tests/capture/pcap_file_source_test.cpp
    )
    target_link_libraries(pcap_file_source_test
        PRIVATE
            Catch2::Catch2WithMain
            militantyx::Capture
    )
    catch_discover_tests(pcap_file_source_test)
    add_executable(packet_decoder_test sources/core/tests/parsing/packet_decoder_test.cpp)
    target_link_libraries(packet_decoder_test PRIVATE Catch2::Catch2WithMain militantyx::Capture)
    catch_discover_tests(packet_decoder_test)
    add_executable(flow_table_test sources/core/tests/flow/flow_table_test.cpp)
    target_link_libraries(flow_table_test PRIVATE Catch2::Catch2WithMain militantyx::Capture)
    catch_discover_tests(flow_table_test)
    add_executable(acceptance_parser_test sources/core/tests/parsing/acceptance_parser_test.cpp)
    target_link_libraries(acceptance_parser_test PRIVATE Catch2::Catch2WithMain militantyx::Capture)
    catch_discover_tests(acceptance_parser_test)
    add_executable(acceptance_flow_test sources/core/tests/flow/acceptance_flow_test.cpp)
    target_link_libraries(acceptance_flow_test PRIVATE Catch2::Catch2WithMain militantyx::Capture)
    catch_discover_tests(acceptance_flow_test)
    add_executable(window_graph_test sources/core/tests/graph/window_graph_test.cpp)
    target_link_libraries(window_graph_test PRIVATE Catch2::Catch2WithMain militantyx::Graph)
    catch_discover_tests(window_graph_test)
    if(MILITANTYX_ENABLE_LIVE)
        add_executable(live_config_test sources/core/tests/capture/live_config_test.cpp)
        target_link_libraries(live_config_test PRIVATE militantyx_live Catch2::Catch2WithMain)
        catch_discover_tests(live_config_test)
    endif()
endif()
