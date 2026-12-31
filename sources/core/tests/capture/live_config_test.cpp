#include "militantyx/capture/live_packet_source.h"
#include "militantyx/capture/pcap_file_source.h"
#include <catch2/catch_test_macros.hpp>
using namespace militantyx::capture;
TEST_CASE("Live configuration validation does not open interfaces")
{
    LiveCaptureConfig config;
    REQUIRE_THROWS_AS(ValidateLiveConfig(config), CaptureError);
    config.interface = "test-interface";
    REQUIRE_NOTHROW(ValidateLiveConfig(config));
    config.snaplen = 0;
    REQUIRE_THROWS_AS(ValidateLiveConfig(config), CaptureError);
    config.snaplen = 65535;
    config.buffer_bytes = -1;
    REQUIRE_THROWS_AS(ValidateLiveConfig(config), CaptureError);
    config.buffer_bytes = 1024;
    config.interface = std::string("a\0b", 3);
    REQUIRE_THROWS_AS(ValidateLiveConfig(config), CaptureError);
}
TEST_CASE("PacketSource idle and end are distinct outcomes")
{
    PacketRead idle = SourceIdle{};
    PacketRead end = SourceEnd{};
    CHECK(std::holds_alternative<SourceIdle>(idle));
    CHECK_FALSE(std::holds_alternative<SourceEnd>(idle));
    CHECK(std::holds_alternative<SourceEnd>(end));
}
