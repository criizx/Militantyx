#pragma once
#include <cstddef>
#include <cstdint>
#include <vector>
namespace militantyx::capture
{
struct CapturedPacket
{
    std::uint64_t timestamp_ns{};
    std::uint64_t packet_index{};
    std::uint32_t original_length{};
    std::vector<std::byte> data;
};
struct SourceMetadata
{
    bool little_endian{};
    bool nanosecond_precision{};
    std::uint32_t snaplen{};
    std::uint32_t link_type{};
};
} // namespace militantyx::capture
