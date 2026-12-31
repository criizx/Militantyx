#pragma once
#include <cstddef>
#include <cstdint>
#include <vector>
namespace militantyx::capture
{
struct CapturedPacket
{
    std::uint64_t timestampNs{};
    std::uint64_t packetIndex{};
    std::uint32_t originalLength{};
    std::vector<std::byte> data;
};
struct SourceMetadata
{
    bool littleEndian{};
    bool nanosecondPrecision{};
    std::uint32_t snaplen{};
    std::uint32_t linkType{};
};
} // namespace militantyx::capture
