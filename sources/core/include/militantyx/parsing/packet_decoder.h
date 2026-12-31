#pragma once
#include "militantyx/capture/captured_packet.h"
#include <cstdint>
#include <variant>
namespace militantyx::parsing
{
enum class ParseIssue : std::uint8_t
{
    truncated_header,
    invalid_ipv4,
    invalid_transport,
    fragmented_ipv4,
    unsupported_link,
    unsupported_encapsulation,
    unsupported_network,
    unsupported_transport
};
struct ParsedPacket
{
    std::uint64_t timestamp_ns{};
    std::uint64_t packet_index{};
    std::uint32_t src_ipv4{};
    std::uint32_t dst_ipv4{};
    std::uint16_t src_port{};
    std::uint16_t dst_port{};
    std::uint16_t ip_total_length{};
    std::uint8_t protocol{};
    std::uint8_t tcp_flags{};
    bool payload_truncated{};
};
using ParseResult = std::variant<ParsedPacket, ParseIssue>;
// PCAP LINKTYPE_* values accepted by the decoder.
inline constexpr std::uint32_t kLinkTypeEthernet = 1;
inline constexpr std::uint32_t kLinkTypeLinuxSll = 113;
inline constexpr std::uint32_t kLinkTypeLinuxSll2 = 276;
[[nodiscard]] bool IsSupportedLinkType(std::uint32_t linkType) noexcept;
[[nodiscard]] ParseResult DecodePacket(const capture::CapturedPacket &packet,
                                       std::uint32_t linkType = kLinkTypeEthernet);
[[nodiscard]] bool IsOutsideScope(ParseIssue issue) noexcept;
} // namespace militantyx::parsing
