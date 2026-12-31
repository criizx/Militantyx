#pragma once
#include "militantyx/capture/captured_packet.h"
#include <cstdint>
#include <variant>
namespace militantyx::parsing
{
enum class ParseIssue : std::uint8_t
{
    TruncatedHeader,
    InvalidIpv4,
    InvalidTransport,
    FragmentedIpv4,
    UnsupportedLink,
    UnsupportedEncapsulation,
    UnsupportedNetwork,
    UnsupportedTransport
};
struct ParsedPacket
{
    std::uint64_t timestampNs{};
    std::uint64_t packetIndex{};
    std::uint32_t srcIpv4{};
    std::uint32_t dstIpv4{};
    std::uint16_t srcPort{};
    std::uint16_t dstPort{};
    std::uint16_t ipTotalLength{};
    std::uint8_t protocol{};
    std::uint8_t tcpFlags{};
    bool payloadTruncated{};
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
