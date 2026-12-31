#include "militantyx/parsing/packet_decoder.h"
#include <span>
namespace militantyx::parsing
{
namespace
{
std::uint32_t ReadNetwork(std::span<const std::byte> bytes)
{
    std::uint32_t value{};
    for (const auto byte : bytes)
    {
        value = (value << 8U) | std::to_integer<std::uint32_t>(byte);
    }
    return value;
}
} // namespace
bool IsOutsideScope(ParseIssue issue) noexcept
{
    return issue == ParseIssue::unsupported_link || issue == ParseIssue::unsupported_encapsulation ||
           issue == ParseIssue::unsupported_network || issue == ParseIssue::unsupported_transport;
}
bool IsSupportedLinkType(std::uint32_t linkType) noexcept
{
    return linkType == kLinkTypeEthernet || linkType == kLinkTypeLinuxSll || linkType == kLinkTypeLinuxSll2;
}
ParseResult DecodePacket(const capture::CapturedPacket &packet, std::uint32_t linkType)
{
    if (!IsSupportedLinkType(linkType))
    {
        return ParseIssue::unsupported_link;
    }
    const std::span bytes(packet.data);
    // Offset of the EtherType field and of the payload behind the link-layer header.
    const std::size_t typeOffset = linkType == kLinkTypeEthernet ? 12 : linkType == kLinkTypeLinuxSll ? 14 : 0;
    std::size_t networkOffset = linkType == kLinkTypeEthernet ? 14 : linkType == kLinkTypeLinuxSll ? 16 : 20;
    if (bytes.size() < networkOffset)
    {
        return ParseIssue::truncated_header;
    }
    auto etherType = ReadNetwork(bytes.subspan(typeOffset, 2));
    if (etherType == 0x8100)
    {
        // Exactly one 802.1Q tag; the VLAN ID is ignored (hosts are identified by IPv4 only).
        if (bytes.size() < networkOffset + 4)
        {
            return ParseIssue::truncated_header;
        }
        etherType = ReadNetwork(bytes.subspan(networkOffset + 2, 2));
        networkOffset += 4;
        if (etherType == 0x8100 || etherType == 0x88a8)
        {
            return ParseIssue::unsupported_encapsulation;
        }
    }
    else if (etherType == 0x88a8)
    {
        return ParseIssue::unsupported_encapsulation;
    }
    if (etherType != 0x0800)
    {
        return ParseIssue::unsupported_network;
    }
    const auto ip = bytes.subspan(networkOffset);
    if (ip.size() < 20)
    {
        return ParseIssue::truncated_header;
    }
    const auto versionIhl = std::to_integer<unsigned>(ip[0]);
    const auto ihl = (versionIhl & 15U) * 4U;
    const auto total = ReadNetwork(ip.subspan(2, 2));
    if ((versionIhl >> 4U) != 4 || ihl < 20 || total < ihl)
    {
        return ParseIssue::invalid_ipv4;
    }
    if (ip.size() < ihl)
    {
        return ParseIssue::truncated_header;
    }
    const auto fragments = ReadNetwork(ip.subspan(6, 2));
    if ((fragments & 0x8000U) != 0)
    {
        return ParseIssue::invalid_ipv4;
    }
    // Checked before fragmentation: a fragment of ICMP etc. is outside scope, not a lost TCP/UDP packet.
    const auto protocol = std::to_integer<std::uint8_t>(ip[9]);
    if (protocol != 6 && protocol != 17)
    {
        return ParseIssue::unsupported_transport;
    }
    if ((fragments & 0x3fffU) != 0)
    {
        return ParseIssue::fragmented_ipv4;
    }
    const auto transport = ip.subspan(ihl);
    const auto ipPayload = total - ihl;
    const auto minimum = protocol == 6 ? 20U : 8U;
    if (ipPayload < minimum)
    {
        return ParseIssue::invalid_transport;
    }
    if (transport.size() < minimum)
    {
        return ParseIssue::truncated_header;
    }
    std::uint8_t flags{};
    if (protocol == 6)
    {
        const auto tcpLength = (std::to_integer<unsigned>(transport[12]) >> 4U) * 4U;
        if (tcpLength < 20 || tcpLength > ipPayload)
        {
            return ParseIssue::invalid_transport;
        }
        // Ports and flags live in the fixed 20 bytes; options cut by snaplen (e.g. truncated
        // public captures) only lose bytes no feature uses, so the packet is kept with
        // payload_truncated set below (captured < total_length).
        flags = std::to_integer<std::uint8_t>(transport[13]);
    }
    else
    {
        const auto udpLength = ReadNetwork(transport.subspan(4, 2));
        if (udpLength < 8 || udpLength > ipPayload)
        {
            return ParseIssue::invalid_transport;
        }
    }
    return ParsedPacket{packet.timestamp_ns,
                        packet.packet_index,
                        ReadNetwork(ip.subspan(12, 4)),
                        ReadNetwork(ip.subspan(16, 4)),
                        static_cast<std::uint16_t>(ReadNetwork(transport.first(2))),
                        static_cast<std::uint16_t>(ReadNetwork(transport.subspan(2, 2))),
                        static_cast<std::uint16_t>(total),
                        protocol,
                        flags,
                        ip.size() < total};
}
} // namespace militantyx::parsing
