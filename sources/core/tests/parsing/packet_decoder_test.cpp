#include "militantyx/parsing/packet_decoder.h"
#include <catch2/catch_test_macros.hpp>
#include <span>
#include <utility>
using namespace militantyx::parsing;
namespace
{
militantyx::capture::CapturedPacket Packet(bool tcp = true)
{
    militantyx::capture::CapturedPacket packet{123, 7, 54, std::vector<std::byte>(tcp ? 54 : 42)};
    auto &b = packet.data;
    b[12] = std::byte{8};
    b[14] = std::byte{0x45};
    b[17] = std::byte(tcp ? 40 : 28);
    b[23] = std::byte(tcp ? 6 : 17);
    b[26] = std::byte{10};
    b[29] = std::byte{1};
    b[30] = std::byte{10};
    b[33] = std::byte{2};
    b[34] = std::byte{0x12};
    b[35] = std::byte{0x34};
    b[37] = std::byte{80};
    if (tcp)
    {
        b[46] = std::byte{0x50};
        b[47] = std::byte{2};
    }
    else
    {
        b[39] = std::byte{8};
    }
    return packet;
}
} // namespace
TEST_CASE("Decoder extracts directed TCP and UDP metadata")
{
    for (const bool tcp : {true, false})
    {
        const auto result = DecodePacket(Packet(tcp));
        REQUIRE(std::holds_alternative<ParsedPacket>(result));
        const auto p = std::get<ParsedPacket>(result);
        CHECK(p.src_ipv4 == 0x0a000001);
        CHECK(p.dst_ipv4 == 0x0a000002);
        CHECK(p.src_port == 0x1234);
        CHECK(p.dst_port == 80);
        CHECK(p.packet_index == 7);
        CHECK(p.timestamp_ns == 123);
        CHECK(p.protocol == (tcp ? 6 : 17));
        CHECK_FALSE(p.payload_truncated);
    }
}
TEST_CASE("Decoder rejects every incomplete TCP header prefix")
{
    for (std::size_t size = 0; size < 54; ++size)
    {
        auto p = Packet();
        p.data.resize(size);
        CHECK(std::get<ParseIssue>(DecodePacket(p)) == ParseIssue::truncated_header);
    }
}
TEST_CASE("Decoder accepts payload truncation but ignores Ethernet padding")
{
    auto p = Packet();
    p.data[17] = std::byte{60};
    CHECK(std::get<ParsedPacket>(DecodePacket(p)).payload_truncated);
    p.data[17] = std::byte{40};
    p.data.resize(64);
    CHECK_FALSE(std::get<ParsedPacket>(DecodePacket(p)).payload_truncated);
}
TEST_CASE("Decoder rejects all IPv4 fragments and invalid transport lengths")
{
    auto p = Packet();
    p.data[20] = std::byte{0x20};
    CHECK(std::get<ParseIssue>(DecodePacket(p)) == ParseIssue::fragmented_ipv4);
    p.data[20] = std::byte{0};
    p.data[21] = std::byte{1};
    CHECK(std::get<ParseIssue>(DecodePacket(p)) == ParseIssue::fragmented_ipv4);
    p = Packet();
    p.data[46] = std::byte{0x40};
    CHECK(std::get<ParseIssue>(DecodePacket(p)) == ParseIssue::invalid_transport);
    p = Packet(false);
    p.data[39] = std::byte{9};
    CHECK(std::get<ParseIssue>(DecodePacket(p)) == ParseIssue::invalid_transport);
    p = Packet(false);
    p.data[17] = std::byte{32};
    p.data.resize(46);
    CHECK(std::holds_alternative<ParsedPacket>(DecodePacket(p)));
    p = Packet();
    p.data[14] = std::byte{0x44};
    CHECK(std::get<ParseIssue>(DecodePacket(p)) == ParseIssue::invalid_ipv4);
}
TEST_CASE("Decoder separates outside-scope protocols from malformed packets")
{
    auto p = Packet();
    p.data[12] = std::byte{0x88};
    p.data[13] = std::byte{0xa8};
    CHECK(std::get<ParseIssue>(DecodePacket(p)) == ParseIssue::unsupported_encapsulation);
    p.data[12] = std::byte{0x86};
    p.data[13] = std::byte{0xdd};
    CHECK(IsOutsideScope(std::get<ParseIssue>(DecodePacket(p))));
    CHECK_FALSE(IsOutsideScope(ParseIssue::truncated_header));
    CHECK(IsOutsideScope(std::get<ParseIssue>(DecodePacket(p, 101))));
}
TEST_CASE("Decoder strips exactly one 802.1Q tag")
{
    auto p = Packet();
    std::vector<std::byte> tagged(p.data.begin(), p.data.begin() + 12);
    tagged.insert(tagged.end(), {std::byte{0x81}, std::byte{0x00}, std::byte{0x00}, std::byte{0x2a}});
    tagged.insert(tagged.end(), p.data.begin() + 12, p.data.end());
    auto vlan = p;
    vlan.data = tagged;
    const auto parsed = std::get<ParsedPacket>(DecodePacket(vlan));
    CHECK(parsed.src_ipv4 == 0x0a000001);
    CHECK(parsed.dst_port == 80);
    CHECK_FALSE(parsed.payload_truncated);
    // QinQ (a second 802.1Q tag or an 802.1ad outer tag) stays outside scope.
    auto qinq = vlan;
    qinq.data[16] = std::byte{0x81};
    qinq.data[17] = std::byte{0x00};
    CHECK(std::get<ParseIssue>(DecodePacket(qinq)) == ParseIssue::unsupported_encapsulation);
    auto ad = p;
    ad.data[12] = std::byte{0x88};
    ad.data[13] = std::byte{0xa8};
    CHECK(std::get<ParseIssue>(DecodePacket(ad)) == ParseIssue::unsupported_encapsulation);
    vlan.data.resize(17);
    CHECK(std::get<ParseIssue>(DecodePacket(vlan)) == ParseIssue::truncated_header);
}
TEST_CASE("Decoder reads Linux cooked SLL and SLL2 headers")
{
    const auto ethernet = Packet(false);
    const std::span<const std::byte> network(ethernet.data.begin() + 14, ethernet.data.end());
    // SLL: 16-byte header, protocol type at bytes 14-15.
    auto sll = ethernet;
    sll.data.assign(16, std::byte{0});
    sll.data[14] = std::byte{0x08};
    sll.data.insert(sll.data.end(), network.begin(), network.end());
    // SLL2: 20-byte header, protocol type at bytes 0-1.
    auto sll2 = ethernet;
    sll2.data.assign(20, std::byte{0});
    sll2.data[0] = std::byte{0x08};
    sll2.data.insert(sll2.data.end(), network.begin(), network.end());
    for (const auto &[packet, linkType] : {std::pair{sll, kLinkTypeLinuxSll}, std::pair{sll2, kLinkTypeLinuxSll2}})
    {
        const auto parsed = std::get<ParsedPacket>(DecodePacket(packet, linkType));
        CHECK(parsed.src_ipv4 == 0x0a000001);
        CHECK(parsed.dst_ipv4 == 0x0a000002);
        CHECK(parsed.protocol == 17);
        auto shortHeader = packet;
        shortHeader.data.resize(linkType == kLinkTypeLinuxSll ? 15 : 19);
        CHECK(std::get<ParseIssue>(DecodePacket(shortHeader, linkType)) == ParseIssue::truncated_header);
    }
    auto ipv6 = sll;
    ipv6.data[14] = std::byte{0x86};
    ipv6.data[15] = std::byte{0xdd};
    CHECK(std::get<ParseIssue>(DecodePacket(ipv6, kLinkTypeLinuxSll)) == ParseIssue::unsupported_network);
}
