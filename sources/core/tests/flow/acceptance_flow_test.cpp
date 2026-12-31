// Acceptance scenarios T05 (flow level), T09-T11 (docs/ACCEPTANCE_SCENARIOS.md section 4).
#include "militantyx/flow/flow_table.h"
#include <catch2/catch_test_macros.hpp>

using namespace militantyx::flow;
using militantyx::parsing::ParsedPacket;

namespace
{
constexpr std::uint64_t second = 1000000000ULL;
constexpr std::uint32_t hostA = 0x0a00000a;
constexpr std::uint32_t hostC = 0xc6336414;

struct TcpPacket
{
    std::uint64_t index{};
    std::uint64_t seconds{};
    bool fromA{};
    std::uint8_t flags{};
    std::uint16_t bytes{60};
};

struct UdpPacket
{
    std::uint64_t index{};
    std::uint64_t seconds{};
    bool fromB{};
};

ParsedPacket Tcp(const TcpPacket &spec)
{
    const auto [index, seconds, fromA, flags, bytes] = spec;
    ParsedPacket p;
    p.packet_index = index;
    p.timestamp_ns = seconds * second;
    p.src_ipv4 = fromA ? hostA : hostC;
    p.dst_ipv4 = fromA ? hostC : hostA;
    p.src_port = fromA ? 50000 : 443;
    p.dst_port = fromA ? 443 : 50000;
    p.protocol = 6;
    p.tcp_flags = flags;
    p.ip_total_length = bytes;
    return p;
}

ParsedPacket Udp(const UdpPacket &spec)
{
    const auto [index, seconds, fromB] = spec;
    ParsedPacket p;
    p.packet_index = index;
    p.timestamp_ns = seconds * second;
    p.src_ipv4 = fromB ? 0x0a000014 : hostC;
    p.dst_ipv4 = fromB ? hostC : 0x0a000014;
    p.src_port = fromB ? 53000 : 53;
    p.dst_port = fromB ? 53 : 53000;
    p.protocol = 17;
    p.ip_total_length = 70;
    return p;
}

constexpr std::uint8_t ack = 0x10;
constexpr std::uint8_t fin = 0x01;
constexpr std::uint8_t syn = 0x02;
} // namespace

TEST_CASE("T05 non-monotonic timestamp fails the flow table with no usable result", "[acceptance]")
{
    FlowTable table;
    CHECK(table.Add(Tcp({0, 0, true, ack}), "fixture-lan").closed.empty());
    CHECK(table.Add(Tcp({1, 59, false, ack}), "fixture-lan").closed.empty());
    CHECK_THROWS(table.Add(Tcp({2, 58, true, ack}), "fixture-lan"));
    CHECK_THROWS(table.Finish());
}

TEST_CASE("T09 half-closed TCP keeps reverse packets in the flow", "[acceptance]")
{
    FlowTable table;
    const auto first = table.Add(Tcp({0, 0, true, ack}), "fixture-lan");
    const auto finA = table.Add(Tcp({1, 1, true, fin | ack}), "fixture-lan");
    const auto dataC = table.Add(Tcp({2, 2, false, ack, 100}), "fixture-lan");
    CHECK(finA.closed.empty());
    CHECK(dataC.closed.empty());
    CHECK(finA.flow == first.flow);
    CHECK(dataC.flow == first.flow);
    CHECK(table.Size() == 1);
    const auto records = table.Finish();
    REQUIRE(records.size() == 1);
    CHECK(records[0].aToB.packets == 2);
    CHECK(records[0].bToA.packets == 1);
    CHECK(records[0].bToA.bytes == 100);
    CHECK(records[0].reason == EndReason::CaptureEnd);
}

TEST_CASE("T10 both FINs: ACK within grace counts, closure after grace, new SYN is a new generation", "[acceptance]")
{
    FlowTable table; // default grace = 2 s
    const auto first = table.Add(Tcp({0, 0, true, syn}), "fixture-lan");
    CHECK(table.Add(Tcp({1, 10, true, fin | ack}), "fixture-lan").closed.empty());
    CHECK(table.Add(Tcp({2, 10, false, fin | ack}), "fixture-lan").closed.empty());
    const auto within = table.Add(Tcp({3, 11, true, ack}), "fixture-lan");
    CHECK(within.closed.empty());
    CHECK(within.flow == first.flow);
    // Packet at closing deadline (10 s + 2 s grace): old generation closes before this SYN is applied.
    const auto reopened = table.Add(Tcp({4, 12, true, syn}), "fixture-lan");
    REQUIRE(reopened.closed.size() == 1);
    const auto &old = reopened.closed[0];
    CHECK(old.reason == EndReason::Closing);
    CHECK(old.sequence == first.flow);
    CHECK(old.aToB.packets == 3);
    CHECK(old.bToA.packets == 1);
    CHECK(reopened.flow != first.flow);
    const auto rest = table.Finish();
    REQUIRE(rest.size() == 1);
    CHECK(rest[0].sequence == reopened.flow);
    CHECK(rest[0].initiator == Initiator::A);
    CHECK(rest[0].aToB.packets == 1);
}

TEST_CASE("T11 UDP reply exactly at idle deadline starts a new generation", "[acceptance]")
{
    FlowTable table(FlowConfig{.udpIdle = 30 * second});
    const auto first = table.Add(Udp({0, 60, true}), "fixture-lan");
    const auto reply = table.Add(Udp({1, 90, false}), "fixture-lan");
    REQUIRE(reply.closed.size() == 1);
    CHECK(reply.closed[0].reason == EndReason::Idle);
    CHECK(reply.closed[0].sequence == first.flow);
    CHECK(reply.closed[0].last == 60 * second);
    CHECK(reply.closed[0].bToA.packets == 0);
    CHECK(reply.flow != first.flow);
    const auto rest = table.Finish();
    REQUIRE(rest.size() == 1);
    CHECK(rest[0].start == 90 * second);
    // The reply is the first packet of the new generation, so it is its first observed sender.
    CHECK(rest[0].initiator != Initiator::Unknown);
}
