#include "militantyx/flow/flow_table.h"
#include <algorithm>
#include <catch2/catch_test_macros.hpp>
using namespace militantyx::flow;
namespace
{
militantyx::parsing::ParsedPacket Packet()
{
    militantyx::parsing::ParsedPacket p;
    p.src_ipv4 = 1;
    p.dst_ipv4 = 2;
    p.src_port = 100;
    p.dst_port = 80;
    p.protocol = 6;
    p.ip_total_length = 40;
    p.tcp_flags = 2;
    return p;
}
} // namespace
TEST_CASE("Flows merge reverse direction and retain initiator")
{
    FlowTable table;
    auto p = Packet();
    CHECK(table.Add(p, "lan").closed.empty());
    std::swap(p.src_ipv4, p.dst_ipv4);
    std::swap(p.src_port, p.dst_port);
    p.packet_index = 1;
    p.tcp_flags = 0x12;
    CHECK(table.Add(p, "lan").closed.empty());
    const auto records = table.Finish();
    REQUIRE(records.size() == 1);
    CHECK(records[0].aToB.packets == 1);
    CHECK(records[0].bToA.bytes == 40);
    CHECK(records[0].initiator == Initiator::A);
    CHECK(table.Size() == 0);
}
TEST_CASE("Flow timeout expires before boundary packet")
{
    FlowTable table;
    auto p = Packet();
    CHECK(table.Add(p, "lan").closed.empty());
    p.timestamp_ns = 120000000000ULL;
    p.packet_index = 1;
    const auto closed = table.Add(p, "lan").closed;
    REQUIRE(closed.size() == 1);
    CHECK(closed[0].reason == EndReason::Idle);
    CHECK(table.Finish()[0].sequence != closed[0].sequence);
}
TEST_CASE("FIN is half close while RST includes final packet")
{
    FlowTable table;
    auto p = Packet();
    p.tcp_flags = 1;
    CHECK(table.Add(p, "lan").closed.empty());
    CHECK(table.Size() == 1);
    p.packet_index = 1;
    p.tcp_flags = 4;
    const auto closed = table.Add(p, "lan").closed;
    REQUIRE(closed.size() == 1);
    CHECK(closed[0].aToB.packets == 2);
    CHECK(closed[0].reason == EndReason::Reset);
    CHECK(table.Size() == 0);
}
TEST_CASE("Flow scope, limits and order are explicit")
{
    FlowTable table(FlowConfig{.maxFlows = 1});
    auto p = Packet();
    CHECK(table.Add(p, "lan").closed.empty());
    CHECK_THROWS(table.Add(p, "lan"));
    p.packet_index = 1;
    CHECK_THROWS(table.Add(p, "other"));
    CHECK(table.Size() == 1);
}
TEST_CASE("UDP idle and active timeout are independent")
{
    auto p = Packet();
    p.protocol = 17;
    p.tcp_flags = 0;
    FlowTable udp;
    CHECK(udp.Add(p, "lan").closed.empty());
    p.packet_index = 1;
    p.timestamp_ns = 30000000000ULL;
    CHECK(udp.Add(p, "lan").closed.at(0).reason == EndReason::Idle);
    CHECK(udp.Finish().at(0).initiator == Initiator::A);
    FlowTable active(FlowConfig{.tcpIdle = 1000, .udpIdle = 1000, .active = 10});
    p = Packet();
    CHECK(active.Add(p, "lan").closed.empty());
    p.packet_index = 1;
    p.timestamp_ns = 10;
    CHECK(active.Add(p, "lan").closed.at(0).reason == EndReason::Active);
}
TEST_CASE("Both FINs retain ACKs until closing grace boundary")
{
    FlowTable table(FlowConfig{.grace = 10});
    auto p = Packet();
    p.tcp_flags = 1;
    CHECK(table.Add(p, "lan").closed.empty());
    std::swap(p.src_ipv4, p.dst_ipv4);
    std::swap(p.src_port, p.dst_port);
    p.packet_index = 1;
    p.timestamp_ns = 1;
    CHECK(table.Add(p, "lan").closed.empty());
    p.packet_index = 2;
    p.timestamp_ns = 10;
    p.tcp_flags = 16;
    CHECK(table.Add(p, "lan").closed.empty());
    p.packet_index = 3;
    p.timestamp_ns = 11;
    const auto records = table.Add(p, "lan").closed;
    REQUIRE(records.size() == 1);
    CHECK(records[0].reason == EndReason::Closing);
    CHECK(records[0].bToA.packets == 2);
}
TEST_CASE("Invalid sequence poisons table and EOF seals it")
{
    FlowTable table;
    auto p = Packet();
    CHECK(table.Add(p, "lan").closed.empty());
    CHECK_THROWS(table.Add(p, "lan"));
    CHECK_THROWS(table.Finish());
    p.packet_index = 1;
    CHECK_THROWS(table.Add(p, "lan"));
    FlowTable done;
    CHECK(done.Finish().empty());
    CHECK_THROWS(done.Add(p, "lan"));
}
TEST_CASE("Flow capacity failure is not silent eviction")
{
    FlowTable table(FlowConfig{.maxFlows = 1});
    auto p = Packet();
    CHECK(table.Add(p, "one").closed.empty());
    p.packet_index = 1;
    CHECK_THROWS(table.Add(p, "two"));
    CHECK(table.Size() == 1);
    CHECK_THROWS(table.Finish());
}
TEST_CASE("Earliest deadline determines reason after a large time jump")
{
    FlowTable table;
    auto p = Packet();
    CHECK(table.Add(p, "lan").closed.empty());
    p.packet_index = 1;
    p.timestamp_ns = 400000000000ULL;
    CHECK(table.Add(p, "lan").closed.at(0).reason == EndReason::Idle);
}
TEST_CASE("Add reports the flow that received the packet")
{
    FlowTable table;
    auto p = Packet();
    const auto first = table.Add(p, "lan").flow;
    p.packet_index = 1;
    p.src_port = 101;
    const auto second = table.Add(p, "lan").flow;
    CHECK(first != second);
    std::swap(p.src_ipv4, p.dst_ipv4);
    std::swap(p.src_port, p.dst_port);
    p.packet_index = 2;
    CHECK(table.Add(p, "lan").flow == second);
    p.packet_index = 3;
    p.tcp_flags = 4;
    const auto reset = table.Add(p, "lan");
    CHECK(reset.flow == second);
    REQUIRE(reset.closed.size() == 1);
    CHECK(reset.closed[0].sequence == second);
}
TEST_CASE("A new packet postpones idle expiry")
{
    FlowTable table(FlowConfig{.tcpIdle = 10, .udpIdle = 10, .active = 1000});
    auto p = Packet();
    CHECK(table.Add(p, "lan").closed.empty());
    p.packet_index = 1;
    p.timestamp_ns = 9;
    CHECK(table.Add(p, "lan").closed.empty());
    p.packet_index = 2;
    p.timestamp_ns = 18;
    CHECK(table.Add(p, "lan").closed.empty());
    p.packet_index = 3;
    p.timestamp_ns = 28;
    p.src_port = 200;
    const auto closed = table.Add(p, "lan").closed;
    REQUIRE(closed.size() == 1);
    CHECK(closed[0].aToB.packets == 3);
    CHECK(closed[0].reason == EndReason::Idle);
}
TEST_CASE("Many flows expire together in key order")
{
    FlowTable table(FlowConfig{.tcpIdle = 100, .udpIdle = 100, .active = 1000});
    auto p = Packet();
    constexpr std::uint16_t count = 50000;
    for (std::uint16_t i = 0; i < count; ++i)
    {
        p.src_port = static_cast<std::uint16_t>(count - i);
        p.packet_index = i;
        p.timestamp_ns = i / 1000;
        CHECK(table.Add(p, "lan").closed.empty());
    }
    p.src_port = 60000;
    p.packet_index = count;
    p.timestamp_ns = 1000;
    const auto closed = table.Add(p, "lan").closed;
    REQUIRE(closed.size() == count);
    CHECK(std::ranges::is_sorted(closed, {}, &FlowRecord::key));
    CHECK(table.Size() == 1);
}
