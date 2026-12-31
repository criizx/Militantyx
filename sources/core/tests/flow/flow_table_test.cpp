#include "militantyx/flow/flow_table.h"
#include <algorithm>
#include <catch2/catch_test_macros.hpp>
using namespace militantyx::flow;
namespace
{
militantyx::parsing::ParsedPacket Packet()
{
    militantyx::parsing::ParsedPacket p;
    p.srcIpv4 = 1;
    p.dstIpv4 = 2;
    p.srcPort = 100;
    p.dstPort = 80;
    p.protocol = 6;
    p.ipTotalLength = 40;
    p.tcpFlags = 2;
    return p;
}
} // namespace
TEST_CASE("Flows merge reverse direction and retain initiator")
{
    FlowTable table;
    auto p = Packet();
    CHECK(table.Add(p, "lan").closed.empty());
    std::swap(p.srcIpv4, p.dstIpv4);
    std::swap(p.srcPort, p.dstPort);
    p.packetIndex = 1;
    p.tcpFlags = 0x12;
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
    p.timestampNs = 120000000000ULL;
    p.packetIndex = 1;
    const auto closed = table.Add(p, "lan").closed;
    REQUIRE(closed.size() == 1);
    CHECK(closed[0].reason == EndReason::Idle);
    CHECK(table.Finish()[0].sequence != closed[0].sequence);
}
TEST_CASE("FIN is half close while RST includes final packet")
{
    FlowTable table;
    auto p = Packet();
    p.tcpFlags = 1;
    CHECK(table.Add(p, "lan").closed.empty());
    CHECK(table.Size() == 1);
    p.packetIndex = 1;
    p.tcpFlags = 4;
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
    p.packetIndex = 1;
    CHECK_THROWS(table.Add(p, "other"));
    CHECK(table.Size() == 1);
}
TEST_CASE("UDP idle and active timeout are independent")
{
    auto p = Packet();
    p.protocol = 17;
    p.tcpFlags = 0;
    FlowTable udp;
    CHECK(udp.Add(p, "lan").closed.empty());
    p.packetIndex = 1;
    p.timestampNs = 30000000000ULL;
    CHECK(udp.Add(p, "lan").closed.at(0).reason == EndReason::Idle);
    CHECK(udp.Finish().at(0).initiator == Initiator::A);
    FlowTable active(FlowConfig{.tcpIdle = 1000, .udpIdle = 1000, .active = 10});
    p = Packet();
    CHECK(active.Add(p, "lan").closed.empty());
    p.packetIndex = 1;
    p.timestampNs = 10;
    CHECK(active.Add(p, "lan").closed.at(0).reason == EndReason::Active);
}
TEST_CASE("Both FINs retain ACKs until closing grace boundary")
{
    FlowTable table(FlowConfig{.grace = 10});
    auto p = Packet();
    p.tcpFlags = 1;
    CHECK(table.Add(p, "lan").closed.empty());
    std::swap(p.srcIpv4, p.dstIpv4);
    std::swap(p.srcPort, p.dstPort);
    p.packetIndex = 1;
    p.timestampNs = 1;
    CHECK(table.Add(p, "lan").closed.empty());
    p.packetIndex = 2;
    p.timestampNs = 10;
    p.tcpFlags = 16;
    CHECK(table.Add(p, "lan").closed.empty());
    p.packetIndex = 3;
    p.timestampNs = 11;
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
    p.packetIndex = 1;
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
    p.packetIndex = 1;
    CHECK_THROWS(table.Add(p, "two"));
    CHECK(table.Size() == 1);
    CHECK_THROWS(table.Finish());
}
TEST_CASE("Earliest deadline determines reason after a large time jump")
{
    FlowTable table;
    auto p = Packet();
    CHECK(table.Add(p, "lan").closed.empty());
    p.packetIndex = 1;
    p.timestampNs = 400000000000ULL;
    CHECK(table.Add(p, "lan").closed.at(0).reason == EndReason::Idle);
}
TEST_CASE("Add reports the flow that received the packet")
{
    FlowTable table;
    auto p = Packet();
    const auto first = table.Add(p, "lan").flow;
    p.packetIndex = 1;
    p.srcPort = 101;
    const auto second = table.Add(p, "lan").flow;
    CHECK(first != second);
    std::swap(p.srcIpv4, p.dstIpv4);
    std::swap(p.srcPort, p.dstPort);
    p.packetIndex = 2;
    CHECK(table.Add(p, "lan").flow == second);
    p.packetIndex = 3;
    p.tcpFlags = 4;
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
    p.packetIndex = 1;
    p.timestampNs = 9;
    CHECK(table.Add(p, "lan").closed.empty());
    p.packetIndex = 2;
    p.timestampNs = 18;
    CHECK(table.Add(p, "lan").closed.empty());
    p.packetIndex = 3;
    p.timestampNs = 28;
    p.srcPort = 200;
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
        p.srcPort = static_cast<std::uint16_t>(count - i);
        p.packetIndex = i;
        p.timestampNs = i / 1000;
        CHECK(table.Add(p, "lan").closed.empty());
    }
    p.srcPort = 60000;
    p.packetIndex = count;
    p.timestampNs = 1000;
    const auto closed = table.Add(p, "lan").closed;
    REQUIRE(closed.size() == count);
    CHECK(std::ranges::is_sorted(closed, {}, &FlowRecord::key));
    CHECK(table.Size() == 1);
}
