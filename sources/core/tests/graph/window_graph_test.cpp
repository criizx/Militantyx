#include "militantyx/flow/flow_table.h"
#include "militantyx/graph/exporter.h"
#include "militantyx/graph/sha256.h"
#include "militantyx/graph/target_matcher.h"
#include "militantyx/graph/window_graph.h"
#include <algorithm>
#include <catch2/catch_approx.hpp>
#include <catch2/catch_test_macros.hpp>
#include <cmath>
#include <iterator>
#include <string>
#include <vector>

using namespace militantyx::graph;
using militantyx::flow::EndReason;
using militantyx::flow::FlowTable;
using militantyx::parsing::ParsedPacket;

namespace
{
constexpr std::uint64_t kSec = 1000000000ULL;

struct PacketSpec
{
    std::uint64_t index{};
    std::uint64_t sec{};
    std::uint32_t srcIp{};
    std::uint16_t srcPort{};
    std::uint32_t dstIp{};
    std::uint16_t dstPort{};
    std::uint8_t proto{};
    std::uint16_t ipBytes{};
    std::uint8_t tcpFlags{0x10};
};

ParsedPacket MakePacket(const PacketSpec &spec)
{
    ParsedPacket p;
    p.packet_index = spec.index;
    p.timestamp_ns = spec.sec * kSec;
    p.src_ipv4 = spec.srcIp;
    p.dst_ipv4 = spec.dstIp;
    p.src_port = spec.srcPort;
    p.dst_port = spec.dstPort;
    p.protocol = spec.proto;
    p.ip_total_length = spec.ipBytes;
    p.tcp_flags = spec.proto == 6 ? spec.tcpFlags : 0;
    return p;
}
} // namespace

TEST_CASE("SHA-256 matches NIST test vectors")
{
    const auto hashStr = [](std::string_view s) { return Sha256Hex(std::as_bytes(std::span(s.data(), s.size()))); };
    CHECK(hashStr("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    CHECK(hashStr("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    CHECK(hashStr("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") ==
          "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
}

TEST_CASE("TargetMatcher CIDR rules skip network and broadcast addresses")
{
    TargetMatcher subnet;
    subnet.AddCsv("192.168.1.0/24");
    CHECK_FALSE(subnet.Matches(ParseIpv4("192.168.1.0")));
    CHECK_FALSE(subnet.Matches(ParseIpv4("192.168.1.255")));
    CHECK(subnet.Matches(ParseIpv4("192.168.1.1")));
    CHECK(subnet.Matches(ParseIpv4("192.168.1.254")));
    // An explicit address or a wider rule that contains it as an ordinary host still matches.
    subnet.AddCsv("192.168.1.255");
    CHECK(subnet.Matches(ParseIpv4("192.168.1.255")));
    TargetMatcher wide;
    wide.AddCsv("192.168.1.0/24,192.168.0.0/16");
    CHECK(wide.Matches(ParseIpv4("192.168.1.255")));
    TargetMatcher pointToPoint;
    pointToPoint.AddCsv("10.0.0.0/31");
    CHECK(pointToPoint.Matches(ParseIpv4("10.0.0.0")));
    CHECK(pointToPoint.Matches(ParseIpv4("10.0.0.1")));
}

TEST_CASE("TargetMatcher parses IPv4, CIDRs and explicit inventory")
{
    TargetMatcher matcher;
    matcher.AddCsv("10.0.0.10, 192.168.1.0/24");
    CHECK(matcher.Matches(ParseIpv4("10.0.0.10")));
    CHECK_FALSE(matcher.Matches(ParseIpv4("10.0.0.11")));
    CHECK(matcher.Matches(ParseIpv4("192.168.1.42")));
    CHECK_FALSE(matcher.Matches(ParseIpv4("192.168.2.1")));
    REQUIRE(matcher.ExplicitHosts().size() == 1);
    CHECK(FormatIpv4(matcher.ExplicitHosts()[0]) == "10.0.0.10");

    CHECK_THROWS(ParseIpv4("256.0.0.1"));
    CHECK_THROWS(ParseIpv4("10.0.0.01"));
    CHECK_THROWS(matcher.AddSpec("10.0.0.1/33"));
    CHECK_THROWS(matcher.AddSpec(""));
}

TEST_CASE("Golden trace T01 matches manual calculations for flows, slices, graphs and 18 features")
{
    const auto ipA = ParseIpv4("10.0.0.10");
    const auto ipB = ParseIpv4("10.0.0.20");
    const auto ipC = ParseIpv4("198.51.100.10");

    const std::vector<ParsedPacket> packets{
        MakePacket({0, 0, ipA, 50000, ipC, 443, 6, 60}),   MakePacket({1, 1, ipC, 443, ipA, 50000, 6, 100}),
        MakePacket({2, 2, ipA, 50000, ipC, 443, 6, 80}),   MakePacket({3, 59, ipC, 443, ipA, 50000, 6, 60}),
        MakePacket({4, 60, ipA, 50000, ipC, 443, 6, 120}), MakePacket({5, 60, ipB, 53000, ipC, 53, 17, 70}),
        MakePacket({6, 61, ipC, 53, ipB, 53000, 17, 90}),  MakePacket({7, 119, ipC, 443, ipA, 50000, 6, 40}),
        MakePacket({8, 120, ipA, 50000, ipC, 443, 6, 60}),
    };

    FlowTable flows;
    WindowConfig winCfg;
    winCfg.windowMs = 60000;
    winCfg.originNs = 0;
    winCfg.targets.AddCsv("10.0.0.10,10.0.0.20");
    WindowAccumulator accum(std::move(winCfg));

    std::vector<militantyx::flow::FlowRecord> closedFlows;
    std::vector<GraphWindow> windows;
    for (const auto &p : packets)
    {
        auto flowRes = flows.Add(p, "fixture-lan");
        for (auto &cf : flowRes.closed)
        {
            closedFlows.push_back(std::move(cf));
        }
        for (auto &w : accum.Add(p, flowRes.flow))
        {
            windows.push_back(std::move(w));
        }
    }
    for (auto &rf : flows.Finish())
    {
        closedFlows.push_back(std::move(rf));
    }
    for (auto &rw : accum.Finish())
    {
        windows.push_back(std::move(rw));
    }

    // Verify flows F0 and F1
    REQUIRE(closedFlows.size() == 2);
    // F1 expired by UDP idle timeout at t=119s before F0 ended at capture_end.
    CHECK(closedFlows[0].sequence == 1);
    CHECK(closedFlows[0].reason == EndReason::Idle);
    CHECK(closedFlows[0].aToB.packets == 1);
    CHECK(closedFlows[0].aToB.bytes == 70);
    CHECK(closedFlows[0].bToA.packets == 1);
    CHECK(closedFlows[0].bToA.bytes == 90);
    CHECK(closedFlows[1].sequence == 0);
    CHECK(closedFlows[1].reason == EndReason::CaptureEnd);
    CHECK(closedFlows[1].aToB.packets == 4);
    CHECK(closedFlows[1].aToB.bytes == 320);
    CHECK(closedFlows[1].bToA.packets == 3);
    CHECK(closedFlows[1].bToA.bytes == 200);

    // Verify 3 graph windows and slice totals (9 packets / 680 bytes)
    REQUIRE(windows.size() == 3);
    std::uint64_t totalSlicePackets = 0;
    std::uint64_t totalSliceBytes = 0;
    for (const auto &w : windows)
    {
        REQUIRE(w.nodes.size() == 3);
        CHECK(w.nodes[0].hostId == "10.0.0.10");
        CHECK(w.nodes[1].hostId == "10.0.0.20");
        CHECK(w.nodes[2].hostId == "198.51.100.10");
        CHECK(w.nodes[0].isTarget);
        CHECK(w.nodes[1].isTarget);
        CHECK_FALSE(w.nodes[2].isTarget);
        for (const auto &s : w.slices)
        {
            totalSlicePackets += s.packetsA + s.packetsB;
            totalSliceBytes += s.ipBytesA + s.ipBytesB;
        }
    }
    CHECK(totalSlicePackets == 9);
    CHECK(totalSliceBytes == 680);

    // Check directed edges per window
    REQUIRE(windows[0].edges.size() == 2);
    CHECK(windows[0].edges[0].srcIndex == 0);
    CHECK(windows[0].edges[0].dstIndex == 2);
    CHECK(windows[0].edges[1].srcIndex == 2);
    CHECK(windows[0].edges[1].dstIndex == 0);

    REQUIRE(windows[1].edges.size() == 4);
    REQUIRE(windows[2].edges.size() == 1);
    CHECK(windows[2].edges[0].srcIndex == 0);
    CHECK(windows[2].edges[0].dstIndex == 2);

    // Check ALL 18 features of A in window 0 against exact formulas (tolerance 1e-9)
    const auto &featA0 = windows[0].nodes[0].features;
    const double iatMean = (1000.0 + 1000.0 + 57000.0) / 3.0;
    const double iatVar = ((1000.0 - iatMean) * (1000.0 - iatMean) + (1000.0 - iatMean) * (1000.0 - iatMean) +
                           (57000.0 - iatMean) * (57000.0 - iatMean)) /
                          3.0;
    const std::array<double, kHostWindowV1FeatureCount> expectedA0{std::log1p(2.0),
                                                                   std::log1p(2.0),
                                                                   std::log1p(140.0),
                                                                   std::log1p(160.0),
                                                                   std::log1p(1.0),
                                                                   1.0,
                                                                   0.0,
                                                                   std::log1p(75.0),
                                                                   std::log1p(std::sqrt(275.0)),
                                                                   std::log1p(iatMean),
                                                                   std::log1p(std::sqrt(iatVar)),
                                                                   0.0,
                                                                   std::log1p(1.0),
                                                                   std::log1p(1.0),
                                                                   std::log1p(1.0),
                                                                   0.0,
                                                                   1.0,
                                                                   1.0};
    for (std::size_t i = 0; i < kHostWindowV1FeatureCount; ++i)
    {
        CHECK(featA0[i] == Catch::Approx(expectedA0[i]).margin(1e-9));
    }

    // B in window 0 and 2: all zeros except missing_iat = 1
    for (const std::size_t winIdx : {std::size_t{0}, std::size_t{2}})
    {
        const auto &featB = windows[winIdx].nodes[1].features;
        for (std::size_t i = 0; i < kHostWindowV1FeatureCount; ++i)
        {
            CHECK(featB[i] == Catch::Approx(i == 11 ? 1.0 : 0.0).margin(1e-12));
        }
        CHECK(windows[winIdx].nodes[1].evidenceRefs.empty());
    }

    // A in window 2: single outgoing packet of 60 bytes
    const auto &featA2 = windows[2].nodes[0].features;
    CHECK(featA2[7] == Catch::Approx(std::log1p(60.0)).margin(1e-9));
    CHECK(featA2[8] == 0.0);
    CHECK(featA2[9] == 0.0);
    CHECK(featA2[10] == 0.0);
    CHECK(featA2[11] == 1.0);
    CHECK(featA2[12] == Catch::Approx(std::log1p(1.0)).margin(1e-9));
    CHECK(featA2[13] == 0.0);
    CHECK(featA2[14] == Catch::Approx(std::log1p(1.0)).margin(1e-9));
    CHECK(featA2[16] == 1.0);
    CHECK(featA2[17] == 0.0);
}

TEST_CASE("T12 self-traffic creates no self-edge and counts packet once for size and IAT")
{
    const auto ipA = ParseIpv4("10.0.0.10");
    WindowConfig cfg;
    cfg.windowMs = 60000;
    cfg.originNs = 0;
    cfg.targets.AddSpec("10.0.0.10");
    WindowAccumulator accum(std::move(cfg));

    CHECK(accum.Add(MakePacket({0, 1, ipA, 5000, ipA, 5000, 17, 100}), 0).empty());
    CHECK(accum.Add(MakePacket({1, 3, ipA, 5000, ipA, 5000, 17, 200}), 0).empty());
    const auto windows = accum.Finish();
    REQUIRE(windows.size() == 1);
    CHECK(windows[0].edges.empty());
    REQUIRE(windows[0].nodes.size() == 1);
    const auto &f = windows[0].nodes[0].features;
    CHECK(f[0] == Catch::Approx(std::log1p(2.0)).margin(1e-9));    // packets_out
    CHECK(f[1] == Catch::Approx(std::log1p(2.0)).margin(1e-9));    // packets_in
    CHECK(f[2] == Catch::Approx(std::log1p(300.0)).margin(1e-9));  // bytes_out
    CHECK(f[3] == Catch::Approx(std::log1p(300.0)).margin(1e-9));  // bytes_in
    CHECK(f[7] == Catch::Approx(std::log1p(150.0)).margin(1e-9));  // mean size of 2 packets [100, 200]
    CHECK(f[8] == Catch::Approx(std::log1p(50.0)).margin(1e-9));   // pop std of [100, 200] = 50
    CHECK(f[9] == Catch::Approx(std::log1p(2000.0)).margin(1e-9)); // single IAT = 2000 ms
    CHECK(f[10] == 0.0);                                           // single IAT -> std = 0
    CHECK(f[11] == 0.0);                                           // missing_iat = 0
    CHECK(f[12] == 0.0);                                           // out_neighbors excludes self
    CHECK(f[13] == 0.0);                                           // in_neighbors excludes self
    CHECK(f[14] == 0.0);                                           // union_neighbors excludes self
}

TEST_CASE("Multi-destination entropy, repeated destinations and gap windows work accurately")
{
    const auto ipA = ParseIpv4("10.0.0.10");
    const auto ipC1 = ParseIpv4("198.51.100.1");
    const auto ipC2 = ParseIpv4("198.51.100.2");
    WindowConfig cfg;
    cfg.windowMs = 60000;
    cfg.originNs = 0;
    cfg.targets.AddSpec("10.0.0.10");
    WindowAccumulator accum(std::move(cfg));

    // Window 0: A sends 2 packets (100+200=300B) to C1 and 1 packet (100B) to C2.
    CHECK(accum.Add(MakePacket({0, 0, ipA, 1000, ipC1, 443, 6, 100}), 0).empty());
    CHECK(accum.Add(MakePacket({1, 1, ipA, 1000, ipC1, 443, 6, 200}), 0).empty());
    CHECK(accum.Add(MakePacket({2, 2, ipA, 1001, ipC2, 80, 6, 100}), 1).empty());
    // Jump to window 2 -> window 0 and idle window 1 are emitted.
    const auto emitted = accum.Add(MakePacket({3, 125, ipA, 1002, ipC1, 443, 6, 60}), 2);
    REQUIRE(emitted.size() == 2);
    CHECK(emitted[0].windowIndex == 0);
    CHECK(emitted[1].windowIndex == 1);
    REQUIRE(emitted[1].nodes.size() == 1);
    CHECK(emitted[1].nodes[0].features[11] == 1.0); // idle target in gap window

    const auto &f0 = emitted[0].nodes[0].features;
    const double expectedEntropy = -(0.75 * std::log(0.75) + 0.25 * std::log(0.25));
    CHECK(f0[12] == Catch::Approx(std::log1p(2.0)).margin(1e-9));
    CHECK(f0[15] == Catch::Approx(expectedEntropy).margin(1e-9));
    CHECK(f0[16] == Catch::Approx(0.75).margin(1e-9));
    CHECK(f0[17] == Catch::Approx(0.5).margin(1e-9));
}

namespace
{
struct HistPacket
{
    std::uint64_t ns{};
    std::uint32_t src{};
    std::uint32_t dst{};
    std::uint16_t bytes{100};
};

std::uint64_t Sec(double seconds)
{
    return static_cast<std::uint64_t>(std::llround(seconds * 1e9));
}

// Runs a time-ordered packet list through a v2 accumulator (window 60 s, origin 0).
std::vector<GraphWindow> RunV2(std::vector<HistPacket> packets, std::uint64_t history, const std::string &targets)
{
    std::ranges::stable_sort(packets, {}, &HistPacket::ns);
    WindowConfig cfg;
    cfg.windowMs = 60000;
    cfg.originNs = 0;
    cfg.featureSchema = FeatureSchema::V2;
    cfg.historyWindows = history;
    cfg.targets.AddCsv(targets);
    WindowAccumulator accum(std::move(cfg));
    std::vector<GraphWindow> windows;
    std::uint64_t index = 0;
    for (const auto &hp : packets)
    {
        ParsedPacket p;
        p.packet_index = index++;
        p.timestamp_ns = hp.ns;
        p.src_ipv4 = hp.src;
        p.dst_ipv4 = hp.dst;
        p.src_port = 1000;
        p.dst_port = 2000;
        p.protocol = 17;
        p.ip_total_length = hp.bytes;
        for (auto &w : accum.Add(p, 0))
        {
            windows.push_back(std::move(w));
        }
    }
    for (auto &w : accum.Finish())
    {
        windows.push_back(std::move(w));
    }
    return windows;
}

const GraphNode &NodeOf(const GraphWindow &window, const std::string &host)
{
    for (const auto &node : window.nodes)
    {
        if (node.hostId == host)
        {
            return node;
        }
    }
    FAIL("node not found: " << host);
    return window.nodes.front();
}

constexpr std::size_t kNewDst = 18;
constexpr std::size_t kRegularity = 19;
constexpr std::size_t kPeriod = 20;
} // namespace

TEST_CASE("host-window-v2 new_destination_fraction: warm-up, seen set, expiry after H windows")
{
    const auto a = ParseIpv4("10.0.0.10");
    const auto c1 = ParseIpv4("198.51.100.1");
    const auto c2 = ParseIpv4("198.51.100.2");
    const auto c3 = ParseIpv4("198.51.100.3");
    // H = 3, window 60 s.
    const auto windows = RunV2(
        {
            {Sec(10), a, c1, 100},  // w0
            {Sec(70), a, c2, 100},  // w1
            {Sec(80), a, c3, 300},  // w1
            {Sec(130), a, c2, 100}, // w2
            {Sec(190), a, c2, 100}, // w3
            {Sec(250), a, c1, 200}, // w4
            {Sec(260), a, c3, 100}, // w4
            {Sec(310), a, c1, 100}, // w5
        },
        3, "10.0.0.10");
    REQUIRE(windows.size() == 6);
    for (const auto &w : windows)
    {
        for (const auto &n : w.nodes)
        {
            CHECK(n.features.size() == kHostWindowV2FeatureCount);
        }
    }
    // w0 = k0: no prior window in this capture -> 0 (not 1).
    CHECK(NodeOf(windows[0], "10.0.0.10").features[kNewDst] == 0.0);
    // w1: Seen = {C1}; new bytes C2 100 + C3 300 = 400 of B = 400 -> 1.0.
    CHECK(NodeOf(windows[1], "10.0.0.10").features[kNewDst] == Catch::Approx(1.0).margin(1e-9));
    // w2: Seen (w0..w1, clipped at k0) = {C1, C2, C3}; C2 seen -> 0.
    CHECK(NodeOf(windows[2], "10.0.0.10").features[kNewDst] == Catch::Approx(0.0).margin(1e-9));
    // w3: Seen (w0..w2) = {C1, C2, C3}; C2 seen -> 0.
    CHECK(NodeOf(windows[3], "10.0.0.10").features[kNewDst] == Catch::Approx(0.0).margin(1e-9));
    // w4: Seen = windows 1..3 = {C2, C3}. C1 was last contacted in w0 (> H windows ago) -> new again.
    // new = C1 200, B = C1 200 + C3 100 = 300 -> 2/3.
    CHECK(NodeOf(windows[4], "10.0.0.10").features[kNewDst] == Catch::Approx(2.0 / 3.0).margin(1e-9));
    // w5: Seen = windows 2..4 = {C2, C1, C3}; C1 seen -> 0.
    CHECK(NodeOf(windows[5], "10.0.0.10").features[kNewDst] == Catch::Approx(0.0).margin(1e-9));
    // Context nodes never send in these windows -> 0.
    CHECK(NodeOf(windows[4], "198.51.100.1").features[kNewDst] == 0.0);
}

TEST_CASE("host-window-v2 k0 is the first observed window, not window 0")
{
    const auto a = ParseIpv4("10.0.0.10");
    const auto c1 = ParseIpv4("198.51.100.1");
    const auto c9 = ParseIpv4("198.51.100.9");
    const auto windows = RunV2(
        {
            {Sec(330), a, c1, 100}, // w5 = k0
            {Sec(390), a, c9, 100}, // w6
        },
        3, "10.0.0.10");
    REQUIRE(windows.size() == 2);
    CHECK(windows[0].windowIndex == 5);
    CHECK(NodeOf(windows[0], "10.0.0.10").features[kNewDst] == 0.0);
    // w6: Seen = {C1}; C9 unseen -> 1.
    CHECK(NodeOf(windows[1], "10.0.0.10").features[kNewDst] == Catch::Approx(1.0).margin(1e-9));
}

TEST_CASE("host-window-v2 beacon features: periodic, idle window, history expiry")
{
    const auto a = ParseIpv4("10.0.0.10");
    const auto c1 = ParseIpv4("198.51.100.1");
    // H = 5; events of A->C1 every 60 s at 5,65,125,185,245,305 (w0..w5), then 425 (w7), nothing in w6.
    std::vector<HistPacket> packets;
    for (const double t : {5.0, 65.0, 125.0, 185.0, 245.0, 305.0, 425.0})
    {
        packets.push_back({Sec(t), a, c1, 100});
    }
    const auto windows = RunV2(packets, 5, "10.0.0.10");
    REQUIRE(windows.size() == 8);
    // w0..w2 have 1, 2, 3 events (< 4) -> 0 / 0.
    for (std::size_t k = 0; k < 3; ++k)
    {
        CHECK(NodeOf(windows[k], "10.0.0.10").features[kRegularity] == 0.0);
        CHECK(NodeOf(windows[k], "10.0.0.10").features[kPeriod] == 0.0);
    }
    // w3..w5: >= 4 events with identical 60 s intervals -> CV = 0 -> regularity 1, period ln(1 + 60).
    for (std::size_t k = 3; k < 6; ++k)
    {
        CHECK(NodeOf(windows[k], "10.0.0.10").features[kRegularity] == Catch::Approx(1.0).margin(1e-9));
        CHECK(NodeOf(windows[k], "10.0.0.10").features[kPeriod] == Catch::Approx(std::log1p(60.0)).margin(1e-9));
    }
    // w6 has no packets at all; A is an explicit target. Range w2..w6 holds events 125,185,245,305 -> still periodic,
    // while the v1 part of the vector stays "idle" (missing_iat = 1).
    const auto &idle = NodeOf(windows[6], "10.0.0.10");
    CHECK(idle.features[0] == 0.0);
    CHECK(idle.features[11] == 1.0);
    CHECK(idle.features[kRegularity] == Catch::Approx(1.0).margin(1e-9));
    CHECK(idle.features[kPeriod] == Catch::Approx(std::log1p(60.0)).margin(1e-9));
    // w7: range w3..w7 holds events 185,245,305,425 -> deltas 60,60,120 s = 60000,60000,120000 ms.
    // mean = 80000, population variance = (20000^2 + 20000^2 + 40000^2) / 3 = 8e8 -> std = sqrt(8e8)
    // CV = sqrt(8e8)/80000 = sqrt(0.125); regularity = 1 / (1 + sqrt(0.125)); median = 60 s.
    const auto &last = NodeOf(windows[7], "10.0.0.10");
    CHECK(last.features[kRegularity] == Catch::Approx(1.0 / (1.0 + std::sqrt(0.125))).margin(1e-9));
    CHECK(last.features[kPeriod] == Catch::Approx(std::log1p(60.0)).margin(1e-9));
    // The context node C1 only receives -> no outgoing events -> 0.
    CHECK(NodeOf(windows[7], "198.51.100.1").features[kRegularity] == 0.0);
}

TEST_CASE("host-window-v2 beacon jitter CV, even median, and event merging")
{
    const auto a = ParseIpv4("10.0.0.10");
    const auto c2 = ParseIpv4("198.51.100.2");
    SECTION("jittered beacon")
    {
        // Events at 10, 70, 140, 190 s -> deltas 60, 70, 50 s = 60000, 70000, 50000 ms.
        // mean = 60000; population variance = (0 + 1e8 + 1e8) / 3 = 2e8/3 -> std = sqrt(2e8/3).
        // CV = sqrt(2e8/3) / 60000; median = 60 s. H = 10 so every window is in range.
        std::vector<HistPacket> packets;
        for (const double t : {10.0, 70.0, 140.0, 190.0})
        {
            packets.push_back({Sec(t), a, c2, 100});
        }
        const auto windows = RunV2(packets, 10, "10.0.0.10");
        REQUIRE(windows.size() == 4);
        CHECK(NodeOf(windows[2], "10.0.0.10").features[kRegularity] == 0.0); // 3 events only
        const double cv = std::sqrt(2e8 / 3.0) / 60000.0;
        const auto &f = NodeOf(windows[3], "10.0.0.10").features;
        CHECK(f[kRegularity] == Catch::Approx(1.0 / (1.0 + cv)).margin(1e-9));
        CHECK(f[kPeriod] == Catch::Approx(std::log1p(60.0)).margin(1e-9));
    }
    SECTION("even median is the mean of the two middle deltas")
    {
        // Events at 0, 10, 40, 100, 200 s -> deltas 10, 30, 60, 100 s; median = (30 + 60) / 2 = 45 s.
        // mean = 50000 ms; var = (40000^2 + 20000^2 + 10000^2 + 50000^2) / 4 = 1.15e9 (ms^2).
        std::vector<HistPacket> packets;
        for (const double t : {0.0, 10.0, 40.0, 100.0, 200.0})
        {
            packets.push_back({Sec(t), a, c2, 100});
        }
        const auto windows = RunV2(packets, 10, "10.0.0.10");
        const double cv = std::sqrt(1.15e9) / 50000.0;
        const auto &f = NodeOf(windows.back(), "10.0.0.10").features;
        CHECK(f[kRegularity] == Catch::Approx(1.0 / (1.0 + cv)).margin(1e-9));
        CHECK(f[kPeriod] == Catch::Approx(std::log1p(45.0)).margin(1e-9));
    }
    SECTION("packets within 1 s of the previous packet merge into one contact event")
    {
        // Packets at 5.0, 5.5, 6.0 (each <= 1 s after the previous one) form one event at 5.0 s.
        // 185.0 and 186.0 are exactly 1 s apart (not strictly greater) -> one event at 185.0 s.
        // Events: 5, 65, 125, 185 -> deltas all 60 s -> regularity 1, period ln(61).
        std::vector<HistPacket> packets;
        for (const double t : {5.0, 5.5, 6.0, 65.0, 125.0, 185.0, 186.0})
        {
            packets.push_back({Sec(t), a, c2, 100});
        }
        const auto windows = RunV2(packets, 10, "10.0.0.10");
        const auto &f = NodeOf(windows.back(), "10.0.0.10").features;
        CHECK(f[kRegularity] == Catch::Approx(1.0).margin(1e-9));
        CHECK(f[kPeriod] == Catch::Approx(std::log1p(60.0)).margin(1e-9));
    }
}

TEST_CASE("host-window-v2 beacon tie-break uses the numerically smallest IPv4")
{
    const auto a = ParseIpv4("10.0.0.10");
    const auto c9 = ParseIpv4("198.51.100.9");
    const auto c10 = ParseIpv4("198.51.100.10");
    // Both destinations are exactly periodic (CV = 0): .9 every 60 s, .10 every 30 s.
    // Numeric order picks .9 (string order would pick .10) -> period ln(1 + 60).
    std::vector<HistPacket> packets;
    for (const double t : {5.0, 65.0, 125.0, 185.0})
    {
        packets.push_back({Sec(t), a, c9, 100});
    }
    for (const double t : {5.0, 35.0, 65.0, 95.0})
    {
        packets.push_back({Sec(t), a, c10, 100});
    }
    const auto windows = RunV2(packets, 10, "10.0.0.10");
    const auto &f = NodeOf(windows.back(), "10.0.0.10").features;
    CHECK(f[kRegularity] == Catch::Approx(1.0).margin(1e-9));
    CHECK(f[kPeriod] == Catch::Approx(std::log1p(60.0)).margin(1e-9));
}

TEST_CASE("host-window-v2 marks history warm-up windows (k - k0 < H)")
{
    const auto a = ParseIpv4("10.0.0.10");
    const auto c = ParseIpv4("198.51.100.1");
    const std::vector<HistPacket> packets{
        {Sec(1), a, c, 100}, {Sec(61), a, c, 100}, {Sec(121), a, c, 100}, {Sec(181), a, c, 100}};
    const auto windows = RunV2(packets, 2, "10.0.0.10");
    REQUIRE(windows.size() == 4);
    CHECK(windows[0].historyComplete == false);
    CHECK(windows[1].historyComplete == false);
    CHECK(windows[2].historyComplete == true);
    CHECK(windows[3].historyComplete == true);
}

TEST_CASE("host-window-v2 rejects historyWindows = 0 and v1 keeps 18 features")
{
    WindowConfig cfg;
    cfg.featureSchema = FeatureSchema::V2;
    cfg.historyWindows = 0;
    CHECK_THROWS_AS(WindowAccumulator(std::move(cfg)), std::invalid_argument);

    WindowConfig v1;
    v1.originNs = 0;
    v1.targets.AddSpec("10.0.0.10");
    WindowAccumulator accum(std::move(v1));
    const auto a = ParseIpv4("10.0.0.10");
    CHECK(accum.Add(MakePacket({0, 1, a, 1000, ParseIpv4("198.51.100.1"), 80, 6, 60}), 0).empty());
    const auto windows = accum.Finish();
    REQUIRE(windows.size() == 1);
    CHECK(windows[0].nodes[0].features.size() == kHostWindowV1FeatureCount);
    CHECK_FALSE(windows[0].historyComplete.has_value());
}

TEST_CASE("Rejected records mark the window containing them as degraded")
{
    WindowConfig cfg;
    cfg.windowMs = 60000;
    cfg.targets.AddCsv("10.0.0.10");
    WindowAccumulator acc(cfg);
    constexpr std::uint32_t a = 0x0a00000a;
    constexpr std::uint32_t c = 0xc6336410;
    // Implicit origin: a rejected record in an earlier grid window belongs to no emitted window,
    // one in the first packet's window is carried into window 0.
    acc.NoteRejected(100 * kSec);
    acc.NoteRejected(125 * kSec);
    std::vector<GraphWindow> windows;
    const auto collect = [&](std::vector<GraphWindow> &&batch) {
        std::ranges::move(batch, std::back_inserter(windows));
    };
    collect(acc.Add(MakePacket({0, 130, a, 50000, c, 443, 6, 60}), 1));
    acc.NoteRejected(150 * kSec);
    // Window 1 has no packets but one rejected record; it is still emitted as an idle gap window.
    acc.NoteRejected(200 * kSec);
    collect(acc.Add(MakePacket({1, 250, a, 50000, c, 443, 6, 60}), 1));
    acc.NoteRejected(400 * kSec); // after the last packet window
    collect(acc.Finish());
    REQUIRE(windows.size() == 3);
    CHECK(windows[0].rejectedPackets == 2);
    CHECK(windows[1].rejectedPackets == 1);
    CHECK(windows[2].rejectedPackets == 0);
    CHECK(acc.RejectedOutsideWindows() == 2);
}
