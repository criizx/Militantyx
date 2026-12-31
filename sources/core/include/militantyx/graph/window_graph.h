#pragma once
#include "militantyx/graph/target_matcher.h"
#include "militantyx/parsing/packet_decoder.h"
#include <array>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace militantyx::graph
{
inline constexpr std::size_t kHostWindowV1FeatureCount = 18;

inline constexpr std::array<std::string_view, kHostWindowV1FeatureCount> kHostWindowV1FeatureNames{
    "packets_out_log1p",
    "packets_in_log1p",
    "ip_bytes_out_log1p",
    "ip_bytes_in_log1p",
    "active_flows_log1p",
    "tcp_flow_fraction",
    "udp_flow_fraction",
    "packet_ip_size_mean_log1p",
    "packet_ip_size_std_log1p",
    "packet_iat_mean_ms_log1p",
    "packet_iat_std_ms_log1p",
    "missing_iat",
    "out_neighbors_log1p",
    "in_neighbors_log1p",
    "union_neighbors_log1p",
    "outgoing_bytes_entropy",
    "largest_destination_fraction",
    "repeated_destination_fraction"};

inline constexpr std::size_t kHostWindowV2FeatureCount = 21;

inline constexpr std::array<std::string_view, kHostWindowV2FeatureCount> kHostWindowV2FeatureNames{
    "packets_out_log1p",
    "packets_in_log1p",
    "ip_bytes_out_log1p",
    "ip_bytes_in_log1p",
    "active_flows_log1p",
    "tcp_flow_fraction",
    "udp_flow_fraction",
    "packet_ip_size_mean_log1p",
    "packet_ip_size_std_log1p",
    "packet_iat_mean_ms_log1p",
    "packet_iat_std_ms_log1p",
    "missing_iat",
    "out_neighbors_log1p",
    "in_neighbors_log1p",
    "union_neighbors_log1p",
    "outgoing_bytes_entropy",
    "largest_destination_fraction",
    "repeated_destination_fraction",
    "new_destination_fraction",
    "beacon_regularity",
    "beacon_period_log1p"};

// A u->v packet starts a new contact event when the previous u->v packet is strictly more than this earlier.
inline constexpr std::uint64_t kBeaconGapNs = 1'000'000'000ULL;
// Minimum number of contact events of one (u, v) pair in the history range to evaluate beaconing.
inline constexpr std::size_t kBeaconMinEvents = 4;

enum class FeatureSchema : std::uint8_t
{
    V1,
    V2
};

struct WindowConfig
{
    FeatureSchema featureSchema{FeatureSchema::V1};
    std::uint64_t historyWindows{60}; // H; used only with FeatureSchema::V2, must be >= 1
    std::uint64_t windowMs{60000};
    std::optional<std::uint64_t> originNs;
    TargetMatcher targets;
    std::size_t maxEmptyGapWindows{100000};
};

struct GraphEdge
{
    std::size_t srcIndex{};
    std::size_t dstIndex{};
    std::uint64_t packets{};
    std::uint64_t ipBytes{};
    std::uint64_t firstNs{};
    std::uint64_t lastNs{};
};

struct GraphNode
{
    std::uint32_t ipv4{};
    std::string hostId;
    bool isTarget{};
    std::vector<double> features; // 18 (v1) or 21 (v2) values
    std::vector<std::string> evidenceRefs;
};

struct FlowWindowSlice
{
    std::uint64_t windowIndex{};
    std::uint64_t flowSequence{};
    std::string flowId;
    std::uint8_t protocol{};
    std::uint64_t packetsA{};
    std::uint64_t ipBytesA{};
    std::uint64_t packetsB{};
    std::uint64_t ipBytesB{};
    std::uint64_t firstNs{};
    std::uint64_t lastNs{};
    double durationMs{};
    double packetIpSizeMean{};
    double packetIpSizeStd{};
    double packetIatMeanMs{};
    double packetIatStdMs{};
    bool missingIat{true};
};

struct GraphWindow
{
    std::uint64_t windowIndex{};
    std::uint64_t windowStartMs{};
    std::uint64_t windowEndMs{};
    std::vector<GraphNode> nodes;
    std::vector<GraphEdge> edges;
    std::vector<FlowWindowSlice> slices;
    // Malformed (rejected, not outside-scope) packets timestamped inside this window; > 0 marks it degraded.
    std::uint64_t rejectedPackets{};
    // host-window-v2 only: true once H full windows of the same capture precede this one
    // (k - k0 >= H), i.e. history features 19-21 are no longer in warm-up.
    std::optional<bool> historyComplete;
    bool hasTarget{};
};

class WindowAccumulator
{
  public:
    explicit WindowAccumulator(WindowConfig config);

    [[nodiscard]] std::vector<GraphWindow> Add(const parsing::ParsedPacket &packet, std::uint64_t flowSequence);
    [[nodiscard]] std::vector<GraphWindow> Finish(std::optional<std::uint64_t> coverageEndNs = std::nullopt);
    // Attributes a rejected (malformed) record to the window containing its timestamp. Timestamps must not
    // precede the last accepted packet (the caller enforces capture-wide monotonicity).
    void NoteRejected(std::uint64_t timestampNs);
    // Rejected records whose window was never emitted (before the first or after the last packet window).
    [[nodiscard]] std::uint64_t RejectedOutsideWindows() const noexcept
    {
        return rejectedOutside_;
    }

    [[nodiscard]] std::optional<std::uint64_t> ResolvedOriginNs() const noexcept
    {
        return originNs_;
    }
    [[nodiscard]] std::uint64_t WindowMs() const noexcept
    {
        return config_.windowMs;
    }

  private:
    struct Welford
    {
        std::uint64_t count{};
        double mean{};
        double m2{};

        void Push(double value) noexcept;
        [[nodiscard]] double PopulationStd() const noexcept;
    };

    struct EdgeAccum
    {
        std::uint64_t packets{};
        std::uint64_t ipBytes{};
        std::uint64_t firstNs{};
        std::uint64_t lastNs{};
    };

    struct NodeAccum
    {
        std::uint64_t packetsOut{};
        std::uint64_t packetsIn{};
        std::uint64_t ipBytesOut{};
        std::uint64_t ipBytesIn{};
        std::set<std::uint64_t> tcpFlows;
        std::set<std::uint64_t> udpFlows;
        Welford sizeStats;
        Welford iatMsStats;
        std::optional<std::uint64_t> lastPacketNs;
        std::map<std::uint32_t, std::pair<std::uint64_t, std::uint64_t>> outNeighbors; // ip -> (packets, bytes)
        std::set<std::uint32_t> inNeighbors;

        void RecordPacket(const parsing::ParsedPacket &packet, std::uint64_t flowSequence);
    };

    struct SliceAccum
    {
        std::uint64_t flowSequence{};
        std::uint8_t protocol{};
        std::uint64_t packetsA{};
        std::uint64_t ipBytesA{};
        std::uint64_t packetsB{};
        std::uint64_t ipBytesB{};
        std::uint64_t firstNs{};
        std::uint64_t lastNs{};
        Welford sizeStats;
        Welford iatMsStats;
        std::optional<std::uint64_t> lastPacketNs;
    };

    struct ActiveWindow
    {
        std::uint64_t windowIndex{};
        std::map<std::uint32_t, NodeAccum> nodes;
        std::map<std::pair<std::uint32_t, std::uint32_t>, EdgeAccum> edges;
        std::map<std::uint64_t, SliceAccum> slices;
    };

    struct PairHistory
    {
        std::optional<std::uint64_t> lastNs; // previous u->v packet (gap rule)
        std::deque<std::uint64_t> events;    // contact-event timestamps inside the history range
    };

    struct NodeHistory
    {
        std::map<std::uint32_t, PairHistory> pairs;
        // (window index, destinations with positive outgoing bytes) for the last H windows.
        std::deque<std::pair<std::uint64_t, std::set<std::uint32_t>>> outWindows;
    };

    [[nodiscard]] GraphWindow FinalizeWindow(ActiveWindow &active);
    [[nodiscard]] GraphWindow BuildIdleWindow(std::uint64_t windowIndex);
    void RecordHistory(const parsing::ParsedPacket &packet);
    [[nodiscard]] std::array<double, 3> HistoryFeatures(std::uint32_t ip, const NodeAccum &acc,
                                                        std::uint64_t windowIndex);
    void SweepHistory(std::uint64_t windowIndex);
    void AttributeRejected(std::uint64_t timestampNs);
    [[nodiscard]] bool HistoryEnabled() const noexcept
    {
        return config_.featureSchema == FeatureSchema::V2;
    }

    WindowConfig config_;
    std::uint64_t windowNs_{};
    std::optional<std::uint64_t> originNs_;
    std::optional<std::uint64_t> lastTimestampNs_;
    std::optional<std::uint64_t> lastPacketIndex_;
    std::optional<ActiveWindow> active_;
    std::map<std::uint32_t, NodeHistory> history_;
    std::optional<std::uint64_t> firstWindowIndex_;           // k0: first finalized window of this capture
    std::map<std::uint64_t, std::uint64_t> rejectedByWindow_; // window index -> rejected records
    // Rejected records seen before an implicit origin is known, grouped by absolute window grid index.
    std::optional<std::uint64_t> pendingRejectedGrid_;
    std::uint64_t pendingRejectedCount_{};
    std::uint64_t rejectedOutside_{};
    bool finished_{};
    bool failed_{};
};

[[nodiscard]] std::string FormatFlowId(std::uint64_t flowSequence);
} // namespace militantyx::graph
