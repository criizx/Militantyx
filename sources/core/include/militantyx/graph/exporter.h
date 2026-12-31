#pragma once
#include "militantyx/flow/flow_table.h"
#include "militantyx/graph/target_matcher.h"
#include "militantyx/graph/window_graph.h"
#include <array>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace militantyx::graph
{
// Returns input as a quoted JSON string.
[[nodiscard]] auto EscapeJson(std::string_view input) -> std::string;

struct ExtractConfig
{
    std::filesystem::path pcapPath;
    std::filesystem::path outputDir;
    TargetMatcher targets;
    std::uint64_t windowMs{60000};
    std::optional<std::uint64_t> originMs;
    std::optional<std::string> captureId;
    std::string scope{"default"};
    flow::FlowConfig flowConfig{};
    FeatureSchema featureSchema{FeatureSchema::V2};
    // History length H for host-window-v2 (default 60); must stay unset for v1.
    std::optional<std::uint64_t> historyWindows;
};

struct ExtractSummary
{
    std::string captureId;
    std::string pcapSha256;
    std::uint64_t windowMs{};
    std::optional<std::uint64_t> originNs;
    std::uint64_t records{};
    std::uint64_t accepted{};
    std::uint64_t rejected{};
    std::uint64_t outsideScope{};
    std::uint64_t payloadTruncated{};
    std::array<std::uint64_t, 8> issues{};
    std::uint64_t flowsTotal{};
    std::uint64_t slicesTotal{};
    std::uint64_t windowsEmitted{};
    std::uint64_t windowsSkippedNoTargets{};
    std::uint64_t windowsDegraded{};
    std::uint64_t windowsHistoryWarmup{};
    std::uint64_t rejectedOutsideWindows{};
    // Exported first/last windows not fully inside the span of captured records (ascending window ids).
    std::vector<std::uint64_t> partialEdgeWindows;
    // Empty when the capture yields at least one usable target window.
    std::string ineligibleReason;
    bool monotonicOk{true};
    FeatureSchema featureSchema{FeatureSchema::V1};
    std::uint64_t historyWindows{};
};

[[nodiscard]] ExtractSummary ExtractPcap(const ExtractConfig &config);
} // namespace militantyx::graph
