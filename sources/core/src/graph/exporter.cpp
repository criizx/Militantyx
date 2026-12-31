#include "militantyx/graph/exporter.h"
#include "militantyx/capture/pcap_file_source.h"
#include "militantyx/graph/sha256.h"
#include "militantyx/parsing/packet_decoder.h"
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <fstream>
#include <limits>
#include <map>
#include <span>
#include <sstream>
#include <stdexcept>
#include <vector>

namespace militantyx::graph
{
auto EscapeJson(std::string_view input) -> std::string
{
    std::string out;
    out.reserve(input.size() + 2);
    out.push_back('"');
    for (const char ch : input)
    {
        switch (ch)
        {
        case '"':
            out += "\\\"";
            break;
        case '\\':
            out += "\\\\";
            break;
        case '\b':
            out += "\\b";
            break;
        case '\f':
            out += "\\f";
            break;
        case '\n':
            out += "\\n";
            break;
        case '\r':
            out += "\\r";
            break;
        case '\t':
            out += "\\t";
            break;
        default:
            if (static_cast<unsigned char>(ch) < 0x20U)
            {
                char buf[8];
                std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(static_cast<unsigned char>(ch)));
                out += buf;
            }
            else
            {
                out.push_back(ch);
            }
            break;
        }
    }
    out.push_back('"');
    return out;
}

namespace
{
constexpr std::uint64_t kNsPerMs = 1000000ULL;

std::string FormatDouble(double value)
{
    if (!std::isfinite(value))
    {
        throw std::runtime_error("Non-finite feature value cannot be serialized to JSON");
    }
    if (value == 0.0)
    {
        return "0";
    }
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%.17g", value);
    return buf;
}

const char *InitiatorName(flow::Initiator initiator) noexcept
{
    switch (initiator)
    {
    case flow::Initiator::A:
        return "a";
    case flow::Initiator::B:
        return "b";
    case flow::Initiator::Unknown:
        return "unknown";
    }
    return "unknown";
}

const char *EndReasonName(flow::EndReason reason) noexcept
{
    switch (reason)
    {
    case flow::EndReason::Idle:
        return "idle_timeout";
    case flow::EndReason::Active:
        return "active_timeout";
    case flow::EndReason::Reset:
        return "reset";
    case flow::EndReason::Closing:
        return "closing";
    case flow::EndReason::CaptureEnd:
        return "capture_end";
    }
    return "capture_end";
}

constexpr std::array<std::string_view, 4> kOutputNames{"graphs.json", "flows.ndjson", "flow-window-slices.ndjson",
                                                       "quality.json"};

// Writes into "<target>.tmp"; Close() verifies the data and Publish() renames it. Until Keep() is called the
// destructor removes the file, published or not, so a failed extraction never leaves a partial output set.
// Removing a published target is safe because ExtractPcap refuses to start when any target already exists.
class AtomicFile
{
  public:
    explicit AtomicFile(std::filesystem::path targetPath)
        : target_(std::move(targetPath)), tmp_(target_.parent_path() / (target_.filename().string() + ".tmp")),
          stream_(tmp_, std::ios::binary | std::ios::trunc)
    {
        if (!stream_)
        {
            throw std::runtime_error("Cannot open temporary output file: " + tmp_.string());
        }
    }
    AtomicFile(const AtomicFile &) = delete;
    AtomicFile &operator=(const AtomicFile &) = delete;
    AtomicFile(AtomicFile &&) = delete;
    AtomicFile &operator=(AtomicFile &&) = delete;
    ~AtomicFile()
    {
        if (!kept_)
        {
            stream_.close();
            std::error_code ignored;
            std::filesystem::remove(published_ ? target_ : tmp_, ignored);
        }
    }
    [[nodiscard]] std::ostream &Stream() noexcept
    {
        return stream_;
    }
    auto Close() -> void
    {
        stream_.close();
        if (!stream_)
        {
            throw std::runtime_error("Failed writing temporary output file: " + tmp_.string());
        }
    }
    auto Publish() -> void
    {
        std::filesystem::rename(tmp_, target_);
        published_ = true;
    }
    auto Keep() noexcept -> void
    {
        kept_ = true;
    }

  private:
    std::filesystem::path target_;
    std::filesystem::path tmp_;
    std::ofstream stream_;
    bool published_{};
    bool kept_{};
};

std::span<const std::string_view> FeatureNames(FeatureSchema schema) noexcept
{
    return schema == FeatureSchema::V2 ? std::span<const std::string_view>(kHostWindowV2FeatureNames)
                                       : std::span<const std::string_view>(kHostWindowV1FeatureNames);
}

void WriteGraphsHeader(std::ostream &out, std::uint64_t windowMs, FeatureSchema schema)
{
    const auto featureNames = FeatureNames(schema);
    out << "{\n";
    out << "  \"schema_version\": 1,\n";
    out << "  \"window_ms\": " << windowMs << ",\n";
    out << "  \"feature_names\": [";
    for (std::size_t i = 0; i < featureNames.size(); ++i)
    {
        if (i != 0)
        {
            out << ", ";
        }
        out << EscapeJson(featureNames[i]);
    }
    out << "],\n";
    out << "  \"graphs\": [";
}

void WriteGraphsFooter(std::ostream &out, bool anyWindow)
{
    if (anyWindow)
    {
        out << "\n  ";
    }
    out << "]\n}\n";
}

void WriteGraph(std::ostream &out, const std::string &captureId, const GraphWindow &w, FeatureSchema schema, bool first)
{
    const auto featureNames = FeatureNames(schema);
    if (!first)
    {
        out << ',';
    }
    out << "\n    {\n";
    out << "      \"capture_id\": " << EscapeJson(captureId) << ",\n";
    out << "      \"window_id\": " << EscapeJson(std::to_string(w.windowIndex)) << ",\n";
    out << "      \"window_start_ms\": " << w.windowStartMs << ",\n";
    out << "      \"window_end_ms\": " << w.windowEndMs << ",\n";
    out << "      \"status\": " << (w.rejectedPackets > 0 ? "\"degraded\"" : "\"ok\"") << ",\n";
    out << "      \"rejected_packets\": " << w.rejectedPackets << ",\n";
    if (w.historyComplete)
    {
        out << "      \"history_complete\": " << (*w.historyComplete ? "true" : "false") << ",\n";
    }
    out << "      \"node_ids\": [";
    for (std::size_t i = 0; i < w.nodes.size(); ++i)
    {
        if (i != 0)
        {
            out << ", ";
        }
        out << EscapeJson(w.nodes[i].hostId);
    }
    out << "],\n";
    out << "      \"x\": [";
    for (std::size_t i = 0; i < w.nodes.size(); ++i)
    {
        if (i != 0)
        {
            out << ", ";
        }
        out << '[';
        for (std::size_t f = 0; f < featureNames.size(); ++f)
        {
            if (f != 0)
            {
                out << ", ";
            }
            out << FormatDouble(w.nodes[i].features[f]);
        }
        out << ']';
    }
    out << "],\n";
    out << "      \"edges\": [";
    for (std::size_t i = 0; i < w.edges.size(); ++i)
    {
        if (i != 0)
        {
            out << ", ";
        }
        out << '[' << w.edges[i].srcIndex << ", " << w.edges[i].dstIndex << ']';
    }
    out << "],\n";
    out << "      \"edge_ip_bytes\": [";
    for (std::size_t i = 0; i < w.edges.size(); ++i)
    {
        if (i != 0)
        {
            out << ", ";
        }
        out << w.edges[i].ipBytes;
    }
    out << "],\n";
    out << "      \"target_mask\": [";
    for (std::size_t i = 0; i < w.nodes.size(); ++i)
    {
        if (i != 0)
        {
            out << ", ";
        }
        out << (w.nodes[i].isTarget ? "true" : "false");
    }
    out << "],\n";
    out << "      \"evidence_refs\": [";
    for (std::size_t i = 0; i < w.nodes.size(); ++i)
    {
        if (i != 0)
        {
            out << ", ";
        }
        out << '[';
        for (std::size_t r = 0; r < w.nodes[i].evidenceRefs.size(); ++r)
        {
            if (r != 0)
            {
                out << ", ";
            }
            out << EscapeJson(w.nodes[i].evidenceRefs[r]);
        }
        out << ']';
    }
    out << "]\n";
    out << "    }";
}

auto WriteFlow(std::ostream &out, const std::string &captureId, const flow::FlowRecord &f) -> void
{
    out << "{\"capture_id\":" << EscapeJson(captureId) << ",\"flow_id\":" << EscapeJson(FormatFlowId(f.sequence))
        << ",\"protocol\":" << static_cast<unsigned>(f.key.protocol) << ",\"scope\":" << EscapeJson(f.key.scope)
        << ",\"a\":{\"ip\":" << EscapeJson(FormatIpv4(f.key.a.ip)) << ",\"port\":" << f.key.a.port << "}"
        << ",\"b\":{\"ip\":" << EscapeJson(FormatIpv4(f.key.b.ip)) << ",\"port\":" << f.key.b.port << "}"
        << ",\"initiator\":" << EscapeJson(InitiatorName(f.initiator))
        << ",\"start_ns\":" << EscapeJson(std::to_string(f.start))
        << ",\"last_ns\":" << EscapeJson(std::to_string(f.last)) << ",\"a_to_b\":{\"packets\":" << f.aToB.packets
        << ",\"bytes\":" << f.aToB.bytes << ",\"flags\":" << static_cast<unsigned>(f.aToB.flags) << "}"
        << ",\"b_to_a\":{\"packets\":" << f.bToA.packets << ",\"bytes\":" << f.bToA.bytes
        << ",\"flags\":" << static_cast<unsigned>(f.bToA.flags) << "}"
        << ",\"end_reason\":" << EscapeJson(EndReasonName(f.reason))
        << ",\"truncated\":" << (f.truncated ? "true" : "false") << "}\n";
}

void WriteSlicesNdjson(std::ostream &out, const std::string &captureId, const GraphWindow &w)
{
    const std::string windowId = std::to_string(w.windowIndex);
    for (const auto &s : w.slices)
    {
        out << "{\"capture_id\":" << EscapeJson(captureId) << ",\"window_id\":" << EscapeJson(windowId)
            << ",\"flow_id\":" << EscapeJson(s.flowId) << ",\"protocol\":" << static_cast<unsigned>(s.protocol)
            << ",\"packets_a\":" << s.packetsA << ",\"ip_bytes_a\":" << s.ipBytesA << ",\"packets_b\":" << s.packetsB
            << ",\"ip_bytes_b\":" << s.ipBytesB << ",\"first_ns\":" << EscapeJson(std::to_string(s.firstNs))
            << ",\"last_ns\":" << EscapeJson(std::to_string(s.lastNs))
            << ",\"duration_ms\":" << FormatDouble(s.durationMs)
            << ",\"packet_ip_size_mean\":" << FormatDouble(s.packetIpSizeMean)
            << ",\"packet_ip_size_std\":" << FormatDouble(s.packetIpSizeStd)
            << ",\"packet_iat_mean_ms\":" << FormatDouble(s.packetIatMeanMs)
            << ",\"packet_iat_std_ms\":" << FormatDouble(s.packetIatStdMs)
            << ",\"missing_iat\":" << (s.missingIat ? "true" : "false") << "}\n";
    }
}

std::string SerializeQualityJson(const ExtractSummary &s)
{
    constexpr std::array<std::string_view, 8> names{"truncated_header",    "invalid_ipv4",
                                                    "invalid_transport",   "fragmented_ipv4",
                                                    "unsupported_link",    "unsupported_encapsulation",
                                                    "unsupported_network", "unsupported_transport"};
    std::ostringstream out;
    out << "{\n";
    out << "  \"schema_version\": 1,\n";
    out << "  \"capture_id\": " << EscapeJson(s.captureId) << ",\n";
    out << "  \"pcap_sha256\": " << EscapeJson(s.pcapSha256) << ",\n";
    out << "  \"window_ms\": " << s.windowMs << ",\n";
    if (s.featureSchema == FeatureSchema::V2)
    {
        out << "  \"feature_schema\": \"host-window-v2\",\n";
        out << "  \"history_windows\": " << s.historyWindows << ",\n";
        out << "  \"windows_history_warmup\": " << s.windowsHistoryWarmup << ",\n";
    }
    if (s.originNs)
    {
        out << "  \"origin_ns\": " << EscapeJson(std::to_string(*s.originNs)) << ",\n";
    }
    else
    {
        out << "  \"origin_ns\": null,\n";
    }
    out << "  \"monotonic_ok\": " << (s.monotonicOk ? "true" : "false") << ",\n";
    out << "  \"records\": " << s.records << ",\n";
    out << "  \"accepted\": " << s.accepted << ",\n";
    out << "  \"rejected\": " << s.rejected << ",\n";
    out << "  \"outside_scope\": " << s.outsideScope << ",\n";
    out << "  \"payload_truncated\": " << s.payloadTruncated << ",\n";
    out << "  \"flows_total\": " << s.flowsTotal << ",\n";
    out << "  \"slices_total\": " << s.slicesTotal << ",\n";
    out << "  \"windows_emitted\": " << s.windowsEmitted << ",\n";
    out << "  \"windows_skipped_no_targets\": " << s.windowsSkippedNoTargets << ",\n";
    out << "  \"windows_degraded\": " << s.windowsDegraded << ",\n";
    out << "  \"rejected_outside_windows\": " << s.rejectedOutsideWindows << ",\n";
    out << "  \"partial_edge_windows\": [";
    for (std::size_t i = 0; i < s.partialEdgeWindows.size(); ++i)
    {
        out << (i != 0 ? ", " : "") << EscapeJson(std::to_string(s.partialEdgeWindows[i]));
    }
    out << "],\n";
    out << "  \"eligible\": " << (s.ineligibleReason.empty() ? "true" : "false") << ",\n";
    if (s.ineligibleReason.empty())
    {
        out << "  \"ineligible_reason\": null,\n";
    }
    else
    {
        out << "  \"ineligible_reason\": " << EscapeJson(s.ineligibleReason) << ",\n";
    }
    out << "  \"issues\": {\n";
    for (std::size_t i = 0; i < names.size(); ++i)
    {
        out << "    " << EscapeJson(names[i]) << ": " << s.issues[i];
        if (i + 1 < names.size())
        {
            out << ',';
        }
        out << '\n';
    }
    out << "  }\n";
    out << "}\n";
    return out.str();
}
} // namespace

ExtractSummary ExtractPcap(const ExtractConfig &config)
{
    if (config.pcapPath.empty() || config.outputDir.empty())
    {
        throw std::invalid_argument("pcapPath and outputDir are required");
    }
    if (config.targets.Empty())
    {
        throw std::invalid_argument("At least one --targets IP or CIDR is required");
    }
    if (config.scope.empty())
    {
        throw std::invalid_argument("scope must be non-empty");
    }

    if (config.featureSchema == FeatureSchema::V1 && config.historyWindows)
    {
        throw std::invalid_argument("historyWindows is only valid with feature schema v2");
    }
    if (config.historyWindows && *config.historyWindows == 0)
    {
        throw std::invalid_argument("historyWindows must be >= 1");
    }
    for (const auto name : kOutputNames)
    {
        const auto target = config.outputDir / name;
        if (std::filesystem::exists(std::filesystem::symlink_status(target)))
        {
            throw std::runtime_error("Refusing to overwrite existing output: " + target.string());
        }
    }

    ExtractSummary summary;
    summary.featureSchema = config.featureSchema;
    summary.historyWindows = config.historyWindows.value_or(60);
    summary.windowMs = config.windowMs;
    summary.pcapSha256 = Sha256FileHex(config.pcapPath);
    summary.captureId = (config.captureId && !config.captureId->empty()) ? *config.captureId : summary.pcapSha256;

    capture::PcapFileSource source(config.pcapPath);
    flow::FlowTable flowTable(config.flowConfig);

    WindowConfig winConfig;
    winConfig.windowMs = config.windowMs;
    winConfig.targets = config.targets;
    winConfig.featureSchema = config.featureSchema;
    winConfig.historyWindows = summary.historyWindows;
    if (config.originMs)
    {
        if (*config.originMs > std::numeric_limits<std::uint64_t>::max() / kNsPerMs)
        {
            throw std::invalid_argument("originMs overflows nanoseconds");
        }
        winConfig.originNs = *config.originMs * kNsPerMs;
    }
    WindowAccumulator accumulator(std::move(winConfig));

    // Windows are written as soon as they close and flows as soon as all earlier flows are closed, so memory is
    // bounded by one window, the feature history and the flows alive within one active timeout.
    const bool createdOutputDir = std::filesystem::create_directories(config.outputDir);
    struct OutputDirGuard
    {
        const std::filesystem::path &dir;
        bool created;
        bool keep{};
        ~OutputDirGuard()
        {
            std::error_code ignored;
            if (created && !keep && std::filesystem::is_empty(dir, ignored))
            {
                std::filesystem::remove(dir, ignored);
            }
        }
    } dirGuard{config.outputDir, createdOutputDir};
    AtomicFile graphsFile(config.outputDir / "graphs.json");
    AtomicFile slicesFile(config.outputDir / "flow-window-slices.ndjson");
    AtomicFile flowsFile(config.outputDir / "flows.ndjson");
    WriteGraphsHeader(graphsFile.Stream(), summary.windowMs, summary.featureSchema);

    // Sequences are dense, so holding back out-of-order records keeps flows.ndjson sorted by sequence.
    std::map<std::uint64_t, flow::FlowRecord> pendingFlows;
    auto collectFlows = [&](std::vector<flow::FlowRecord> &&batch) {
        for (auto &closed : batch)
        {
            const auto sequence = closed.sequence;
            pendingFlows.emplace(sequence, std::move(closed));
        }
        while (!pendingFlows.empty() && pendingFlows.begin()->first == summary.flowsTotal)
        {
            WriteFlow(flowsFile.Stream(), summary.captureId, pendingFlows.begin()->second);
            pendingFlows.erase(pendingFlows.begin());
            ++summary.flowsTotal;
        }
    };

    struct WindowSpan
    {
        std::uint64_t index{};
        std::uint64_t startMs{};
        std::uint64_t endMs{};
    };
    std::optional<WindowSpan> firstWindow;
    std::optional<WindowSpan> lastWindow;
    auto collectWindows = [&](std::vector<GraphWindow> &&batch) {
        for (auto &w : batch)
        {
            if (w.hasTarget)
            {
                summary.slicesTotal += w.slices.size();
                if (w.rejectedPackets > 0)
                {
                    ++summary.windowsDegraded;
                }
                if (w.historyComplete && !*w.historyComplete)
                {
                    ++summary.windowsHistoryWarmup;
                }
                WriteGraph(graphsFile.Stream(), summary.captureId, w, summary.featureSchema,
                           summary.windowsEmitted == 0);
                WriteSlicesNdjson(slicesFile.Stream(), summary.captureId, w);
                ++summary.windowsEmitted;
                lastWindow = WindowSpan{w.windowIndex, w.windowStartMs, w.windowEndMs};
                if (!firstWindow)
                {
                    firstWindow = lastWindow;
                }
            }
            else
            {
                ++summary.windowsSkippedNoTargets;
            }
        }
    };

    std::optional<std::uint64_t> firstTsNs;
    std::optional<std::uint64_t> prevTsNs;
    while (auto captured = source.Next())
    {
        ++summary.records;
        if (prevTsNs && captured->timestampNs < *prevTsNs)
        {
            throw std::runtime_error("non_monotonic_capture: timestamp regressed at packet " +
                                     std::to_string(captured->packetIndex));
        }
        prevTsNs = captured->timestampNs;
        if (!firstTsNs)
        {
            firstTsNs = prevTsNs;
        }

        const auto decoded = parsing::DecodePacket(*captured, source.Metadata().linkType);
        if (const auto *packet = std::get_if<parsing::ParsedPacket>(&decoded))
        {
            ++summary.accepted;
            if (packet->payloadTruncated)
            {
                ++summary.payloadTruncated;
            }
            auto flowRes = flowTable.Add(*packet, config.scope);
            collectFlows(std::move(flowRes.closed));
            collectWindows(accumulator.Add(*packet, flowRes.flow));
        }
        else
        {
            const auto issue = std::get<parsing::ParseIssue>(decoded);
            ++summary.issues.at(static_cast<std::size_t>(issue));
            if (parsing::IsOutsideScope(issue))
            {
                ++summary.outsideScope;
            }
            else
            {
                ++summary.rejected;
                accumulator.NoteRejected(captured->timestampNs);
            }
        }
    }

    collectFlows(flowTable.Finish());
    if (!pendingFlows.empty())
    {
        throw std::logic_error("Flow sequence gap: some flows were never closed");
    }
    collectWindows(accumulator.Finish());

    // Only records prove observation: an edge window is partial unless the record span covers it completely.
    if (firstWindow && lastWindow && firstTsNs && prevTsNs)
    {
        const auto partial = [&](const WindowSpan &w) {
            return *firstTsNs > w.startMs * kNsPerMs || *prevTsNs < w.endMs * kNsPerMs;
        };
        if (partial(*firstWindow))
        {
            summary.partialEdgeWindows.push_back(firstWindow->index);
        }
        if (lastWindow->index != firstWindow->index && partial(*lastWindow))
        {
            summary.partialEdgeWindows.push_back(lastWindow->index);
        }
    }
    summary.originNs = accumulator.ResolvedOriginNs();
    summary.rejectedOutsideWindows = accumulator.RejectedOutsideWindows();
    if (summary.records == 0)
    {
        summary.ineligibleReason = "no_records";
    }
    else if (summary.accepted == 0)
    {
        summary.ineligibleReason = "no_accepted_packets";
    }
    else if (summary.windowsEmitted == 0)
    {
        summary.ineligibleReason = "no_target_windows";
    }

    WriteGraphsFooter(graphsFile.Stream(), summary.windowsEmitted > 0);
    AtomicFile qualityFile(config.outputDir / "quality.json");
    qualityFile.Stream() << SerializeQualityJson(summary);
    // quality.json goes last: its presence marks a complete output set even if the process is killed here.
    const std::array<AtomicFile *, 4> outputs{&graphsFile, &flowsFile, &slicesFile, &qualityFile};
    for (auto *file : outputs)
    {
        file->Close();
    }
    for (auto *file : outputs)
    {
        file->Publish();
    }
    for (auto *file : outputs)
    {
        file->Keep();
    }
    dirGuard.keep = true;
    return summary;
}
} // namespace militantyx::graph
