#include "militantyx/graph/window_graph.h"
#include <algorithm>
#include <cmath>
#include <limits>
#include <stdexcept>
#include <utility>

namespace militantyx::graph
{
namespace
{
constexpr std::uint64_t kNsPerMs = 1000000ULL;

double CleanZero(double value) noexcept
{
    return value == 0.0 ? 0.0 : value;
}
} // namespace

std::string FormatFlowId(std::uint64_t flowSequence)
{
    return "flow-" + std::to_string(flowSequence);
}

void WindowAccumulator::Welford::Push(double value) noexcept
{
    ++count;
    const double delta = value - mean;
    mean += delta / static_cast<double>(count);
    const double delta2 = value - mean;
    m2 += delta * delta2;
}

double WindowAccumulator::Welford::PopulationStd() const noexcept
{
    if (count < 2)
    {
        return 0.0;
    }
    const double variance = m2 / static_cast<double>(count);
    return variance > 0.0 ? std::sqrt(variance) : 0.0;
}

void WindowAccumulator::NodeAccum::RecordPacket(const parsing::ParsedPacket &packet, std::uint64_t flowSequence)
{
    sizeStats.Push(static_cast<double>(packet.ip_total_length));
    if (lastPacketNs)
    {
        const double iatMs = static_cast<double>(packet.timestamp_ns - *lastPacketNs) / static_cast<double>(kNsPerMs);
        iatMsStats.Push(iatMs);
    }
    lastPacketNs = packet.timestamp_ns;
    if (packet.protocol == 6)
    {
        tcpFlows.insert(flowSequence);
    }
    else if (packet.protocol == 17)
    {
        udpFlows.insert(flowSequence);
    }
}

WindowAccumulator::WindowAccumulator(WindowConfig config) : config_(std::move(config))
{
    if (config_.windowMs == 0 || config_.windowMs > std::numeric_limits<std::uint64_t>::max() / kNsPerMs)
    {
        throw std::invalid_argument("windowMs must be positive and fit in nanoseconds");
    }
    if (config_.featureSchema == FeatureSchema::V2 && config_.historyWindows == 0)
    {
        throw std::invalid_argument("historyWindows must be >= 1");
    }
    windowNs_ = config_.windowMs * kNsPerMs;
    if (config_.originNs)
    {
        if (*config_.originNs % kNsPerMs != 0)
        {
            throw std::invalid_argument("Explicit originNs must be an exact multiple of 1 ms");
        }
        originNs_ = config_.originNs;
    }
}

std::vector<GraphWindow> WindowAccumulator::Add(const parsing::ParsedPacket &packet, std::uint64_t flowSequence)
{
    if (finished_ || failed_)
    {
        throw std::logic_error("WindowAccumulator is closed or failed");
    }
    try
    {
        if (packet.protocol != 6 && packet.protocol != 17)
        {
            throw std::invalid_argument("WindowAccumulator requires TCP or UDP packet");
        }
        if ((lastTimestampNs_ && packet.timestamp_ns < *lastTimestampNs_) ||
            (lastPacketIndex_ && packet.packet_index <= *lastPacketIndex_))
        {
            throw std::invalid_argument("Non-monotonic packet sequence");
        }
        if (!originNs_)
        {
            const std::uint64_t grid = packet.timestamp_ns / windowNs_;
            originNs_ = grid * windowNs_;
            if (pendingRejectedGrid_)
            {
                // Rejected records in the first packet's window belong to window 0; earlier ones to no window.
                (*pendingRejectedGrid_ == grid ? rejectedByWindow_[0] : rejectedOutside_) += pendingRejectedCount_;
                pendingRejectedGrid_.reset();
                pendingRejectedCount_ = 0;
            }
        }
        if (packet.timestamp_ns < *originNs_)
        {
            throw std::invalid_argument("Packet timestamp precedes window origin");
        }
        const std::uint64_t windowIdx = (packet.timestamp_ns - *originNs_) / windowNs_;

        std::vector<GraphWindow> emitted;
        if (active_ && windowIdx > active_->windowIndex)
        {
            const std::uint64_t gap = windowIdx - active_->windowIndex - 1;
            if (gap > config_.maxEmptyGapWindows)
            {
                throw std::runtime_error("Window gap exceeds maxEmptyGapWindows limit");
            }
            const std::uint64_t previousIdx = active_->windowIndex;
            emitted.push_back(FinalizeWindow(*active_));
            for (std::uint64_t emptyIdx = previousIdx + 1; emptyIdx < windowIdx; ++emptyIdx)
            {
                emitted.push_back(BuildIdleWindow(emptyIdx));
            }
            active_.reset();
        }
        if (!active_)
        {
            active_.emplace();
            active_->windowIndex = windowIdx;
        }
        ActiveWindow &window = *active_;

        if (HistoryEnabled() && packet.src_ipv4 != packet.dst_ipv4)
        {
            RecordHistory(packet); // after emitting earlier windows, so they never see later packets
        }

        const std::uint32_t src = packet.src_ipv4;
        const std::uint32_t dst = packet.dst_ipv4;
        const std::uint16_t ipBytes = packet.ip_total_length;

        if (src == dst)
        {
            // T12: count both send/receive roles, but record size/IAT once and add no self-edge.
            auto &node = window.nodes[src];
            node.packetsOut += 1;
            node.packetsIn += 1;
            node.ipBytesOut += ipBytes;
            node.ipBytesIn += ipBytes;
            node.RecordPacket(packet, flowSequence);
        }
        else
        {
            auto &srcNode = window.nodes[src];
            srcNode.packetsOut += 1;
            srcNode.ipBytesOut += ipBytes;
            srcNode.RecordPacket(packet, flowSequence);
            auto &neighborStats = srcNode.outNeighbors[dst];
            neighborStats.first += 1;
            neighborStats.second += ipBytes;

            auto &dstNode = window.nodes[dst];
            dstNode.packetsIn += 1;
            dstNode.ipBytesIn += ipBytes;
            dstNode.RecordPacket(packet, flowSequence);
            dstNode.inNeighbors.insert(src);

            auto &edge = window.edges[{src, dst}];
            if (edge.packets == 0)
            {
                edge.firstNs = packet.timestamp_ns;
            }
            edge.packets += 1;
            edge.ipBytes += ipBytes;
            edge.lastNs = packet.timestamp_ns;
        }

        // Update FlowWindowSlice for B0 baseline and evidence.
        const std::pair<std::uint32_t, std::uint16_t> srcEp{src, packet.src_port};
        const std::pair<std::uint32_t, std::uint16_t> dstEp{dst, packet.dst_port};
        const bool forward = srcEp <= dstEp;
        auto &slice = window.slices[flowSequence];
        if (slice.sizeStats.count == 0)
        {
            slice.flowSequence = flowSequence;
            slice.protocol = packet.protocol;
            slice.firstNs = packet.timestamp_ns;
        }
        slice.lastNs = packet.timestamp_ns;
        if (forward)
        {
            slice.packetsA += 1;
            slice.ipBytesA += ipBytes;
        }
        else
        {
            slice.packetsB += 1;
            slice.ipBytesB += ipBytes;
        }
        slice.sizeStats.Push(static_cast<double>(ipBytes));
        if (slice.lastPacketNs)
        {
            const double iatMs =
                static_cast<double>(packet.timestamp_ns - *slice.lastPacketNs) / static_cast<double>(kNsPerMs);
            slice.iatMsStats.Push(iatMs);
        }
        slice.lastPacketNs = packet.timestamp_ns;

        lastTimestampNs_ = packet.timestamp_ns;
        lastPacketIndex_ = packet.packet_index;
        return emitted;
    }
    catch (...)
    {
        failed_ = true;
        throw;
    }
}

void WindowAccumulator::NoteRejected(std::uint64_t timestampNs)
{
    if (finished_ || failed_)
    {
        throw std::logic_error("WindowAccumulator is closed or failed");
    }
    if (originNs_)
    {
        AttributeRejected(timestampNs);
        return;
    }
    const std::uint64_t grid = timestampNs / windowNs_;
    if (pendingRejectedGrid_ && *pendingRejectedGrid_ != grid)
    {
        rejectedOutside_ += pendingRejectedCount_;
        pendingRejectedCount_ = 0;
    }
    pendingRejectedGrid_ = grid;
    ++pendingRejectedCount_;
}

void WindowAccumulator::AttributeRejected(std::uint64_t timestampNs)
{
    if (!originNs_ || timestampNs < *originNs_)
    {
        ++rejectedOutside_;
        return;
    }
    const std::uint64_t windowIdx = (timestampNs - *originNs_) / windowNs_;
    if (active_ && windowIdx < active_->windowIndex)
    {
        ++rejectedOutside_; // unreachable with monotonic input: that window is already emitted
        return;
    }
    ++rejectedByWindow_[windowIdx];
}

void WindowAccumulator::RecordHistory(const parsing::ParsedPacket &packet)
{
    auto &pair = history_[packet.src_ipv4].pairs[packet.dst_ipv4];
    if (!pair.lastNs || packet.timestamp_ns - *pair.lastNs > kBeaconGapNs)
    {
        pair.events.push_back(packet.timestamp_ns);
    }
    pair.lastNs = packet.timestamp_ns;
}

std::array<double, 3> WindowAccumulator::HistoryFeatures(std::uint32_t ip, const NodeAccum &acc,
                                                         std::uint64_t windowIndex)
{
    const std::uint64_t h = config_.historyWindows;
    const std::uint64_t k = windowIndex;
    std::array<double, 3> result{0.0, 0.0, 0.0};

    // Destinations with positive outgoing bytes in this window.
    std::set<std::uint32_t> current;
    std::uint64_t totalBytes = 0;
    for (const auto &[dst, stats] : acc.outNeighbors)
    {
        totalBytes += stats.second;
        if (stats.second > 0)
        {
            current.insert(dst);
        }
    }

    const auto it = history_.find(ip);
    if (it != history_.end())
    {
        auto &nodeHistory = it->second;
        // Seen(u, k): windows k-H .. k-1.
        const std::uint64_t seenLo = k >= h ? k - h : 0;
        while (!nodeHistory.outWindows.empty() && nodeHistory.outWindows.front().first < seenLo)
        {
            nodeHistory.outWindows.pop_front();
        }
        if (firstWindowIndex_.value_or(k) < k && totalBytes > 0)
        {
            std::set<std::uint32_t> seen;
            for (const auto &[idx, dsts] : nodeHistory.outWindows)
            {
                if (idx < k)
                {
                    seen.insert(dsts.begin(), dsts.end());
                }
            }
            std::uint64_t newBytes = 0;
            for (const auto &[dst, stats] : acc.outNeighbors)
            {
                if (!seen.contains(dst))
                {
                    newBytes += stats.second;
                }
            }
            result[0] = static_cast<double>(newBytes) / static_cast<double>(totalBytes);
        }

        // Beaconing over H windows including k: [start of max(k0, k-H+1), end of k).
        const std::uint64_t eventLo = k + 1 >= h ? k + 1 - h : 0;
        const std::uint64_t loNs = originNs_.value_or(0) + eventLo * windowNs_;
        bool found = false;
        double bestCv = 0.0;
        double bestMedianMs = 0.0;
        for (auto &[dst, pair] : nodeHistory.pairs) // ascending IPv4: strict < keeps the smallest on ties
        {
            while (!pair.events.empty() && pair.events.front() < loNs)
            {
                pair.events.pop_front();
            }
            if (pair.events.size() < kBeaconMinEvents)
            {
                continue;
            }
            std::vector<double> deltas;
            deltas.reserve(pair.events.size() - 1);
            for (std::size_t i = 1; i < pair.events.size(); ++i)
            {
                deltas.push_back(static_cast<double>(pair.events[i] - pair.events[i - 1]) /
                                 static_cast<double>(kNsPerMs));
            }
            double sum = 0.0;
            for (const double d : deltas)
            {
                sum += d;
            }
            const double mean = sum / static_cast<double>(deltas.size());
            double sq = 0.0;
            for (const double d : deltas)
            {
                sq += (d - mean) * (d - mean);
            }
            const double cv = std::sqrt(sq / static_cast<double>(deltas.size())) / mean;
            if (!found || cv < bestCv)
            {
                found = true;
                bestCv = cv;
                std::ranges::sort(deltas);
                const std::size_t n = deltas.size();
                bestMedianMs = n % 2 == 1 ? deltas[n / 2] : (deltas[n / 2 - 1] + deltas[n / 2]) / 2.0;
            }
        }
        if (found)
        {
            result[1] = CleanZero(1.0 / (1.0 + bestCv));
            result[2] = CleanZero(std::log1p(bestMedianMs / 1000.0));
        }
    }

    if (!current.empty())
    {
        auto &nodeHistory = history_[ip];
        nodeHistory.outWindows.emplace_back(k, std::move(current));
    }
    return result;
}

void WindowAccumulator::SweepHistory(std::uint64_t windowIndex)
{
    const std::uint64_t h = config_.historyWindows;
    if (windowIndex % h != 0)
    {
        return;
    }
    // Prune for the next window (k+1) and drop state that can no longer influence any feature.
    const std::uint64_t next = windowIndex + 1;
    const std::uint64_t seenLo = next >= h ? next - h : 0;
    const std::uint64_t eventLo = next + 1 >= h ? next + 1 - h : 0;
    const std::uint64_t loNs = originNs_.value_or(0) + eventLo * windowNs_;
    const std::uint64_t endNs = originNs_.value_or(0) + next * windowNs_;
    for (auto nodeIt = history_.begin(); nodeIt != history_.end();)
    {
        auto &nodeHistory = nodeIt->second;
        while (!nodeHistory.outWindows.empty() && nodeHistory.outWindows.front().first < seenLo)
        {
            nodeHistory.outWindows.pop_front();
        }
        for (auto pairIt = nodeHistory.pairs.begin(); pairIt != nodeHistory.pairs.end();)
        {
            auto &pair = pairIt->second;
            while (!pair.events.empty() && pair.events.front() < loNs)
            {
                pair.events.pop_front();
            }
            // Any future packet is at least endNs, so a pair silent for > G is equivalent to a fresh one.
            if (pair.events.empty() && pair.lastNs.value_or(0) + kBeaconGapNs < endNs)
            {
                pairIt = nodeHistory.pairs.erase(pairIt);
            }
            else
            {
                ++pairIt;
            }
        }
        if (nodeHistory.pairs.empty() && nodeHistory.outWindows.empty())
        {
            nodeIt = history_.erase(nodeIt);
        }
        else
        {
            ++nodeIt;
        }
    }
}

std::vector<GraphWindow> WindowAccumulator::Finish(std::optional<std::uint64_t> coverageEndNs)
{
    if (failed_)
    {
        throw std::logic_error("Cannot finalize failed WindowAccumulator");
    }
    finished_ = true;
    std::vector<GraphWindow> emitted;
    std::uint64_t lastEmittedIdx = 0;
    bool hasEmitted = false;
    if (active_)
    {
        lastEmittedIdx = active_->windowIndex;
        emitted.push_back(FinalizeWindow(*active_));
        active_.reset();
        hasEmitted = true;
    }
    if (coverageEndNs && originNs_ && *coverageEndNs > *originNs_)
    {
        const std::uint64_t endWindowIdx = (*coverageEndNs - *originNs_ - 1) / windowNs_;
        const std::uint64_t startIdx = hasEmitted ? lastEmittedIdx + 1 : 0;
        if (endWindowIdx >= startIdx)
        {
            const std::uint64_t gap = endWindowIdx - startIdx + 1;
            if (gap > config_.maxEmptyGapWindows)
            {
                throw std::runtime_error("Coverage end gap exceeds maxEmptyGapWindows limit");
            }
            for (std::uint64_t idx = startIdx; idx <= endWindowIdx; ++idx)
            {
                emitted.push_back(BuildIdleWindow(idx));
            }
        }
    }
    rejectedOutside_ += pendingRejectedCount_;
    pendingRejectedGrid_.reset();
    pendingRejectedCount_ = 0;
    for (const auto &[idx, count] : rejectedByWindow_)
    {
        rejectedOutside_ += count;
    }
    rejectedByWindow_.clear();
    return emitted;
}

GraphWindow WindowAccumulator::BuildIdleWindow(std::uint64_t windowIndex)
{
    ActiveWindow empty;
    empty.windowIndex = windowIndex;
    return FinalizeWindow(empty);
}

GraphWindow WindowAccumulator::FinalizeWindow(ActiveWindow &active)
{
    if (!firstWindowIndex_)
    {
        firstWindowIndex_ = active.windowIndex;
    }
    // Materialize explicit /32 target hosts even when they had zero packets.
    for (const std::uint32_t targetIp : config_.targets.ExplicitHosts())
    {
        active.nodes.try_emplace(targetIp);
    }

    GraphWindow window;
    window.windowIndex = active.windowIndex;
    const std::uint64_t originMs = *originNs_ / kNsPerMs;
    window.windowStartMs = originMs + active.windowIndex * config_.windowMs;
    window.windowEndMs = window.windowStartMs + config_.windowMs;
    if (HistoryEnabled())
    {
        window.historyComplete = active.windowIndex - *firstWindowIndex_ >= config_.historyWindows;
    }
    if (const auto rejected = rejectedByWindow_.find(active.windowIndex); rejected != rejectedByWindow_.end())
    {
        window.rejectedPackets = rejected->second;
        rejectedByWindow_.erase(rejected);
    }

    struct NodeEntry
    {
        std::uint32_t ip{};
        std::string hostId;
        const NodeAccum *accum{};
    };
    std::vector<NodeEntry> ordered;
    ordered.reserve(active.nodes.size());
    for (const auto &[ip, accum] : active.nodes)
    {
        ordered.push_back(NodeEntry{ip, FormatIpv4(ip), &accum});
    }
    std::ranges::sort(ordered, {}, &NodeEntry::hostId);

    std::map<std::uint32_t, std::size_t> ipToIndex;
    window.nodes.reserve(ordered.size());
    for (std::size_t idx = 0; idx < ordered.size(); ++idx)
    {
        const auto &entry = ordered[idx];
        ipToIndex[entry.ip] = idx;
        const auto &acc = *entry.accum;

        GraphNode node;
        node.ipv4 = entry.ip;
        node.hostId = entry.hostId;
        node.isTarget = config_.targets.Matches(entry.ip);
        if (node.isTarget)
        {
            window.hasTarget = true;
        }

        const std::size_t tcpCount = acc.tcpFlows.size();
        const std::size_t udpCount = acc.udpFlows.size();
        const std::size_t activeFlows = tcpCount + udpCount;

        const double totalPackets = static_cast<double>(acc.sizeStats.count);
        const bool missingIat = acc.sizeStats.count < 2;

        std::set<std::uint32_t> unionNeighbors = acc.inNeighbors;
        std::uint64_t totalNeighborOutBytes = 0;
        std::uint64_t maxNeighborOutBytes = 0;
        std::size_t repeatedDestinations = 0;
        for (const auto &[neighborIp, stats] : acc.outNeighbors)
        {
            unionNeighbors.insert(neighborIp);
            totalNeighborOutBytes += stats.second;
            if (stats.second > maxNeighborOutBytes)
            {
                maxNeighborOutBytes = stats.second;
            }
            if (stats.first >= 2)
            {
                ++repeatedDestinations;
            }
        }

        double entropy = 0.0;
        if (totalNeighborOutBytes > 0)
        {
            const double denom = static_cast<double>(totalNeighborOutBytes);
            for (const auto &[neighborIp, stats] : acc.outNeighbors)
            {
                if (stats.second > 0)
                {
                    const double p = static_cast<double>(stats.second) / denom;
                    entropy -= p * std::log(p);
                }
            }
            if (entropy < 0.0)
            {
                entropy = 0.0;
            }
        }

        const double largestDestFrac = totalNeighborOutBytes > 0 ? static_cast<double>(maxNeighborOutBytes) /
                                                                       static_cast<double>(totalNeighborOutBytes)
                                                                 : 0.0;
        const double repeatedDestFrac = !acc.outNeighbors.empty() ? static_cast<double>(repeatedDestinations) /
                                                                        static_cast<double>(acc.outNeighbors.size())
                                                                  : 0.0;

        node.features = {CleanZero(std::log1p(static_cast<double>(acc.packetsOut))),
                         CleanZero(std::log1p(static_cast<double>(acc.packetsIn))),
                         CleanZero(std::log1p(static_cast<double>(acc.ipBytesOut))),
                         CleanZero(std::log1p(static_cast<double>(acc.ipBytesIn))),
                         CleanZero(std::log1p(static_cast<double>(activeFlows))),
                         activeFlows > 0 ? static_cast<double>(tcpCount) / static_cast<double>(activeFlows) : 0.0,
                         activeFlows > 0 ? static_cast<double>(udpCount) / static_cast<double>(activeFlows) : 0.0,
                         totalPackets > 0.0 ? CleanZero(std::log1p(acc.sizeStats.mean)) : 0.0,
                         acc.sizeStats.count >= 2 ? CleanZero(std::log1p(acc.sizeStats.PopulationStd())) : 0.0,
                         !missingIat ? CleanZero(std::log1p(acc.iatMsStats.mean)) : 0.0,
                         !missingIat ? CleanZero(std::log1p(acc.iatMsStats.PopulationStd())) : 0.0,
                         missingIat ? 1.0 : 0.0,
                         CleanZero(std::log1p(static_cast<double>(acc.outNeighbors.size()))),
                         CleanZero(std::log1p(static_cast<double>(acc.inNeighbors.size()))),
                         CleanZero(std::log1p(static_cast<double>(unionNeighbors.size()))),
                         CleanZero(entropy),
                         CleanZero(largestDestFrac),
                         CleanZero(repeatedDestFrac)};
        if (HistoryEnabled())
        {
            const auto history = HistoryFeatures(entry.ip, acc, active.windowIndex);
            node.features.insert(node.features.end(), history.begin(), history.end());
        }

        std::vector<std::string> refs;
        refs.reserve(activeFlows);
        for (const auto seq : acc.tcpFlows)
        {
            refs.push_back(FormatFlowId(seq));
        }
        for (const auto seq : acc.udpFlows)
        {
            refs.push_back(FormatFlowId(seq));
        }
        std::ranges::sort(refs);
        node.evidenceRefs = std::move(refs);
        window.nodes.push_back(std::move(node));
    }

    if (HistoryEnabled())
    {
        SweepHistory(active.windowIndex);
    }

    window.edges.reserve(active.edges.size());
    for (const auto &[pair, stats] : active.edges)
    {
        window.edges.push_back(GraphEdge{ipToIndex.at(pair.first), ipToIndex.at(pair.second), stats.packets,
                                         stats.ipBytes, stats.firstNs, stats.lastNs});
    }
    std::ranges::sort(window.edges, [](const GraphEdge &lhs, const GraphEdge &rhs) {
        return std::tie(lhs.srcIndex, lhs.dstIndex) < std::tie(rhs.srcIndex, rhs.dstIndex);
    });

    window.slices.reserve(active.slices.size());
    for (const auto &[seq, s] : active.slices)
    {
        FlowWindowSlice slice;
        slice.windowIndex = active.windowIndex;
        slice.flowSequence = seq;
        slice.flowId = FormatFlowId(seq);
        slice.protocol = s.protocol;
        slice.packetsA = s.packetsA;
        slice.ipBytesA = s.ipBytesA;
        slice.packetsB = s.packetsB;
        slice.ipBytesB = s.ipBytesB;
        slice.firstNs = s.firstNs;
        slice.lastNs = s.lastNs;
        slice.durationMs = static_cast<double>(s.lastNs - s.firstNs) / static_cast<double>(kNsPerMs);
        slice.packetIpSizeMean = s.sizeStats.mean;
        slice.packetIpSizeStd = s.sizeStats.PopulationStd();
        slice.missingIat = s.sizeStats.count < 2;
        slice.packetIatMeanMs = slice.missingIat ? 0.0 : s.iatMsStats.mean;
        slice.packetIatStdMs = slice.missingIat ? 0.0 : s.iatMsStats.PopulationStd();
        window.slices.push_back(std::move(slice));
    }

    return window;
}
} // namespace militantyx::graph
