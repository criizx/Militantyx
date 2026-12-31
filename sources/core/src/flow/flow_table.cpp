#include "militantyx/flow/flow_table.h"
#include <algorithm>
#include <limits>
#include <stdexcept>
namespace militantyx::flow
{
FlowTable::FlowTable(FlowConfig options) : config_(options)
{
    if (!config_.tcpIdle || !config_.udpIdle || !config_.active || !config_.grace || !config_.maxFlows)
    {
        throw std::invalid_argument("Flow limits must be positive");
    }
}
namespace
{
std::uint64_t SaturatingAdd(std::uint64_t value, std::uint64_t delta) noexcept
{
    return value > std::numeric_limits<std::uint64_t>::max() - delta ? std::numeric_limits<std::uint64_t>::max()
                                                                     : value + delta;
}
} // namespace
// Earliest expiry wins; on ties Closing beats Active beats Idle.
std::pair<std::uint64_t, EndReason> FlowTable::Deadline(const FlowRecord &flow) const noexcept
{
    std::pair result{SaturatingAdd(flow.start, config_.active), EndReason::Active};
    if (flow.closingSince)
    {
        const auto closing = SaturatingAdd(*flow.closingSince, config_.grace);
        if (closing <= result.first)
        {
            result = {closing, EndReason::Closing};
        }
    }
    const auto idle = SaturatingAdd(flow.last, flow.key.protocol == 6 ? config_.tcpIdle : config_.udpIdle);
    if (idle < result.first)
    {
        result = {idle, EndReason::Idle};
    }
    return result;
}
AddResult FlowTable::Add(const parsing::ParsedPacket &packet, const std::string &scope)
{
    if (finished_ || failed_)
    {
        throw std::logic_error("Flow table is closed or failed");
    }
    try
    {
        if (scope.empty() || (packet.protocol != 6 && packet.protocol != 17))
        {
            throw std::invalid_argument("Flow requires scope and TCP/UDP packet");
        }
        if ((lastTimestamp_ && packet.timestampNs < *lastTimestamp_) ||
            (lastIndex_ && packet.packetIndex <= *lastIndex_))
        {
            throw std::invalid_argument("Non-monotonic packet sequence");
        }
        AddResult result;
        auto &closed = result.closed;
        while (!deadlines_.empty() && deadlines_.begin()->first <= packet.timestampNs)
        {
            auto node = flows_.extract(deadlines_.begin()->second);
            deadlines_.erase(deadlines_.begin());
            node.mapped().reason = Deadline(node.mapped()).second;
            closed.push_back(std::move(node.mapped()));
        }
        // Expired flows are reported in key order regardless of deadline order.
        std::ranges::sort(closed, {}, &FlowRecord::key);
        const Endpoint src{packet.srcIpv4, packet.srcPort};
        const Endpoint dst{packet.dstIpv4, packet.dstPort};
        const FlowKey key{scope, packet.protocol, std::min(src, dst), std::max(src, dst)};
        const bool forward = src == key.a;
        auto it = flows_.find(key);
        if (it == flows_.end())
        {
            if (flows_.size() >= config_.maxFlows)
            {
                throw std::runtime_error("Flow capacity exceeded; extraction must fail");
            }
            FlowRecord record;
            record.key = key;
            if (nextSequence_ == std::numeric_limits<std::uint64_t>::max())
            {
                throw std::overflow_error("Flow sequence overflow");
            }
            record.sequence = nextSequence_++;
            record.start = packet.timestampNs;
            if (packet.protocol == 17)
            {
                record.initiator = forward ? Initiator::A : Initiator::B;
            }
            it = flows_.emplace(key, std::move(record)).first;
        }
        else
        {
            deadlines_.erase({Deadline(it->second).first, key});
        }
        auto &flow = it->second;
        result.flow = flow.sequence;
        flow.last = packet.timestampNs;
        flow.truncated = flow.truncated || packet.payloadTruncated;
        auto &counter = forward ? flow.aToB : flow.bToA;
        if (counter.packets == std::numeric_limits<std::uint64_t>::max() ||
            counter.bytes > std::numeric_limits<std::uint64_t>::max() - packet.ipTotalLength)
        {
            throw std::overflow_error("Flow counters overflow");
        }
        ++counter.packets;
        counter.bytes += packet.ipTotalLength;
        counter.flags |= packet.tcpFlags;
        if (packet.protocol == 6)
        {
            if ((packet.tcpFlags & 0x12U) == 0x02U && flow.initiator == Initiator::Unknown)
            {
                flow.initiator = forward ? Initiator::A : Initiator::B;
            }
            if ((packet.tcpFlags & 1U) != 0)
            {
                (forward ? flow.finA : flow.finB) = true;
            }
            if (flow.finA && flow.finB && !flow.closingSince)
            {
                flow.closingSince = packet.timestampNs;
            }
            if ((packet.tcpFlags & 4U) != 0)
            {
                flow.reason = EndReason::Reset;
                closed.push_back(std::move(flow));
                flows_.erase(it);
                it = flows_.end();
            }
        }
        if (it != flows_.end())
        {
            deadlines_.emplace(Deadline(it->second).first, key);
        }
        lastTimestamp_ = packet.timestampNs;
        lastIndex_ = packet.packetIndex;
        return result;
    }
    catch (...)
    {
        failed_ = true;
        throw;
    }
}
std::vector<FlowRecord> FlowTable::Finish()
{
    if (failed_)
    {
        throw std::logic_error("Cannot finalize failed extraction");
    }
    finished_ = true;
    std::vector<FlowRecord> records;
    records.reserve(flows_.size());
    for (const auto &[key, flow] : flows_)
    {
        records.push_back(flow);
    }
    flows_.clear();
    deadlines_.clear();
    return records;
}
} // namespace militantyx::flow
