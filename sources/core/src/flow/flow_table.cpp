#include "militantyx/flow/flow_table.h"
#include <algorithm>
#include <limits>
#include <stdexcept>
namespace militantyx::flow
{
FlowTable::FlowTable(FlowConfig options) : config(options)
{
    if (!config.tcpIdle || !config.udpIdle || !config.active || !config.grace || !config.maxFlows)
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
    std::pair result{SaturatingAdd(flow.start, config.active), EndReason::Active};
    if (flow.closingSince)
    {
        const auto closing = SaturatingAdd(*flow.closingSince, config.grace);
        if (closing <= result.first)
        {
            result = {closing, EndReason::Closing};
        }
    }
    const auto idle = SaturatingAdd(flow.last, flow.key.protocol == 6 ? config.tcpIdle : config.udpIdle);
    if (idle < result.first)
    {
        result = {idle, EndReason::Idle};
    }
    return result;
}
AddResult FlowTable::Add(const parsing::ParsedPacket &packet, const std::string &scope)
{
    if (finished || failed)
    {
        throw std::logic_error("Flow table is closed or failed");
    }
    try
    {
        if (scope.empty() || (packet.protocol != 6 && packet.protocol != 17))
        {
            throw std::invalid_argument("Flow requires scope and TCP/UDP packet");
        }
        if ((lastTimestamp && packet.timestamp_ns < *lastTimestamp) || (lastIndex && packet.packet_index <= *lastIndex))
        {
            throw std::invalid_argument("Non-monotonic packet sequence");
        }
        AddResult result;
        auto &closed = result.closed;
        while (!deadlines.empty() && deadlines.begin()->first <= packet.timestamp_ns)
        {
            auto node = flows.extract(deadlines.begin()->second);
            deadlines.erase(deadlines.begin());
            node.mapped().reason = Deadline(node.mapped()).second;
            closed.push_back(std::move(node.mapped()));
        }
        // Expired flows are reported in key order regardless of deadline order.
        std::ranges::sort(closed, {}, &FlowRecord::key);
        const Endpoint src{packet.src_ipv4, packet.src_port};
        const Endpoint dst{packet.dst_ipv4, packet.dst_port};
        const FlowKey key{scope, packet.protocol, std::min(src, dst), std::max(src, dst)};
        const bool forward = src == key.a;
        auto it = flows.find(key);
        if (it == flows.end())
        {
            if (flows.size() >= config.maxFlows)
            {
                throw std::runtime_error("Flow capacity exceeded; extraction must fail");
            }
            FlowRecord record;
            record.key = key;
            if (nextSequence == std::numeric_limits<std::uint64_t>::max())
            {
                throw std::overflow_error("Flow sequence overflow");
            }
            record.sequence = nextSequence++;
            record.start = packet.timestamp_ns;
            if (packet.protocol == 17)
            {
                record.initiator = forward ? Initiator::A : Initiator::B;
            }
            it = flows.emplace(key, std::move(record)).first;
        }
        else
        {
            deadlines.erase({Deadline(it->second).first, key});
        }
        auto &flow = it->second;
        result.flow = flow.sequence;
        flow.last = packet.timestamp_ns;
        flow.truncated = flow.truncated || packet.payload_truncated;
        auto &counter = forward ? flow.aToB : flow.bToA;
        if (counter.packets == std::numeric_limits<std::uint64_t>::max() ||
            counter.bytes > std::numeric_limits<std::uint64_t>::max() - packet.ip_total_length)
        {
            throw std::overflow_error("Flow counters overflow");
        }
        ++counter.packets;
        counter.bytes += packet.ip_total_length;
        counter.flags |= packet.tcp_flags;
        if (packet.protocol == 6)
        {
            if ((packet.tcp_flags & 0x12U) == 0x02U && flow.initiator == Initiator::Unknown)
            {
                flow.initiator = forward ? Initiator::A : Initiator::B;
            }
            if ((packet.tcp_flags & 1U) != 0)
            {
                (forward ? flow.finA : flow.finB) = true;
            }
            if (flow.finA && flow.finB && !flow.closingSince)
            {
                flow.closingSince = packet.timestamp_ns;
            }
            if ((packet.tcp_flags & 4U) != 0)
            {
                flow.reason = EndReason::Reset;
                closed.push_back(std::move(flow));
                flows.erase(it);
                it = flows.end();
            }
        }
        if (it != flows.end())
        {
            deadlines.emplace(Deadline(it->second).first, key);
        }
        lastTimestamp = packet.timestamp_ns;
        lastIndex = packet.packet_index;
        return result;
    }
    catch (...)
    {
        failed = true;
        throw;
    }
}
std::vector<FlowRecord> FlowTable::Finish()
{
    if (failed)
    {
        throw std::logic_error("Cannot finalize failed extraction");
    }
    finished = true;
    std::vector<FlowRecord> records;
    records.reserve(flows.size());
    for (const auto &[key, flow] : flows)
    {
        records.push_back(flow);
    }
    flows.clear();
    deadlines.clear();
    return records;
}
} // namespace militantyx::flow
