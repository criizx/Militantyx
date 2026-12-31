#pragma once
#include "militantyx/parsing/packet_decoder.h"
#include <compare>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>
namespace militantyx::flow
{
struct Endpoint
{
    std::uint32_t ip{};
    std::uint16_t port{};
    auto operator<=>(const Endpoint &) const = default;
};
struct FlowKey
{
    std::string scope;
    std::uint8_t protocol{};
    Endpoint a;
    Endpoint b;
    auto operator<=>(const FlowKey &) const = default;
};
enum class EndReason : std::uint8_t
{
    Idle,
    Active,
    Reset,
    Closing,
    CaptureEnd
};
enum class Initiator : std::uint8_t
{
    Unknown,
    A,
    B
};
struct Counters
{
    std::uint64_t packets{};
    std::uint64_t bytes{};
    std::uint8_t flags{};
};
struct FlowRecord
{
    FlowKey key;
    std::uint64_t sequence{};
    std::uint64_t start{};
    std::uint64_t last{};
    Counters aToB;
    Counters bToA;
    Initiator initiator{Initiator::Unknown};
    bool finA{};
    bool finB{};
    bool truncated{};
    std::optional<std::uint64_t> closingSince;
    EndReason reason{EndReason::CaptureEnd};
};
struct FlowConfig
{
    std::uint64_t tcpIdle{120000000000ULL};
    std::uint64_t udpIdle{30000000000ULL};
    std::uint64_t active{300000000000ULL};
    std::uint64_t grace{2000000000ULL};
    std::size_t maxFlows{1000000};
};
struct AddResult
{
    std::uint64_t flow{};
    std::vector<FlowRecord> closed;
};
class FlowTable
{
  public:
    explicit FlowTable(FlowConfig options = {});
    // flow is the sequence of the flow that received the packet, even if RST closed it.
    [[nodiscard]] AddResult Add(const parsing::ParsedPacket &packet, const std::string &scope);
    [[nodiscard]] std::vector<FlowRecord> Finish();
    [[nodiscard]] std::size_t Size() const noexcept
    {
        return flows_.size();
    }

  private:
    [[nodiscard]] std::pair<std::uint64_t, EndReason> Deadline(const FlowRecord &flow) const noexcept;
    FlowConfig config_;
    std::map<FlowKey, FlowRecord> flows_;
    std::set<std::pair<std::uint64_t, FlowKey>> deadlines_;
    std::optional<std::uint64_t> lastTimestamp_;
    std::optional<std::uint64_t> lastIndex_;
    std::uint64_t nextSequence_{};
    bool finished_{};
    bool failed_{};
};
} // namespace militantyx::flow
