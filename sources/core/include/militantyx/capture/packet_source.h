#pragma once
#include "captured_packet.h"
#include <variant>
namespace militantyx::capture
{
struct SourceIdle
{
};
struct SourceEnd
{
};
using PacketRead = std::variant<CapturedPacket, SourceIdle, SourceEnd>;
class PacketSource
{
  public:
    virtual ~PacketSource() = default;
    [[nodiscard]] virtual PacketRead Read() = 0;
};
} // namespace militantyx::capture
