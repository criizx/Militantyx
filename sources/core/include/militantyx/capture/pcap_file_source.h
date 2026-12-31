#pragma once
#include "captured_packet.h"
#include "packet_source.h"
#include <filesystem>
#include <fstream>
#include <optional>
#include <stdexcept>
namespace militantyx::capture
{
class CaptureError : public std::runtime_error
{
  public:
    using std::runtime_error::runtime_error;
};
class PcapFileSource final : public PacketSource
{
  public:
    explicit PcapFileSource(const std::filesystem::path &path);
    [[nodiscard]] std::optional<CapturedPacket> next();
    [[nodiscard]] PacketRead Read() override
    {
        auto packet = next();
        if (packet)
        {
            return std::move(*packet);
        }
        return SourceEnd{};
    }
    [[nodiscard]] const SourceMetadata &metadata() const noexcept
    {
        return metadata_;
    }

  private:
    std::ifstream input_;
    SourceMetadata metadata_{};
    std::uint64_t index_{};
    bool failed_{};
};
} // namespace militantyx::capture
