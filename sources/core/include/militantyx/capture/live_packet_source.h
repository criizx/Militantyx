#pragma once
#include "packet_source.h"
#include <memory>
#include <string>
namespace militantyx::capture
{
struct LiveCaptureConfig
{
    std::string interface;
    int snaplen{65535};
    int bufferBytes{4 * 1024 * 1024};
    bool promiscuous{false};
};
struct CaptureStats
{
    unsigned received{};
    unsigned dropped{};
    unsigned interfaceDropped{};
};

class LivePacketSource final : public PacketSource
{
  public:
    explicit LivePacketSource(const LiveCaptureConfig &config);
    ~LivePacketSource() override;
    LivePacketSource(const LivePacketSource &) = delete;
    LivePacketSource &operator=(const LivePacketSource &) = delete;
    LivePacketSource(LivePacketSource &&) = delete;
    LivePacketSource &operator=(LivePacketSource &&) = delete;
    [[nodiscard]] PacketRead Read() override;
    [[nodiscard]] CaptureStats Stats() const;

  private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
void ValidateLiveConfig(const LiveCaptureConfig &config);
} // namespace militantyx::capture
