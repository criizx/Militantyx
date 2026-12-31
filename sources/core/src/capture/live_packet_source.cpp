#include "militantyx/capture/live_packet_source.h"
#include "militantyx/capture/pcap_file_source.h"
#include <cstring>
#include <limits>
#include <pcap/pcap.h>
namespace militantyx::capture
{
void ValidateLiveConfig(const LiveCaptureConfig &config)
{
    if (config.interface.empty() || config.interface.find('\0') != std::string::npos || config.snaplen < 1 ||
        config.snaplen > 16 * 1024 * 1024 || config.buffer_bytes < 1 || config.buffer_bytes > 256 * 1024 * 1024)
    {
        throw CaptureError("Invalid live interface, snaplen or buffer size");
    }
}
struct LivePacketSource::Impl
{
    std::unique_ptr<pcap_t, decltype(&pcap_close)> handle{nullptr, &pcap_close};
    std::uint64_t index{};
    bool failed{};
};
LivePacketSource::LivePacketSource(const LiveCaptureConfig &config) : impl_(std::make_unique<Impl>())
{
    ValidateLiveConfig(config);
    char error[PCAP_ERRBUF_SIZE]{};
    impl_->handle.reset(pcap_create(config.interface.c_str(), error));
    if (!impl_->handle)
    {
        throw CaptureError(error);
    }
    auto *handle = impl_->handle.get();
    if (pcap_set_snaplen(handle, config.snaplen) != 0 || pcap_set_promisc(handle, config.promiscuous ? 1 : 0) != 0 ||
        pcap_set_buffer_size(handle, config.buffer_bytes) != 0 || pcap_set_timeout(handle, 100) != 0 ||
        pcap_set_tstamp_precision(handle, PCAP_TSTAMP_PRECISION_MICRO) != 0)
    {
        throw CaptureError(pcap_geterr(handle));
    }
    const auto status = pcap_activate(handle);
    // Do not silently accept degraded capture settings reported as warnings.
    if (status != 0)
    {
        throw CaptureError(std::string(pcap_statustostr(status)) + ": " + pcap_geterr(handle));
    }
    if (pcap_datalink(handle) != DLT_EN10MB)
    {
        throw CaptureError("Live source requires Ethernet link type");
    }
    if (pcap_setnonblock(handle, 1, error) != 0)
    {
        throw CaptureError(error);
    }
}
LivePacketSource::~LivePacketSource() = default;
PacketRead LivePacketSource::Read()
{
    if (impl_->failed)
    {
        throw CaptureError("Live source failed; reopen to retry");
    }
    pcap_pkthdr *header = nullptr;
    const unsigned char *bytes = nullptr;
    const auto status = pcap_next_ex(impl_->handle.get(), &header, &bytes);
    if (status == 0)
    {
        return SourceIdle{};
    }
    if (status != 1)
    {
        impl_->failed = true;
        throw CaptureError(pcap_geterr(impl_->handle.get()));
    }
    if (!header || !bytes || header->caplen > header->len || header->caplen > 16U * 1024U * 1024U ||
        header->ts.tv_sec < 0 || header->ts.tv_usec < 0 || header->ts.tv_usec >= 1000000 ||
        static_cast<std::uint64_t>(header->ts.tv_sec) >
            (std::numeric_limits<std::uint64_t>::max() - 999999000ULL) / 1000000000ULL)
    {
        impl_->failed = true;
        throw CaptureError("Invalid live packet metadata");
    }
    CapturedPacket packet{static_cast<std::uint64_t>(header->ts.tv_sec) * 1000000000ULL +
                              static_cast<std::uint64_t>(header->ts.tv_usec) * 1000ULL,
                          impl_->index++, header->len, std::vector<std::byte>(header->caplen)};
    if (!packet.data.empty())
    {
        std::memcpy(packet.data.data(), bytes, packet.data.size());
    }
    return packet;
}
CaptureStats LivePacketSource::Stats() const
{
    pcap_stat stats{};
    if (pcap_stats(impl_->handle.get(), &stats) != 0)
    {
        throw CaptureError(pcap_geterr(impl_->handle.get()));
    }
    return {stats.ps_recv, stats.ps_drop, stats.ps_ifdrop};
}
} // namespace militantyx::capture
