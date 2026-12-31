#include "militantyx/capture/pcap_file_source.h"
#include "militantyx/parsing/packet_decoder.h"
#include <array>
#include <span>
namespace militantyx::capture
{
namespace
{
constexpr std::uint32_t maxPacketBytes = 16U * 1024U * 1024U;
std::uint32_t Decode(std::span<const unsigned char> bytes, bool little)
{
    std::uint32_t result{};
    for (std::size_t i = 0; i < bytes.size(); ++i)
    {
        const auto position = little ? bytes.size() - 1 - i : i;
        result = (result << 8U) | bytes[position];
    }
    return result;
}
void ReadExact(std::istream &input, std::span<unsigned char> bytes)
{
    input.read(reinterpret_cast<char *>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    if (!input)
    {
        throw CaptureError("Truncated PCAP or input read failure");
    }
}
} // namespace
PcapFileSource::PcapFileSource(const std::filesystem::path &path) : input_(path, std::ios::binary)
{
    if (!input_)
    {
        throw CaptureError("Cannot open PCAP file");
    }
    std::array<unsigned char, 24> header{};
    ReadExact(input_, header);
    const auto magic = Decode(std::span(header).first(4), false);
    switch (magic)
    {
    case 0xd4c3b2a1U:
        metadata_.little_endian = true;
        break;
    case 0xa1b2c3d4U:
        break;
    case 0x4d3cb2a1U:
        metadata_.little_endian = true;
        metadata_.nanosecond_precision = true;
        break;
    case 0xa1b23c4dU:
        metadata_.nanosecond_precision = true;
        break;
    default:
        throw CaptureError("Unsupported PCAP magic (PCAPNG is not supported)");
    }
    const auto field = [&](std::size_t offset, std::size_t size) {
        return Decode(std::span(header).subspan(offset, size), metadata_.little_endian);
    };
    if (field(4, 2) != 2 || field(6, 2) != 4)
    {
        throw CaptureError("Unsupported PCAP version");
    }
    metadata_.snaplen = field(16, 4);
    metadata_.link_type = field(20, 4);
    if (metadata_.snaplen == 0)
    {
        throw CaptureError("PCAP snaplen must be positive");
    }
    if (!parsing::IsSupportedLinkType(metadata_.link_type))
    {
        throw CaptureError("Unsupported PCAP link type (Ethernet, Linux SLL and SLL2 are supported)");
    }
}
std::optional<CapturedPacket> PcapFileSource::next()
{
    if (failed_)
    {
        throw CaptureError("PCAP source is failed; reopen to retry");
    }
    try
    {
        std::array<unsigned char, 16> header{};
        input_.read(reinterpret_cast<char *>(header.data()), static_cast<std::streamsize>(header.size()));
        if (input_.gcount() == 0 && input_.eof() && !input_.bad())
        {
            return std::nullopt;
        }
        if (!input_)
        {
            throw CaptureError("Truncated PCAP record header or read failure");
        }
        const auto field = [&](std::size_t offset) {
            return Decode(std::span(header).subspan(offset, 4), metadata_.little_endian);
        };
        const auto seconds = field(0);
        const auto fraction = field(4);
        const auto captured = field(8);
        const auto original = field(12);
        const auto scale = metadata_.nanosecond_precision ? 1U : 1000U;
        if (fraction >= (metadata_.nanosecond_precision ? 1000000000U : 1000000U))
        {
            throw CaptureError("Invalid PCAP timestamp fraction");
        }
        if (captured > original || captured > metadata_.snaplen || captured > maxPacketBytes)
        {
            throw CaptureError("Invalid PCAP captured length or packet allocation limit exceeded");
        }
        CapturedPacket packet{static_cast<std::uint64_t>(seconds) * 1000000000ULL +
                                  static_cast<std::uint64_t>(fraction) * scale,
                              index_, original, std::vector<std::byte>(captured)};
        if (captured != 0)
        {
            input_.read(reinterpret_cast<char *>(packet.data.data()), static_cast<std::streamsize>(captured));
            if (!input_)
            {
                throw CaptureError("Truncated PCAP packet payload or read failure");
            }
        }
        ++index_;
        return packet;
    }
    catch (...)
    {
        failed_ = true;
        throw;
    }
}
} // namespace militantyx::capture
