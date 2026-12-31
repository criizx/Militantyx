// Acceptance scenarios T02-T04, T07, T08 (docs/ACCEPTANCE_SCENARIOS.md section 4).
#include "militantyx/capture/pcap_file_source.h"
#include "militantyx/parsing/packet_decoder.h"
#include <catch2/catch_test_macros.hpp>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <string>

using militantyx::capture::CapturedPacket;
using militantyx::capture::CaptureError;
using militantyx::capture::PcapFileSource;
using namespace militantyx::parsing;

namespace
{
// Ethernet + IPv4 (no options) + 20-byte TCP header; frame holds `captured` bytes of the full frame.
CapturedPacket TcpFrame(std::uint16_t ipTotalLength, std::size_t captured, std::uint16_t flagsAndOffset = 0)
{
    std::vector<std::byte> full(14U + ipTotalLength);
    auto set = [&](std::size_t i, unsigned v) { full[i] = static_cast<std::byte>(v); };
    set(12, 0x08);
    set(14, 0x45);
    set(16, ipTotalLength >> 8U);
    set(17, ipTotalLength & 255U);
    set(20, flagsAndOffset >> 8U);
    set(21, flagsAndOffset & 255U);
    set(23, 6);
    set(26, 198);
    set(27, 51);
    set(28, 100);
    set(29, 10);
    set(30, 10);
    set(33, 10);
    set(34, 0x01);
    set(35, 0xbb);
    set(36, 0xc3);
    set(37, 0x50);
    set(46, 0x50);
    set(47, 0x10);
    full.resize(captured);
    return CapturedPacket{1, 1, static_cast<std::uint32_t>(14U + ipTotalLength), std::move(full)};
}

template <unsigned count> void Append(std::string &bytes, std::uint32_t value)
{
    for (unsigned i = 0; i < count; ++i)
    {
        bytes.push_back(static_cast<char>((value >> (8U * i)) & 255U));
    }
}

std::string GlobalHeader()
{
    std::string bytes;
    Append<4>(bytes, 0xa1b2c3d4U);
    Append<2>(bytes, 2);
    Append<2>(bytes, 4);
    Append<4>(bytes, 0);
    Append<4>(bytes, 0);
    Append<4>(bytes, 65535);
    Append<4>(bytes, 1);
    return bytes;
}

void AddRecord(std::string &bytes, std::uint32_t seconds, const std::string &frame)
{
    Append<4>(bytes, seconds);
    Append<4>(bytes, 0);
    Append<4>(bytes, static_cast<std::uint32_t>(frame.size()));
    Append<4>(bytes, static_cast<std::uint32_t>(frame.size()));
    bytes += frame;
}

class TempPcap
{
  public:
    explicit TempPcap(const std::string &bytes)
    {
        path = std::filesystem::temp_directory_path() /
               ("militantyx-accept-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) +
                ".pcap");
        std::ofstream(path, std::ios::binary) << bytes;
    }
    ~TempPcap()
    {
        std::error_code ec;
        std::filesystem::remove(path, ec);
    }
    std::filesystem::path path;
};
} // namespace

TEST_CASE("T02 truncated payload with full headers is accepted and keeps IP bytes", "[acceptance]")
{
    const auto full = std::get<ParsedPacket>(DecodePacket(TcpFrame(100, 14 + 100)));
    const auto cut = std::get<ParsedPacket>(DecodePacket(TcpFrame(100, 14 + 20 + 20 + 10)));
    CHECK_FALSE(full.payloadTruncated);
    CHECK(cut.payloadTruncated);
    CHECK(cut.ipTotalLength == 100);
    CHECK(cut.srcIpv4 == full.srcIpv4);
    CHECK(cut.dstIpv4 == full.dstIpv4);
    CHECK(cut.srcPort == full.srcPort);
    CHECK(cut.dstPort == full.dstPort);
    CHECK(cut.tcpFlags == full.tcpFlags);
}

TEST_CASE("T03 incomplete TCP header is rejected as truncated_header", "[acceptance]")
{
    for (const std::size_t captured : {14U + 20U + 19U, 14U + 20U + 1U, 14U + 20U})
    {
        const auto result = DecodePacket(TcpFrame(100, captured));
        REQUIRE(std::holds_alternative<ParseIssue>(result));
        CHECK(std::get<ParseIssue>(result) == ParseIssue::TruncatedHeader);
        CHECK_FALSE(IsOutsideScope(std::get<ParseIssue>(result)));
    }
}

TEST_CASE("T03a TCP options cut by snaplen are accepted as payload truncation", "[acceptance]")
{
    // Data offset 8 (32-byte TCP header with options); only the fixed 20 bytes are captured.
    auto frame = TcpFrame(100, 14 + 20 + 20);
    frame.data[46] = std::byte{0x80};
    const auto result = DecodePacket(frame);
    REQUIRE(std::holds_alternative<ParsedPacket>(result));
    const auto parsed = std::get<ParsedPacket>(result);
    CHECK(parsed.payloadTruncated);
    CHECK(parsed.ipTotalLength == 100);
    CHECK(parsed.srcPort == 443);
    CHECK(parsed.tcpFlags == 0x10);
}

TEST_CASE("T04a A fragment of an unsupported transport stays outside scope", "[acceptance]")
{
    for (const std::uint16_t fragmentField : {std::uint16_t{0x2000}, std::uint16_t{0x0001}})
    {
        auto frame = TcpFrame(80, 14 + 80, fragmentField);
        frame.data[14 + 9] = std::byte{1}; // ICMP
        const auto result = DecodePacket(frame);
        REQUIRE(std::holds_alternative<ParseIssue>(result));
        CHECK(std::get<ParseIssue>(result) == ParseIssue::UnsupportedTransport);
        CHECK(IsOutsideScope(std::get<ParseIssue>(result)));
    }
}

TEST_CASE("T04 IPv4 fragment (MF=1) is excluded from flow input", "[acceptance]")
{
    const auto result = DecodePacket(TcpFrame(80, 14 + 80, 0x2000));
    REQUIRE(std::holds_alternative<ParseIssue>(result));
    CHECK(std::get<ParseIssue>(result) == ParseIssue::FragmentedIpv4);
    CHECK_FALSE(IsOutsideScope(std::get<ParseIssue>(result)));
}

TEST_CASE("T07 partial record header after the last record is a fatal source error", "[acceptance]")
{
    const auto frame = std::string(reinterpret_cast<const char *>(TcpFrame(60, 14 + 60).data.data()), 14 + 60);
    std::string bytes = GlobalHeader();
    AddRecord(bytes, 1, frame);
    AddRecord(bytes, 2, frame);
    bytes.append(7, '\x01'); // incomplete 16-byte record header
    const TempPcap file(bytes);
    PcapFileSource source(file.path);
    REQUIRE(source.Next().has_value());
    REQUIRE(source.Next().has_value());
    CHECK_THROWS_AS(source.Next(), CaptureError);
    // The source stays failed rather than silently reporting EOF.
    CHECK_THROWS_AS(source.Next(), CaptureError);
}

TEST_CASE("T08 global header only yields a normal EOF with zero records", "[acceptance]")
{
    const TempPcap file(GlobalHeader());
    PcapFileSource source(file.path);
    CHECK(source.Metadata().linkType == 1);
    CHECK_FALSE(source.Next().has_value());
    CHECK_FALSE(source.Next().has_value());
}
