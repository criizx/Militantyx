#include "militantyx/capture/pcap_file_source.h"
#include <catch2/catch_test_macros.hpp>
#include <chrono>
#include <fstream>
#include <string>
using militantyx::capture::CaptureError;
using militantyx::capture::PcapFileSource;
namespace
{
militantyx::capture::CapturedPacket ReadPacket(PcapFileSource &source)
{
    auto packet = source.Next();
    if (!packet)
    {
        throw std::runtime_error("Expected a packet, got EOF");
    }
    return *packet;
}
template <unsigned count> void Append(std::string &bytes, std::uint32_t value, bool little)
{
    for (unsigned i = 0; i < count; ++i)
    {
        const auto shift = 8U * (little ? i : count - 1 - i);
        bytes.push_back(static_cast<char>((value >> shift) & 255U));
    }
}
std::string Header(bool little = true, bool nano = false, std::uint32_t linkType = 1)
{
    std::string bytes;
    Append<4>(bytes, nano ? 0xa1b23c4dU : 0xa1b2c3d4U, little);
    Append<2>(bytes, 2, little);
    Append<2>(bytes, 4, little);
    Append<4>(bytes, 0, little);
    Append<4>(bytes, 0, little);
    Append<4>(bytes, 65535, little);
    Append<4>(bytes, linkType, little);
    return bytes;
}
void Record(std::string &bytes, bool little, std::uint32_t fraction = 123, std::uint32_t captured = 3,
            std::uint32_t original = 4)
{
    Append<4>(bytes, 2, little);
    Append<4>(bytes, fraction, little);
    Append<4>(bytes, captured, little);
    Append<4>(bytes, original, little);
    bytes += "abc";
}
class Fixture
{
  public:
    explicit Fixture(const std::string &bytes)
    {
        const auto base = std::filesystem::temp_directory_path();
        for (unsigned attempt = 0; attempt < 1000; ++attempt)
        {
            directory_ = base / ("militantyx-pcap-" +
                                 std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + "-" +
                                 std::to_string(attempt));
            if (std::filesystem::create_directory(directory_))
            {
                break;
            }
            directory_.clear();
        }
        if (directory_.empty())
        {
            throw std::runtime_error("Cannot create fixture directory");
        }
        path = directory_ / "input.pcap";
        std::ofstream stream(path, std::ios::binary);
        stream.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    }
    ~Fixture()
    {
        std::error_code ignored;
        std::filesystem::remove_all(directory_, ignored);
    }
    Fixture(const Fixture &) = delete;
    Fixture &operator=(const Fixture &) = delete;
    Fixture(Fixture &&) = delete;
    Fixture &operator=(Fixture &&) = delete;
    std::filesystem::path path;

  private:
    std::filesystem::path directory_;
};
} // namespace
TEST_CASE("PCAP supports both byte orders and both timestamp precisions")
{
    for (const bool little : {false, true})
    {
        for (const bool nano : {false, true})
        {
            auto bytes = Header(little, nano);
            Record(bytes, little);
            Record(bytes, little);
            const Fixture fixture(bytes);
            PcapFileSource source(fixture.path);
            const auto first = ReadPacket(source);

            CHECK(first.timestampNs == 2000000000ULL + (nano ? 123ULL : 123000ULL));
            CHECK(first.packetIndex == 0);
            CHECK(first.originalLength == 4);
            REQUIRE(first.data.size() == 3);
            CHECK(first.data[0] == std::byte{'a'});
            CHECK(source.Metadata().littleEndian == little);
            CHECK(source.Metadata().nanosecondPrecision == nano);
            CHECK(ReadPacket(source).packetIndex == 1);
            CHECK(first.data[2] == std::byte{'c'});
            CHECK_FALSE(source.Next());
            CHECK_FALSE(source.Next());
        }
    }
}
TEST_CASE("PCAP empty capture and zero-byte records are valid")
{
    auto bytes = Header();
    const Fixture empty(bytes);
    PcapFileSource source(empty.path);
    CHECK_FALSE(source.Next());
    Record(bytes, true, 0, 0, 0);
    bytes.resize(bytes.size() - 3);
    const Fixture zero(bytes);
    PcapFileSource zeroSource(zero.path);
    REQUIRE(ReadPacket(zeroSource).data.empty());
    CHECK_FALSE(zeroSource.Next());
}
TEST_CASE("PCAP rejects every truncated global header")
{
    for (std::size_t size = 0; size < 24; ++size)
    {
        const Fixture fixture(Header().substr(0, size));
        REQUIRE_THROWS_AS(PcapFileSource(fixture.path), CaptureError);
    }
}
TEST_CASE("PCAP rejects unsupported global metadata")
{
    for (const auto offset : {0, 4, 6, 16, 20})
    {
        auto bytes = Header();
        bytes[static_cast<std::size_t>(offset)] = 0;
        if (offset == 16)
        {
            bytes[17] = 0;
        }
        const Fixture fixture(bytes);
        REQUIRE_THROWS_AS(PcapFileSource(fixture.path), CaptureError);
    }
}
TEST_CASE("PCAP distinguishes partial record from EOF and remains failed")
{
    auto bytes = Header();
    Record(bytes, true);
    for (std::size_t size = 25; size < bytes.size(); ++size)
    {
        const Fixture fixture(bytes.substr(0, size));
        PcapFileSource source(fixture.path);
        REQUIRE_THROWS_AS(source.Next(), CaptureError);
        REQUIRE_THROWS_AS(source.Next(), CaptureError);
    }
}
TEST_CASE("PCAP rejects invalid lengths and timestamp fractions")
{
    for (const auto kind : {0, 1, 2})
    {
        auto bytes = Header();
        Record(bytes, true, kind == 0 ? 1000000U : 0U, kind == 1 ? 5U : (kind == 2 ? 65536U : 3U),
               kind == 2 ? 65536U : 4U);
        const Fixture fixture(bytes);
        PcapFileSource source(fixture.path);
        REQUIRE_THROWS_AS(source.Next(), CaptureError);
    }
}

TEST_CASE("PCAP reader accepts Ethernet and Linux SLL/SLL2 link types only")
{
    for (const std::uint32_t linkType : {1U, 113U, 276U})
    {
        const Fixture fixture(Header(true, false, linkType));
        PcapFileSource source(fixture.path);
        CHECK(source.Metadata().linkType == linkType);
    }
    for (const std::uint32_t linkType : {0U, 101U, 105U, 228U})
    {
        const Fixture fixture(Header(true, false, linkType));
        CHECK_THROWS_AS(PcapFileSource(fixture.path), CaptureError);
    }
}
