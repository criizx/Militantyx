#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <span>
#include <string>

namespace militantyx::graph
{
class Sha256
{
  public:
    Sha256() noexcept;
    void Update(std::span<const std::byte> data) noexcept;
    [[nodiscard]] std::array<std::uint8_t, 32> Digest();
    [[nodiscard]] std::string HexDigest();

  private:
    void Transform(const std::uint8_t block[64]) noexcept;

    std::array<std::uint32_t, 8> state_{};
    std::array<std::uint8_t, 64> buffer_{};
    std::size_t bufferLen_{};
    std::uint64_t totalBytes_{};
};

[[nodiscard]] std::string Sha256Hex(std::span<const std::byte> data);
[[nodiscard]] std::string Sha256FileHex(const std::filesystem::path &path);
} // namespace militantyx::graph
