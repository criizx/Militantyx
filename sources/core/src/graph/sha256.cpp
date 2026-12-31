#include "militantyx/graph/sha256.h"
#include <bit>
#include <cstring>
#include <fstream>
#include <stdexcept>

namespace militantyx::graph
{
namespace
{
constexpr std::array<std::uint32_t, 64> kRoundConstants{
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U};
} // namespace

Sha256::Sha256() noexcept
    : state_{0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU, 0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U}
{
}

void Sha256::Transform(const std::uint8_t block[64]) noexcept
{
    std::array<std::uint32_t, 64> w{};
    for (std::size_t i = 0; i < 16; ++i)
    {
        const std::size_t j = i * 4;
        w[i] = (static_cast<std::uint32_t>(block[j]) << 24U) | (static_cast<std::uint32_t>(block[j + 1]) << 16U) |
               (static_cast<std::uint32_t>(block[j + 2]) << 8U) | static_cast<std::uint32_t>(block[j + 3]);
    }
    for (std::size_t i = 16; i < 64; ++i)
    {
        const std::uint32_t s0 = std::rotr(w[i - 15], 7) ^ std::rotr(w[i - 15], 18) ^ (w[i - 15] >> 3U);
        const std::uint32_t s1 = std::rotr(w[i - 2], 17) ^ std::rotr(w[i - 2], 19) ^ (w[i - 2] >> 10U);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    auto [a, b, c, d, e, f, g, h] = state_;
    for (std::size_t i = 0; i < 64; ++i)
    {
        const std::uint32_t sigma1 = std::rotr(e, 6) ^ std::rotr(e, 11) ^ std::rotr(e, 25);
        const std::uint32_t ch = (e & f) ^ ((~e) & g);
        const std::uint32_t temp1 = h + sigma1 + ch + kRoundConstants[i] + w[i];
        const std::uint32_t sigma0 = std::rotr(a, 2) ^ std::rotr(a, 13) ^ std::rotr(a, 22);
        const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        const std::uint32_t temp2 = sigma0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    state_[0] += a;
    state_[1] += b;
    state_[2] += c;
    state_[3] += d;
    state_[4] += e;
    state_[5] += f;
    state_[6] += g;
    state_[7] += h;
}

void Sha256::Update(std::span<const std::byte> data) noexcept
{
    const auto *ptr = reinterpret_cast<const std::uint8_t *>(data.data());
    std::size_t remaining = data.size();
    totalBytes_ += remaining;

    if (bufferLen_ > 0)
    {
        const std::size_t space = 64 - bufferLen_;
        const std::size_t copyLen = remaining < space ? remaining : space;
        std::memcpy(buffer_.data() + bufferLen_, ptr, copyLen);
        bufferLen_ += copyLen;
        ptr += copyLen;
        remaining -= copyLen;
        if (bufferLen_ == 64)
        {
            Transform(buffer_.data());
            bufferLen_ = 0;
        }
    }
    while (remaining >= 64)
    {
        Transform(ptr);
        ptr += 64;
        remaining -= 64;
    }
    if (remaining > 0)
    {
        std::memcpy(buffer_.data(), ptr, remaining);
        bufferLen_ = remaining;
    }
}

std::array<std::uint8_t, 32> Sha256::Digest()
{
    const std::uint64_t totalBits = totalBytes_ * 8ULL;
    buffer_[bufferLen_++] = 0x80U;
    if (bufferLen_ > 56)
    {
        std::memset(buffer_.data() + bufferLen_, 0, 64 - bufferLen_);
        Transform(buffer_.data());
        bufferLen_ = 0;
    }
    std::memset(buffer_.data() + bufferLen_, 0, 56 - bufferLen_);
    for (int i = 0; i < 8; ++i)
    {
        buffer_[56 + static_cast<std::size_t>(i)] = static_cast<std::uint8_t>((totalBits >> (56 - i * 8)) & 0xffU);
    }
    Transform(buffer_.data());

    std::array<std::uint8_t, 32> out{};
    for (std::size_t i = 0; i < 8; ++i)
    {
        out[i * 4] = static_cast<std::uint8_t>((state_[i] >> 24U) & 0xffU);
        out[i * 4 + 1] = static_cast<std::uint8_t>((state_[i] >> 16U) & 0xffU);
        out[i * 4 + 2] = static_cast<std::uint8_t>((state_[i] >> 8U) & 0xffU);
        out[i * 4 + 3] = static_cast<std::uint8_t>(state_[i] & 0xffU);
    }
    return out;
}

std::string Sha256::HexDigest()
{
    static constexpr char kHex[] = "0123456789abcdef";
    const auto bytes = Digest();
    std::string hex;
    hex.reserve(64);
    for (const auto byte : bytes)
    {
        hex.push_back(kHex[byte >> 4U]);
        hex.push_back(kHex[byte & 0x0fU]);
    }
    return hex;
}

std::string Sha256Hex(std::span<const std::byte> data)
{
    Sha256 hasher;
    hasher.Update(data);
    return hasher.HexDigest();
}

std::string Sha256FileHex(const std::filesystem::path &path)
{
    std::ifstream input(path, std::ios::binary);
    if (!input)
    {
        throw std::runtime_error("Cannot open file for SHA-256: " + path.string());
    }
    Sha256 hasher;
    std::array<char, 65536> chunk{};
    while (input)
    {
        input.read(chunk.data(), static_cast<std::streamsize>(chunk.size()));
        const auto count = input.gcount();
        if (count > 0)
        {
            hasher.Update(std::as_bytes(std::span(chunk.data(), static_cast<std::size_t>(count))));
        }
    }
    if (input.bad())
    {
        throw std::runtime_error("Read error while hashing file: " + path.string());
    }
    return hasher.HexDigest();
}
} // namespace militantyx::graph
