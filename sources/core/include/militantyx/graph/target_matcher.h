#pragma once
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace militantyx::graph
{
struct CidrRule
{
    std::uint32_t network{};
    std::uint32_t mask{};
    unsigned prefixLength{};
};

[[nodiscard]] std::uint32_t ParseIpv4(std::string_view text);
[[nodiscard]] std::string FormatIpv4(std::uint32_t ip);

class TargetMatcher
{
  public:
    void AddSpec(std::string_view spec);
    void AddCsv(std::string_view csv);

    // CIDR rules up to /30 do not match their own network and broadcast addresses.
    [[nodiscard]] bool Matches(std::uint32_t ip) const noexcept;
    [[nodiscard]] bool Empty() const noexcept
    {
        return rules_.empty();
    }
    // Single-host (/32) targets are materialized even in idle windows.
    [[nodiscard]] const std::vector<std::uint32_t> &ExplicitHosts() const noexcept
    {
        return explicitHosts_;
    }

  private:
    std::vector<CidrRule> rules_;
    std::vector<std::uint32_t> explicitHosts_;
};
} // namespace militantyx::graph
