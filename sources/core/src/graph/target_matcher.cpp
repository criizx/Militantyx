#include "militantyx/graph/target_matcher.h"
#include <algorithm>
#include <charconv>
#include <stdexcept>

namespace militantyx::graph
{
namespace
{
std::string_view Trim(std::string_view text) noexcept
{
    while (!text.empty() &&
           (text.front() == ' ' || text.front() == '\t' || text.front() == '\r' || text.front() == '\n'))
    {
        text.remove_prefix(1);
    }
    while (!text.empty() && (text.back() == ' ' || text.back() == '\t' || text.back() == '\r' || text.back() == '\n'))
    {
        text.remove_suffix(1);
    }
    return text;
}
} // namespace

std::uint32_t ParseIpv4(std::string_view text)
{
    text = Trim(text);
    if (text.empty())
    {
        throw std::invalid_argument("Empty IPv4 address");
    }
    std::uint32_t result{};
    std::size_t start = 0;
    for (int octetIndex = 0; octetIndex < 4; ++octetIndex)
    {
        const auto dot = text.find('.', start);
        if ((octetIndex < 3 && dot == std::string_view::npos) || (octetIndex == 3 && dot != std::string_view::npos))
        {
            throw std::invalid_argument("Invalid IPv4 address: " + std::string(text));
        }
        const auto part = dot == std::string_view::npos ? text.substr(start) : text.substr(start, dot - start);
        if (part.empty() || (part.size() > 1 && part[0] == '0'))
        {
            throw std::invalid_argument("Invalid IPv4 octet: " + std::string(text));
        }
        unsigned value{};
        const auto parsed = std::from_chars(part.data(), part.data() + part.size(), value);
        if (parsed.ec != std::errc{} || parsed.ptr != part.data() + part.size() || value > 255U)
        {
            throw std::invalid_argument("Invalid IPv4 octet value: " + std::string(text));
        }
        result = (result << 8U) | value;
        start = dot + 1;
    }
    return result;
}

std::string FormatIpv4(std::uint32_t ip)
{
    return std::to_string((ip >> 24U) & 0xffU) + "." + std::to_string((ip >> 16U) & 0xffU) + "." +
           std::to_string((ip >> 8U) & 0xffU) + "." + std::to_string(ip & 0xffU);
}

void TargetMatcher::AddSpec(std::string_view spec)
{
    spec = Trim(spec);
    if (spec.empty())
    {
        throw std::invalid_argument("Empty target specification");
    }
    const auto slash = spec.find('/');
    const auto ipPart = slash == std::string_view::npos ? spec : spec.substr(0, slash);
    const std::uint32_t ip = ParseIpv4(ipPart);
    unsigned prefix = 32;
    if (slash != std::string_view::npos)
    {
        const auto prefixPart = spec.substr(slash + 1);
        if (prefixPart.empty())
        {
            throw std::invalid_argument("Missing CIDR prefix length: " + std::string(spec));
        }
        const auto parsed = std::from_chars(prefixPart.data(), prefixPart.data() + prefixPart.size(), prefix);
        if (parsed.ec != std::errc{} || parsed.ptr != prefixPart.data() + prefixPart.size() || prefix > 32U)
        {
            throw std::invalid_argument("Invalid CIDR prefix length: " + std::string(spec));
        }
    }
    const std::uint32_t mask = prefix == 0 ? 0U : (0xffffffffU << (32U - prefix));
    rules_.push_back(CidrRule{ip & mask, mask, prefix});
    if (prefix == 32)
    {
        if (std::ranges::find(explicitHosts_, ip) == explicitHosts_.end())
        {
            explicitHosts_.push_back(ip);
        }
    }
}

void TargetMatcher::AddCsv(std::string_view csv)
{
    std::size_t start = 0;
    while (start <= csv.size())
    {
        const auto comma = csv.find(',', start);
        const auto token = comma == std::string_view::npos ? csv.substr(start) : csv.substr(start, comma - start);
        AddSpec(token);
        if (comma == std::string_view::npos)
        {
            break;
        }
        start = comma + 1;
    }
}

bool TargetMatcher::Matches(std::uint32_t ip) const noexcept
{
    for (const auto &rule : rules_)
    {
        if ((ip & rule.mask) != rule.network)
        {
            continue;
        }
        // The network and broadcast addresses of a subnet are not hosts; /31 and /32 have neither.
        if (rule.prefixLength <= 30 && (ip == rule.network || ip == (rule.network | ~rule.mask)))
        {
            continue;
        }
        return true;
    }
    return false;
}
} // namespace militantyx::graph
