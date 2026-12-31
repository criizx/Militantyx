#include "militantyx/capture/pcap_file_source.h"
#include "militantyx/graph/exporter.h"
#include "militantyx/parsing/packet_decoder.h"
#ifdef MILITANTYX_ENABLE_LIVE
#include "militantyx/capture/live_packet_source.h"
#endif
#include <array>
#include <charconv>
#include <chrono>
#include <csignal>
#include <iostream>
#include <logger.h>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
namespace
{
volatile std::sig_atomic_t stopRequested = 0;
extern "C" void RequestStop(int)
{
    stopRequested = 1;
}
struct Options
{
    std::string file;
    std::string interface;
    // Unset means unlimited for --pcap; live capture falls back to 60 s / 100000 packets.
    std::optional<unsigned> seconds;
    std::optional<unsigned> packets;
    bool help{};
};
unsigned Number(const std::string &text)
{
    unsigned value{};
    const auto result = std::from_chars(text.data(), text.data() + text.size(), value);
    if (result.ec != std::errc{} || result.ptr != text.data() + text.size() || value == 0)
    {
        throw std::runtime_error("Expected a positive integer limit");
    }
    return value;
}
std::uint64_t ParseUint64(const std::string &text, bool allowZero)
{
    std::uint64_t value{};
    const auto result = std::from_chars(text.data(), text.data() + text.size(), value);
    if (result.ec != std::errc{} || result.ptr != text.data() + text.size() || (!allowZero && value == 0))
    {
        throw std::runtime_error("Invalid integer option value: " + text);
    }
    return value;
}
Options Parse(int argc, char **argv)
{
    Options options;
    for (int i = 1; i < argc; ++i)
    {
        const std::string arg = argv[i];
        if (arg == "--help")
        {
            options.help = true;
            continue;
        }
        if (arg != "--pcap" && arg != "--interface" && arg != "--seconds" && arg != "--packets")
        {
            throw std::runtime_error("Unknown option: " + arg);
        }
        if (++i == argc)
        {
            throw std::runtime_error("Missing option value");
        }
        const std::string value = argv[i];
        if (arg == "--pcap")
        {
            if (!options.file.empty())
            {
                throw std::runtime_error("Duplicate --pcap");
            }
            options.file = value;
        }
        if (arg == "--interface")
        {
            if (!options.interface.empty())
            {
                throw std::runtime_error("Duplicate --interface");
            }
            options.interface = value;
        }
        if (arg == "--seconds")
        {
            options.seconds = Number(value);
        }
        if (arg == "--packets")
        {
            options.packets = Number(value);
        }
    }
    if (!options.help && options.file.empty() == options.interface.empty())
    {
        throw std::runtime_error("Choose exactly one of --pcap or --interface");
    }
    if (!options.interface.empty())
    {
        options.seconds = options.seconds.value_or(60);
        options.packets = options.packets.value_or(100000);
    }
    return options;
}

int RunExtract(int argc, char **argv)
{
    try
    {
        militantyx::graph::ExtractConfig config;
        bool help = false;
        for (int i = 2; i < argc; ++i)
        {
            const std::string arg = argv[i];
            if (arg == "--help")
            {
                help = true;
                continue;
            }
            if (arg != "--pcap" && arg != "--targets" && arg != "--out" && arg != "--window-ms" &&
                arg != "--origin-ms" && arg != "--capture-id" && arg != "--scope" && arg != "--feature-schema" &&
                arg != "--history-windows")
            {
                throw std::runtime_error("Unknown extract option: " + arg);
            }
            if (++i == argc)
            {
                throw std::runtime_error("Missing value for option: " + arg);
            }
            const std::string value = argv[i];
            if (arg == "--pcap")
            {
                if (!config.pcapPath.empty())
                {
                    throw std::runtime_error("Duplicate --pcap");
                }
                config.pcapPath = value;
            }
            else if (arg == "--targets")
            {
                config.targets.AddCsv(value);
            }
            else if (arg == "--out")
            {
                if (!config.outputDir.empty())
                {
                    throw std::runtime_error("Duplicate --out");
                }
                config.outputDir = value;
            }
            else if (arg == "--window-ms")
            {
                config.windowMs = ParseUint64(value, false);
            }
            else if (arg == "--origin-ms")
            {
                config.originMs = ParseUint64(value, true);
            }
            else if (arg == "--capture-id")
            {
                config.captureId = value;
            }
            else if (arg == "--scope")
            {
                config.scope = value;
            }
            else if (arg == "--feature-schema")
            {
                if (value == "v1")
                {
                    config.featureSchema = militantyx::graph::FeatureSchema::V1;
                }
                else if (value == "v2")
                {
                    config.featureSchema = militantyx::graph::FeatureSchema::V2;
                }
                else
                {
                    throw std::runtime_error("--feature-schema must be v1 or v2");
                }
            }
            else if (arg == "--history-windows")
            {
                config.historyWindows = ParseUint64(value, false);
            }
        }
        if (!help && config.historyWindows && config.featureSchema != militantyx::graph::FeatureSchema::V2)
        {
            throw std::runtime_error("--history-windows requires --feature-schema v2");
        }
        if (help)
        {
            std::cout << "militantyx extract --pcap FILE --targets IP_OR_CIDR[,...] --out DIR\n"
                         "                   [--window-ms N] [--origin-ms N] [--capture-id ID] [--scope NAME]\n"
                         "                   [--feature-schema v2|v1 (default v2)] [--history-windows H (v2 only, "
                         "default 60)]\n"
                         "DIR must not already contain extract output; existing files are never overwritten.\n"
                         "Extracts flows, flow-window slices, host interaction graphs (21 host-window-v2 features,\n"
                         "or 18 host-window-v1 features with --feature-schema v1),\n"
                         "and quality counters into DIR (graphs.json, flows.ndjson, flow-window-slices.ndjson, "
                         "quality.json).\n";
            return 0;
        }
        militantyx::Logging::Log(militantyx::Logging::LogLevel::Info, "Starting offline extraction for {}",
                                 config.pcapPath.string());
        const auto summary = militantyx::graph::ExtractPcap(config);
        militantyx::Logging::Log(militantyx::Logging::LogLevel::Info,
                                 "Extraction completed: records={}, accepted={}, flows={}, slices={}, windows={}",
                                 summary.records, summary.accepted, summary.flowsTotal, summary.slicesTotal,
                                 summary.windowsEmitted);
        militantyx::Logging::Flush();
        std::cout << "{\"schema_version\":1,\"stage\":\"extract\",\"capture_id\":"
                  << militantyx::graph::EscapeJson(summary.captureId) << ",\"records\":" << summary.records
                  << ",\"accepted\":" << summary.accepted << ",\"rejected\":" << summary.rejected
                  << ",\"outside_scope\":" << summary.outsideScope << ",\"flows\":" << summary.flowsTotal
                  << ",\"slices\":" << summary.slicesTotal << ",\"windows\":" << summary.windowsEmitted
                  << ",\"windows_skipped_no_targets\":" << summary.windowsSkippedNoTargets
                  << ",\"windows_degraded\":" << summary.windowsDegraded
                  << ",\"eligible\":" << (summary.ineligibleReason.empty() ? "true" : "false") << "}\n";
        return 0;
    }
    catch (const std::exception &error)
    {
        militantyx::Logging::Log(militantyx::Logging::LogLevel::Error, "Extraction failed: {}", error.what());
        militantyx::Logging::Flush();
        std::cout << "{\"schema_version\":1,\"stage\":\"extract\",\"status\":\"error\"}\n";
        return 1;
    }
}

struct Summary
{
    std::uint64_t records{};
    std::uint64_t accepted{};
    std::uint64_t rejected{};
    std::uint64_t outside{};
    std::uint64_t truncated{};
    std::array<std::uint64_t, 8> issues{};
};
void Print(const Summary &s, const char *reason, bool complete)
{
    constexpr std::array names{"truncated_header",    "invalid_ipv4",         "invalid_transport",
                               "fragmented_ipv4",     "unsupported_link",     "unsupported_encapsulation",
                               "unsupported_network", "unsupported_transport"};
    std::cout << "{\"schema_version\":1,\"stage\":\"decode\",\"stop_reason\":\"" << reason
              << "\",\"source_exhausted\":" << (complete ? "true" : "false") << ",\"records\":" << s.records
              << ",\"accepted\":" << s.accepted << ",\"rejected\":" << s.rejected << ",\"outside_scope\":" << s.outside
              << ",\"payload_truncated\":" << s.truncated << ",\"issues\":{";
    for (std::size_t i = 0; i < names.size(); ++i)
    {
        if (i != 0)
        {
            std::cout << ',';
        }
        std::cout << '\"' << names[i] << "\":" << s.issues[i];
    }
    std::cout << "}}\n";
}
} // namespace

int main(int argc, char **argv)
{
    Summary summary;
    try
    {
        militantyx::Logging::Initialize();
        if (argc >= 2 && std::string_view(argv[1]) == "extract")
        {
            return RunExtract(argc, argv);
        }
        const auto options = Parse(argc, argv);
        if (options.help)
        {
            std::cout << "militantyx --pcap FILE | --interface NAME [--seconds N] [--packets N]\n"
                         "militantyx extract --pcap FILE --targets IP_OR_CIDR[,...] --out DIR [--window-ms N]\n"
                         "Decode-only summary by default; use 'extract' to export graphs, flows, and slices.\n";
            return 0;
        }
        militantyx::Logging::Log(militantyx::Logging::LogLevel::Info, "Starting {} decode session",
                                 options.file.empty() ? "live" : "offline");
        std::unique_ptr<militantyx::capture::PacketSource> source;
        std::uint32_t linkType = militantyx::parsing::kLinkTypeEthernet; // the live source requires Ethernet
        if (!options.file.empty())
        {
            auto file = std::make_unique<militantyx::capture::PcapFileSource>(options.file);
            linkType = file->metadata().link_type;
            source = std::move(file);
        }
        else
        {
#ifdef MILITANTYX_ENABLE_LIVE
            militantyx::capture::LiveCaptureConfig config;
            config.interface = options.interface;
            source = std::make_unique<militantyx::capture::LivePacketSource>(config);
#else
            throw std::runtime_error("Live capture was disabled at build time");
#endif
        }
        std::signal(SIGINT, RequestStop);
        std::signal(SIGTERM, RequestStop);
        std::optional<std::chrono::steady_clock::time_point> deadline;
        if (options.seconds)
        {
            deadline = std::chrono::steady_clock::now() + std::chrono::seconds(*options.seconds);
        }
        const char *reason = "packet_limit";
        bool exhausted = false;
        while (!options.packets || summary.records < *options.packets)
        {
            if (stopRequested != 0)
            {
                reason = "signal";
                break;
            }
            if (deadline && std::chrono::steady_clock::now() >= *deadline)
            {
                reason = "time_limit";
                break;
            }
            auto read = source->Read();
            if (std::holds_alternative<militantyx::capture::SourceEnd>(read))
            {
                reason = "eof";
                exhausted = true;
                break;
            }
            if (std::holds_alternative<militantyx::capture::SourceIdle>(read))
            {
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
                continue;
            }
            ++summary.records;
            const auto result =
                militantyx::parsing::DecodePacket(std::get<militantyx::capture::CapturedPacket>(read), linkType);
            if (const auto *packet = std::get_if<militantyx::parsing::ParsedPacket>(&result))
            {
                ++summary.accepted;
                if (packet->payload_truncated)
                {
                    ++summary.truncated;
                }
            }
            else
            {
                const auto issue = std::get<militantyx::parsing::ParseIssue>(result);
                ++summary.issues.at(static_cast<std::size_t>(issue));
                if (militantyx::parsing::IsOutsideScope(issue))
                {
                    ++summary.outside;
                }
                else
                {
                    ++summary.rejected;
                }
            }
        }
        militantyx::Logging::Log(militantyx::Logging::LogLevel::Info,
                                 "Decode stopped: reason={}, records={}, accepted={}, rejected={}, outside_scope={}",
                                 reason, summary.records, summary.accepted, summary.rejected, summary.outside);
        militantyx::Logging::Flush();
        Print(summary, reason, exhausted);
        return stopRequested != 0 ? 130 : 0;
    }
    catch (const std::exception &error)
    {
        militantyx::Logging::Log(militantyx::Logging::LogLevel::Error, "Decode failed: {}", error.what());
        militantyx::Logging::Flush();
        Print(summary, "error", false);
        return 1;
    }
}
