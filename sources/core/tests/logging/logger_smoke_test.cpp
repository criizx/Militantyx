#include <logger.h>

int main()
{
    using militantyx::Logging::Flush;
    using militantyx::Logging::Initialize;
    using militantyx::Logging::Log;
    using militantyx::Logging::LoggerOptions;
    using militantyx::Logging::LogLevel;
    using militantyx::Logging::SetLevel;

    Initialize(LoggerOptions{.level = LogLevel::Trace});
    Log(LogLevel::Info, "militantyx logger initialized");
    Log(LogLevel::Debug, "Formatted value: {}", 42);
    SetLevel(LogLevel::Info);
    Flush();

    return 0;
}
