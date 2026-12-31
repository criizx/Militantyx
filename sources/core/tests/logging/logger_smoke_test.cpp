#include <logger.h>

int main()
{
    using militantyx::logging::Flush;
    using militantyx::logging::Initialize;
    using militantyx::logging::Log;
    using militantyx::logging::LoggerOptions;
    using militantyx::logging::LogLevel;
    using militantyx::logging::SetLevel;

    Initialize(LoggerOptions{.level = LogLevel::Trace});
    Log(LogLevel::Info, "militantyx logger initialized");
    Log(LogLevel::Debug, "Formatted value: {}", 42);
    SetLevel(LogLevel::Info);
    Flush();

    return 0;
}
