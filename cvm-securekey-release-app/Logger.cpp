//-------------------------------------------------------------------------------------------------
// <copyright file="Logger.cpp" company="Microsoft Corporation">
// Copyright (c) Microsoft Corporation.  All rights reserved.
// </copyright>
//-------------------------------------------------------------------------------------------------

#include <iostream>
#include <stdio.h>
#include <stdarg.h>
#include <vector>
#include "Logger.h"

#ifdef SKR_GUEST_ATTESTATION_C_API
void Logger::Log(void *context, const char *log_tag, LogLevel level,
                 const char *function, int line, const char *message)
{
    const auto *logger = static_cast<const Logger *>(context);
    if (logger && logger->isTraceOn)
    {
        static const char *levels[] = {"Error", "Warn", "Info", "Debug"};
        const auto index = static_cast<unsigned int>(level);
        const char *name = index < 4 ? levels[index] : "Unknown";
        fprintf(stderr, "Level: %s Tag: %s %s:%d:%s\n",
                name, log_tag, function, line, message);
    }
}
#else
void Logger::Log(const char *log_tag,
                 attest::AttestationLogger::LogLevel level,
                 const char *function,
                 const int line,
                 const char *fmt,
                 ...)
{

    if (isTraceOn){
        va_list args;
        va_start(args, fmt);
        size_t len = std::vsnprintf(NULL, 0, fmt, args);
        va_end(args);

        std::vector<char> str(len + 1);

        va_start(args, fmt);
        std::vsnprintf(&str[0], len + 1, fmt, args);
        va_end(args);

        fprintf(stderr, "Level: %s Tag: %s %s:%d:%s\n", attest::AttestationLogger::LogLevelStrings[level].c_str(), log_tag, function, line, &str[0]);
    }
}
#endif
