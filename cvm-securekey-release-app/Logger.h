//-------------------------------------------------------------------------------------------------
// <copyright file="Logger.h" company="Microsoft Corporation">
// Copyright (c) Microsoft Corporation.  All rights reserved.
// </copyright>
//-------------------------------------------------------------------------------------------------

#pragma once

#include <stdarg.h>
#include <cstdint>
#ifdef SKR_GUEST_ATTESTATION_C_API
#include <AttestationLogInfo.h>
#else
#include <AttestationClient.h>

using namespace attest;
#endif

class Logger
#ifndef SKR_GUEST_ATTESTATION_C_API
    : public AttestationLogger
#endif
{
private:
    bool isTraceOn = false;
public:
    Logger() = default;

    Logger(bool isTraceOn){
        this->isTraceOn = isTraceOn;
    }

#ifdef SKR_GUEST_ATTESTATION_C_API
    AttestationLogInfo GetLogInfo() { return {&Logger::Log, this}; }
    static void Log(void *context, const char *log_tag, LogLevel level,
                    const char *function, int line, const char *message);
#else
    void Log(const char *log_tag,
             AttestationLogger::LogLevel level,
             const char *function,
             const int line,
             const char *fmt,
             ...);
#endif
};
