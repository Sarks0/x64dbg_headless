#pragma once

#include "_global.h"

// Run `headless analyze|export|script|run ...` and return the process exit code.
int RunAnalyzeCommand(int argc, const char* const* argv);

// `headless run ...` (dynamicrun.cpp).
int RunDynamicCommand(int argc, const char* const* argv);

// Shared by the batch commands.
namespace HeadlessBatch
{
    // Create the process and stop at the system breakpoint.
    bool OpenSuspended(const String & file, const String & arguments);
    // A PE the Windows loader accepts for this build's architecture.
    bool CanLaunchNative(const String & file);
    // Run each line of a file as a debugger command; stop at the first failure.
    bool RunScriptLines(const String & script, String & error);
    // Rerun control-flow and xref analysis over the main module.
    bool RefreshAnalysis();
}
