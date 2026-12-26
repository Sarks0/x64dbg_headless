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
    // A native or .NET PE this build can launch.
    bool CanLaunchNative(const String & file);
    // Run each line of a file as a debugger command; stop at the first failure.
    bool RunScriptLines(const String & script, String & error);
    // Rerun control-flow and xref analysis over the main module.
    bool RefreshAnalysis();
    // Arm the configured standard sample account for TitanEngine launches.
    // keepEnvironment leaves the credential env for later launches (serve);
    // batch runs clear it from their own process after reading it.
    bool SampleAccountBegin(String & error, bool keepEnvironment);
    // Restore the launch hook after one batch launch. The account stays alive
    // until the process exits (serve keeps it armed for later init calls).
    void SampleAccountEnd();
}
