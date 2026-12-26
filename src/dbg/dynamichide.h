#pragma once

// `headless run --hide` (D4): keep a sample from noticing the debugger
// through its PEB, the debug heap, the common NtQuery*/NtSet* checks, and
// invalid-handle exceptions. Used by dynamicrun.cpp.

#include "_global.h"

struct json_t;

namespace DynamicHide
{
    // Before launch: the sample inherits _NO_DEBUG_HEAP=1 from this process.
    void PrepareEnvironment();
    // After launch: put the variable back as it was.
    void RestoreEnvironment();
    // At the system breakpoint, process paused: clear the PEB flags, add the
    // exception filters, and set the emulation breakpoints.
    void Apply();
    // Stop answering. Filters are removed once the session has ended.
    void Stop();
    // Add "hide" to the report.
    void Report(json_t* root);
}
