#pragma once

// Collection for `headless run` (D3): memory and module dumps, a live
// analysis export, and API tracing. Used by dynamicrun.cpp.

#include "_global.h"
#include "runcollect.h"

struct json_t;

namespace DynamicCollect
{
    struct Options
    {
        String dumpDir;                   // empty: no dumps
        uint64_t dumpLimitBytes = 0;      // total across all dumps
        uint64_t dumpItemLimitBytes = 0;  // one region or module
        String analysisOut;               // empty: no analysis export
        std::vector<RunCollect::ApiSpec> apis;
        uint32_t maxHitsPerApi = 1000;
    };

    // Breakpoints the collector owns are named with this prefix.
    const char* const BreakpointPrefix = "headless:";

    // Before launch: create the dump directory. false sets error.
    bool Prepare(const Options & options, String & error);
    // At the system breakpoint, process paused: set the exit hook and the
    // trace breakpoints for modules already loaded, and start watching loads.
    void Start(uint64_t startTick);
    // From the run loop while the process is paused, before it is resumed:
    // collects when the pause is the exit hook.
    void OnPaused();
    // From the run loop: disables trace breakpoints that reached their limit.
    void Poll();
    // At the end of a timeout, process paused.
    void CollectAtTimeout();
    // At a last-chance exception, process paused, before the sample dies.
    void CollectAtCrash();
    // Stop watching. Safe to call more than once.
    void Stop();
    // Add "collection" and "api_trace" to the report.
    void Report(json_t* root);

    // Shared with dynamichide.cpp.
    // Set a software breakpoint unless one exists; "set", "conflict" or "failed".
    // breaking false: break condition 0, so callbacks run and the sample resumes.
    const char* SetBreakpoint(duint address, const String & name, bool breaking);
    // module!function in a loaded module (function may be #ordinal); 0 if missing.
    duint ResolveExport(const String & moduleFile, const String & function);
}
