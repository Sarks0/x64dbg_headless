#pragma once

// JSON-lines protocol for headless.exe, selected with -json.
// Requests arrive one per line on stdin; responses and events leave one per line
// on stdout. See docs/developers/headless-protocol.md.

#include "../bridge/bridgemain.h"

#include <atomic>
#include <functional>

namespace JsonProtocol
{
    // Runs a job on the GUI thread (the thread that owns command execution).
    typedef std::function<void(std::function<void()>)> Enqueue;

    // Take private copies of stdin and stdout for the protocol, then point the
    // process's standard handles at stderr and NUL so that stray output, and a
    // debuggee that inherits them, cannot corrupt the stream.
    bool Start();
    bool Active();

    // After the core is initialized: register debug-event callbacks and emit
    // the ready event.
    void Ready();

    // Read and dispatch requests until end of input or shutdown. Runs on the
    // command thread.
    void ReadLoop(const Enqueue & enqueue, const std::function<void()> & requestShutdown, const std::atomic<bool> & shutdownRequested);

    // Output that the text protocol prints.
    void OnLog(const char* text);
    void OnState(DBGSTATE state);
    void OnNotice(const char* kind, const char* text);

    // Emit the final event. Nothing is written after this.
    void Stop(const char* reason);
}
