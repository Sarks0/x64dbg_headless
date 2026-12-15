#pragma once

// JSON-lines protocol for headless.exe. With -json, requests arrive one per
// line on stdin and responses and events leave one per line on stdout. With
// "serve", the same protocol runs over TCP or named pipes, one client at a
// time. See docs/developers/headless-protocol.md and headless-serve.md.

#include "../bridge/bridgemain.h"
#include "servecore.h"

#include <atomic>
#include <functional>
#include <string>
#include <vector>

namespace JsonProtocol
{
    // Runs a job on the GUI thread (the thread that owns command execution).
    typedef std::function<void(std::function<void()>)> Enqueue;

    // -json: take private copies of stdin and stdout for the protocol, then
    // point the process's standard handles at stderr and NUL so that stray
    // output, and a debuggee that inherits them, cannot corrupt the stream.
    bool Start();
    bool Active();

    // -json, after the core is initialized: register debug-event callbacks and
    // emit the ready event.
    void Ready();

    // -json: read and dispatch requests until end of input or shutdown. Runs
    // on the command thread.
    void ReadLoop(const Enqueue & enqueue, const std::function<void()> & requestShutdown, const std::atomic<bool> & shutdownRequested);

    struct ServeConfig
    {
        std::vector<Serve::Endpoint> listen;
        std::string token;   // empty: no hello required
        std::wstring workDir; // absolute; empty: no file or run methods
    };

    // serve, before the core starts: bind every listener, so a busy port fails
    // start-up. Marks the protocol active (events are kept for clients).
    bool OpenListeners(const ServeConfig & config, std::string & error);
    // serve, after the core is initialized: register debug-event callbacks and
    // start accepting clients.
    void StartServing(const Enqueue & enqueue, const std::function<void()> & requestShutdown);
    // serve: stop accepting, drop the client, kill an active run, wait for the
    // protocol's threads.
    void StopServing();

    // The reference view, kept for headless (see Serve::ReferenceTable).
    Serve::ReferenceTable & References();

    // Output that the text protocol prints.
    void OnLog(const char* text);
    void OnState(DBGSTATE state);
    void OnNotice(const char* kind, const char* text);
    // serve: notices are also written to the server's log.
    void SetNoticeSink(void (*sink)(const char* kind, const char* text));

    // Emit the final event. Nothing is written after this.
    void Stop(const char* reason);
}
