#pragma once

// The protocol's "run" request: a child "headless.exe run ..." in its own job
// object, so a run is isolated from the serving debugger and "run_cancel" or
// server shutdown kills the child and everything the sample started.

#include "servecore.h"

#include <functional>
#include <future>
#include <mutex>
#include <string>
#include <thread>

namespace ServeRun
{
    struct Result
    {
        std::string runId;
        std::string runDir;   // relative to the work directory, '/' separated
        unsigned long exitCode = 0;
        bool cancelled = false;
        bool serverTimeout = false; // the server's hard cap ended it
        std::string reportJson = "null";
        std::string filesJson = "[]";
        std::string consoleTail;
    };

    class Manager
    {
    public:
        ~Manager();

        // samplePath and workDir are absolute. On failure errorCode is
        // "busy", "run_failed" or "io_error". onStarted runs after the worker
        // is created (and before its work begins), without holding mLock;
        // onFinished runs on the worker thread.
        bool start(const Serve::RunRequest & request, const std::wstring & samplePath, const std::wstring & workDir,
                   const std::function<void(const Result &)> & onFinished,
                   const std::function<void(const std::string &, unsigned long)> & onStarted,
                   std::string & runId, unsigned long & pid, std::string & errorCode, std::string & error);
        // False when no run is active.
        bool cancel();
        // Kill any run and wait for its worker. Nothing starts afterwards.
        void shutdown();

    private:
        void worker(void* process, void* job, unsigned long capMs, Result result, std::wstring workDir, std::wstring runRelative, std::function<void(const Result &)> onFinished, std::shared_future<void> startedGate);

        std::mutex mLock;
        void* mJob = nullptr; // the active run's job, owned by its worker
        bool mBusy = false;
        bool mCancelled = false;
        bool mShutdown = false;
        unsigned mCounter = 0;
        std::thread mThread;
    };
}
