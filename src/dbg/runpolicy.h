#pragma once

// Decisions for the headless `run` batch command: when to continue the
// debuggee, when to stop for the timeout, and how the run ended. Portable and
// free of debugger state, so it is unit-tested on any host
// (src/dbg/tests/runpolicy_test.cpp).

#include <cstdint>

enum class RunAction
{
    Wait,     // poll again
    Continue, // resume the paused debuggee (erun)
    Pause,    // request a pause (the deadline passed while it runs)
    Finish    // the run is over; see RunPolicy::end()
};

enum class RunEnd
{
    None,
    Exited,  // the process exited and the debugger saw it
    Lost,    // the session ended without an exit-process event
    Timeout, // the deadline passed; paused() says whether it stopped
};

struct RunObservation
{
    bool debugging = false;      // a session is open
    bool running = false;        // the debuggee is running (not paused)
    bool sawExitProcess = false; // an exit-process event was recorded
    uint64_t nowMs = 0;          // monotonic time
};

class RunPolicy
{
public:
    // A pause request that has not taken effect is repeated once after
    // RetryPauseMs (the core then uses a break-in thread), and the debuggee is
    // given up on after GiveUpPauseMs.
    static const uint64_t RetryPauseMs = 2500;
    static const uint64_t GiveUpPauseMs = 6000;

    explicit RunPolicy(uint64_t deadlineMs)
        : mDeadline(deadlineMs)
    {
    }

    RunAction step(const RunObservation & o)
    {
        if(mEnd != RunEnd::None)
            return RunAction::Finish;
        if(!o.debugging)
            return finish(o.sawExitProcess ? RunEnd::Exited : RunEnd::Lost, false);
        if(!o.running)
        {
            // Stopped. After the deadline, or once a pause was requested, this
            // is the stop the post-script runs at. Otherwise it is a breakpoint,
            // an exception, or the entry breakpoint, and the run goes on.
            if(mPauseRequested || o.nowMs >= mDeadline)
                return finish(RunEnd::Timeout, true);
            mContinues++;
            return RunAction::Continue;
        }
        if(o.nowMs < mDeadline)
            return RunAction::Wait;
        if(!mPauseRequested)
        {
            mPauseRequested = true;
            mPauseRequestedAt = o.nowMs;
            mPauseRequests = 1;
            return RunAction::Pause;
        }
        uint64_t sincePause = o.nowMs - mPauseRequestedAt;
        if(mPauseRequests == 1 && sincePause >= RetryPauseMs)
        {
            mPauseRequests = 2;
            return RunAction::Pause;
        }
        if(sincePause >= GiveUpPauseMs)
            return finish(RunEnd::Timeout, false);
        return RunAction::Wait;
    }

    RunEnd end() const
    {
        return mEnd;
    }
    // For RunEnd::Timeout: whether the debuggee is paused (the post-script can run).
    bool paused() const
    {
        return mPaused;
    }
    // Stops that were resumed automatically.
    unsigned continues() const
    {
        return mContinues;
    }
    unsigned pauseRequests() const
    {
        return mPauseRequests;
    }

private:
    RunAction finish(RunEnd end, bool paused)
    {
        mEnd = end;
        mPaused = paused;
        return RunAction::Finish;
    }

    uint64_t mDeadline;
    RunEnd mEnd = RunEnd::None;
    bool mPaused = false;
    bool mPauseRequested = false;
    uint64_t mPauseRequestedAt = 0;
    unsigned mPauseRequests = 0;
    unsigned mContinues = 0;
};

// Process exit code of `run` for a finished run. Script failures (2) and
// failures to open or contain the target (3) are decided before this.
inline int RunExitCode(RunEnd end)
{
    switch(end)
    {
    case RunEnd::Exited:
        return 0;
    case RunEnd::Timeout:
        return 4;
    case RunEnd::Lost:
    case RunEnd::None:
    default:
        return 5;
    }
}
