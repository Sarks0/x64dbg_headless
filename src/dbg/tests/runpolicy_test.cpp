// Host-independent tests for src/dbg/runpolicy.h.
//   c++ -std=c++14 -I src/dbg src/dbg/tests/runpolicy_test.cpp -o runpolicy_test && ./runpolicy_test

#include "runpolicy.h"

#include <cstdio>

static int failures = 0;

#define CHECK(cond) \
    do \
    { \
        if(!(cond)) \
        { \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            failures++; \
        } \
    } while(0)

static RunObservation obs(bool debugging, bool running, uint64_t now, bool sawExit = false)
{
    RunObservation o;
    o.debugging = debugging;
    o.running = running;
    o.nowMs = now;
    o.sawExitProcess = sawExit;
    return o;
}

static void testExitBeforeDeadline()
{
    RunPolicy p(1000);
    CHECK(p.step(obs(true, true, 0)) == RunAction::Wait);
    CHECK(p.step(obs(true, true, 500)) == RunAction::Wait);
    CHECK(p.step(obs(false, false, 600, true)) == RunAction::Finish);
    CHECK(p.end() == RunEnd::Exited);
    CHECK(RunExitCode(p.end()) == 0);
    // Finished stays finished.
    CHECK(p.step(obs(true, true, 700)) == RunAction::Finish);
}

static void testLostSession()
{
    RunPolicy p(1000);
    CHECK(p.step(obs(false, false, 10, false)) == RunAction::Finish);
    CHECK(p.end() == RunEnd::Lost);
    CHECK(RunExitCode(p.end()) == 5);
}

static void testStopsAreContinuedBeforeDeadline()
{
    RunPolicy p(1000);
    CHECK(p.step(obs(true, false, 0)) == RunAction::Continue);   // entry breakpoint
    CHECK(p.step(obs(true, true, 5)) == RunAction::Wait);
    CHECK(p.step(obs(true, false, 100)) == RunAction::Continue); // exception
    CHECK(p.step(obs(true, false, 999)) == RunAction::Continue);
    CHECK(p.continues() == 3);
    CHECK(p.end() == RunEnd::None);
}

static void testPausedAtDeadline()
{
    RunPolicy p(1000);
    CHECK(p.step(obs(true, false, 1000)) == RunAction::Finish);
    CHECK(p.end() == RunEnd::Timeout && p.paused());
    CHECK(RunExitCode(p.end()) == 4);
    CHECK(p.continues() == 0);
}

static void testPauseTakesEffect()
{
    RunPolicy p(1000);
    CHECK(p.step(obs(true, true, 1000)) == RunAction::Pause);
    CHECK(p.pauseRequests() == 1);
    CHECK(p.step(obs(true, true, 1100)) == RunAction::Wait);
    // The stop after the pause request is the final one, not continued.
    CHECK(p.step(obs(true, false, 1200)) == RunAction::Finish);
    CHECK(p.end() == RunEnd::Timeout && p.paused());
    CHECK(p.continues() == 0);
}

static void testPauseRetryThenGiveUp()
{
    RunPolicy p(1000);
    CHECK(p.step(obs(true, true, 1000)) == RunAction::Pause);
    CHECK(p.step(obs(true, true, 1000 + RunPolicy::RetryPauseMs - 1)) == RunAction::Wait);
    CHECK(p.step(obs(true, true, 1000 + RunPolicy::RetryPauseMs)) == RunAction::Pause);
    CHECK(p.pauseRequests() == 2);
    CHECK(p.step(obs(true, true, 1000 + RunPolicy::RetryPauseMs + 1)) == RunAction::Wait);
    CHECK(p.step(obs(true, true, 1000 + RunPolicy::GiveUpPauseMs - 1)) == RunAction::Wait);
    CHECK(p.step(obs(true, true, 1000 + RunPolicy::GiveUpPauseMs)) == RunAction::Finish);
    CHECK(p.end() == RunEnd::Timeout && !p.paused());
}

static void testExitWhilePausing()
{
    RunPolicy p(1000);
    CHECK(p.step(obs(true, true, 1000)) == RunAction::Pause);
    CHECK(p.step(obs(false, false, 1050, true)) == RunAction::Finish);
    CHECK(p.end() == RunEnd::Exited);
}

static void testZeroTimeout()
{
    RunPolicy p(0);
    CHECK(p.step(obs(true, true, 0)) == RunAction::Pause);
}

int main()
{
    testExitBeforeDeadline();
    testLostSession();
    testStopsAreContinuedBeforeDeadline();
    testPausedAtDeadline();
    testPauseTakesEffect();
    testPauseRetryThenGiveUp();
    testExitWhilePausing();
    testZeroTimeout();
    if(failures)
    {
        printf("%d failure(s)\n", failures);
        return 1;
    }
    puts("runpolicy_test: all passed");
    return 0;
}
