// Host-independent tests for src/dbg/runhide.h.
//   c++ -std=c++14 -I src/dbg src/dbg/tests/runhide_test.cpp -o runhide_test && ./runhide_test

#include "runhide.h"

#include <cstdio>

using namespace RunHide;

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

static void testQueryProcess()
{
    Answer a;
    CHECK(AnswerQueryProcess(ProcessDebugPort, 8, 8, a));
    CHECK(a.size == 8 && a.value == 0 && a.status == StatusSuccess);
    CHECK(AnswerQueryProcess(ProcessDebugPort, 4, 4, a) && a.size == 4);
    CHECK(!AnswerQueryProcess(ProcessDebugPort, 4, 8, a)); // wrong length: real call reports it

    CHECK(AnswerQueryProcess(ProcessDebugObjectHandle, 8, 8, a));
    CHECK(a.value == 0 && a.status == StatusPortNotSet);
    CHECK(!AnswerQueryProcess(ProcessDebugObjectHandle, 16, 8, a));

    CHECK(AnswerQueryProcess(ProcessDebugFlags, 4, 8, a));
    CHECK(a.size == 4 && a.value == 1 && a.status == StatusSuccess);
    CHECK(AnswerQueryProcess(ProcessDebugFlags, 4, 4, a));
    CHECK(!AnswerQueryProcess(ProcessDebugFlags, 8, 8, a));

    CHECK(!AnswerQueryProcess(0, 48, 8, a)); // ProcessBasicInformation
    CHECK(!AnswerQueryProcess(0x1A, 8, 8, a)); // ProcessWow64Information
}

static void testThreadHide()
{
    CHECK(EmulateSetThreadHide(ThreadHideFromDebugger, 0, true));
    CHECK(!EmulateSetThreadHide(ThreadHideFromDebugger, 4, true));
    CHECK(!EmulateSetThreadHide(ThreadHideFromDebugger, 0, false));
    CHECK(!EmulateSetThreadHide(0x10, 0, true));

    Answer a;
    CHECK(AnswerQueryThreadHide(ThreadHideFromDebugger, 1, true, a));
    CHECK(a.size == 1 && a.value == 1 && a.status == StatusSuccess);
    CHECK(!AnswerQueryThreadHide(ThreadHideFromDebugger, 1, false, a));
    CHECK(!AnswerQueryThreadHide(ThreadHideFromDebugger, 4, true, a));
    CHECK(!AnswerQueryThreadHide(0, 1, true, a));
}

static void testStack()
{
    // x64: just the return address.
    CHECK(ReturnStackAdjust(8, 5) == 8);
    // x86 stdcall: return address plus 4 bytes per argument (ret 0x14 for 5).
    CHECK(ReturnStackAdjust(4, 5) == 24);
    CHECK(ReturnStackAdjust(4, 4) == 20);

    size_t offset = 0;
    CHECK(!StackArgumentOffset(8, 0, offset));
    CHECK(!StackArgumentOffset(8, 3, offset));
    CHECK(StackArgumentOffset(8, 4, offset) && offset == 0x28);
    CHECK(StackArgumentOffset(8, 5, offset) && offset == 0x30);
    CHECK(StackArgumentOffset(4, 0, offset) && offset == 4);
    CHECK(StackArgumentOffset(4, 4, offset) && offset == 20);
}

int main()
{
    testQueryProcess();
    testThreadHide();
    testStack();
    if(failures)
    {
        printf("runhide_test: %d failure(s)\n", failures);
        return 1;
    }
    puts("runhide_test: all passed");
    return 0;
}
