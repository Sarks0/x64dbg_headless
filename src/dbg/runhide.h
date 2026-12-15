#pragma once

// Portable parts of `headless run --hide` (D4): what a process that is not
// being debugged gets back from the anti-debug queries the run answers, and
// how to return from an emulated call. No Windows headers, so
// src/dbg/tests/runhide_test.cpp builds anywhere.

#include <cstddef>
#include <cstdint>

namespace RunHide
{
    // PROCESSINFOCLASS / THREADINFOCLASS values.
    const uint32_t ProcessDebugPort = 7;
    const uint32_t ProcessDebugObjectHandle = 0x1E;
    const uint32_t ProcessDebugFlags = 0x1F;
    const uint32_t ThreadHideFromDebugger = 0x11;

    const uint32_t StatusSuccess = 0;
    const uint32_t StatusPortNotSet = 0xC0000353;

    // Exceptions a debugger makes visible that a normal run never raises:
    // closing an invalid handle, and closing a protected one.
    const uint32_t StatusInvalidHandle = 0xC0000008;
    const uint32_t StatusHandleNotClosable = 0xC0000235;

    struct Answer
    {
        uint32_t size = 0;    // bytes written to the output buffer
        uint64_t value = 0;   // what is written
        uint32_t status = 0;  // NTSTATUS returned
    };

    // NtQueryInformationProcess on the sample itself. false: not a debugger
    // query, or a length the real call would reject, so let the real call run.
    inline bool AnswerQueryProcess(uint32_t infoClass, uint32_t length, size_t pointerSize, Answer & out)
    {
        Answer answer;
        switch(infoClass)
        {
        case ProcessDebugPort:
            answer.size = uint32_t(pointerSize);
            answer.value = 0;
            answer.status = StatusSuccess;
            break;
        case ProcessDebugObjectHandle:
            answer.size = uint32_t(pointerSize);
            answer.value = 0;
            answer.status = StatusPortNotSet;
            break;
        case ProcessDebugFlags:
            answer.size = 4;
            answer.value = 1; // NoDebugInherit set: no debugger
            answer.status = StatusSuccess;
            break;
        default:
            return false;
        }
        if(length != answer.size)
            return false;
        out = answer;
        return true;
    }

    // NtSetInformationThread(ThreadHideFromDebugger) on a thread of the
    // sample: skipped (reported as success) so the debugger keeps seeing the
    // thread. The real call fails unless the length is 0; a sample that
    // probes for a hook with a bad length gets the real failure.
    inline bool EmulateSetThreadHide(uint32_t infoClass, uint32_t length, bool threadOfSample)
    {
        return infoClass == ThreadHideFromDebugger && length == 0 && threadOfSample;
    }

    // NtQueryInformationThread(ThreadHideFromDebugger) on a thread whose
    // hide request was skipped: answers TRUE, as the real call would after a
    // real hide. The output is one BOOLEAN.
    inline bool AnswerQueryThreadHide(uint32_t infoClass, uint32_t length, bool hideWasSkipped, Answer & out)
    {
        if(infoClass != ThreadHideFromDebugger || length != 1 || !hideWasSkipped)
            return false;
        out.size = 1;
        out.value = 1;
        out.status = StatusSuccess;
        return true;
    }

    // Bytes to add to the stack pointer when returning from an emulated
    // function at its first instruction: the return address, plus the
    // stdcall arguments on x86 (x64 callers own their stack arguments).
    inline size_t ReturnStackAdjust(size_t pointerSize, size_t argCount)
    {
        return pointerSize == 8 ? 8 : 4 + 4 * argCount;
    }

    // Where argument `index` (0-based) lives at a function's first
    // instruction, as an offset from the stack pointer, when it is on the
    // stack: x86 always, x64 from the fifth argument (after the return
    // address and the 32-byte home area). Returns false for x64 register
    // arguments (rcx, rdx, r8, r9).
    inline bool StackArgumentOffset(size_t pointerSize, size_t index, size_t & offset)
    {
        if(pointerSize == 8)
        {
            if(index < 4)
                return false;
            offset = 8 + 32 + 8 * (index - 4);
            return true;
        }
        offset = 4 + 4 * index;
        return true;
    }
}
