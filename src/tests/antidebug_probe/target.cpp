// Debuggee for src/headless/tests/run_smoke.py (D4).
//
//   antidebug_probe.exe        exit code = bitmask of the checks that saw a
//                              debugger (0: none did)
//   antidebug_probe.exe crash  writes through a null pointer
//
// The checks are the ones `headless run --hide` answers; see
// docs/developers/headless-engine.md, "What D4 implements".

#include <windows.h>
#include <string.h>

typedef LONG(NTAPI* NtQueryInformationProcess_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef LONG(NTAPI* NtSetInformationThread_t)(HANDLE, ULONG, PVOID, ULONG);
typedef LONG(NTAPI* NtQueryInformationThread_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);

enum Detected
{
    IsDebuggerPresentBit = 1,
    CheckRemoteBit = 2,
    DebugPortBit = 4,
    DebugObjectBit = 8,
    DebugFlagsBit = 16,
    NtGlobalFlagBit = 32,
    InvalidHandleBit = 64,
    ThreadHideBit = 128,
};

static bool closeInvalidHandleRaises()
{
    __try
    {
        CloseHandle((HANDLE)(ULONG_PTR)0x12345678);
    }
    __except(EXCEPTION_EXECUTE_HANDLER)
    {
        return true;
    }
    return false;
}

int main(int argc, char** argv)
{
    if(argc > 1 && strcmp(argv[1], "crash") == 0)
    {
        volatile int* nothing = nullptr;
        *nothing = 1;
        return 99;
    }

    int detected = 0;
    if(IsDebuggerPresent())
        detected |= IsDebuggerPresentBit;
    BOOL remote = FALSE;
    if(CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote) && remote)
        detected |= CheckRemoteBit;

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto queryProcess = (NtQueryInformationProcess_t)GetProcAddress(ntdll, "NtQueryInformationProcess");
    auto setThread = (NtSetInformationThread_t)GetProcAddress(ntdll, "NtSetInformationThread");
    auto queryThread = (NtQueryInformationThread_t)GetProcAddress(ntdll, "NtQueryInformationThread");

    ULONG_PTR port = 0;
    if(queryProcess(GetCurrentProcess(), 7, &port, sizeof(port), nullptr) == 0 && port)
        detected |= DebugPortBit;
    HANDLE debugObject = nullptr;
    if(queryProcess(GetCurrentProcess(), 0x1E, &debugObject, sizeof(debugObject), nullptr) == 0)
        detected |= DebugObjectBit; // success means a debug object exists
    ULONG flags = 1;
    if(queryProcess(GetCurrentProcess(), 0x1F, &flags, sizeof(flags), nullptr) == 0 && flags == 0)
        detected |= DebugFlagsBit;

#ifdef _WIN64
    const size_t globalFlagOffset = 0xBC;
    BYTE* peb = (BYTE*)__readgsqword(0x60);
#else
    const size_t globalFlagOffset = 0x68;
    BYTE* peb = (BYTE*)__readfsdword(0x30);
#endif // _WIN64
    if(*(ULONG*)(peb + globalFlagOffset) & 0x70)
        detected |= NtGlobalFlagBit;

    if(closeInvalidHandleRaises())
        detected |= InvalidHandleBit;

    // Hide this thread, then ask whether it is hidden (Windows 8.1 and later
    // answer the query). The run's exit hook is hit on this thread later, so
    // the debugger must still see it.
    LONG setStatus = setThread(GetCurrentThread(), 0x11, nullptr, 0);
    BOOLEAN hidden = FALSE;
    LONG queryStatus = queryThread(GetCurrentThread(), 0x11, &hidden, sizeof(hidden), nullptr);
    if(setStatus != 0 || (queryStatus == 0 && !hidden))
        detected |= ThreadHideBit;

    char line[64];
    wsprintfA(line, "antidebug %d", detected);
    OutputDebugStringA(line);
    return detected;
}
