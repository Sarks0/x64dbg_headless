#include <windows.h>

// No CRT. The import set is kernel32 only, so static and suspended runs can be compared.

extern "C" __declspec(noinline) __declspec(dllexport) int OracleLeaf()
{
    return 42;
}

extern "C" __declspec(noinline) __declspec(dllexport) int OracleCaller()
{
    return OracleLeaf() + (int)GetCurrentProcessId();
}

extern "C" void start()
{
    OutputDebugStringA("oracle");
    OracleCaller();
    ExitProcess(0);
}
