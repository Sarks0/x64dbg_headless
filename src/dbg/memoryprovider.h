#pragma once

#include "_global.h"

// Memory seam for src/dbg. This is not MemoryProvider in src/cross/widgets/Bridge.h.
// MemSetProvider installs a provider for static mode. With none installed,
// MemGetProvider returns ProcessMemoryProvider, but the page functions in
// memory.cpp still call ReadProcessMemory and VirtualQueryEx directly with the
// caller's process handle, so live debugging is unchanged.
enum class ProviderMode
{
    Process,
    Static
};

class IMemoryProvider
{
public:
    virtual ~IMemoryProvider() = default;
    virtual bool read(duint addr, void* dest, duint size, duint* bytesRead) = 0;
    virtual bool write(duint addr, const void* src, duint size, duint* bytesWritten) = 0;
    virtual bool query(duint addr, MEMORY_BASIC_INFORMATION* info) = 0;
    virtual ProviderMode mode() const = 0;
};

// Live debuggee. read/write/query call the same process APIs the debugger used
// before the seam existed.
class ProcessMemoryProvider : public IMemoryProvider
{
public:
    bool read(duint addr, void* dest, duint size, duint* bytesRead) override;
    bool write(duint addr, const void* src, duint size, duint* bytesWritten) override;
    bool query(duint addr, MEMORY_BASIC_INFORMATION* info) override;
    ProviderMode mode() const override
    {
        return ProviderMode::Process;
    }
};
