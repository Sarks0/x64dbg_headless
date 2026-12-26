#include "dynamichide.h"
#include "commands/cmd-misc.h"
#include "console.h"
#include "debugger.h"
#include "dynamiccollect.h"
#include "jansson/jansson_x64dbg.h"
#include "memory.h"
#include "plugin_loader.h"
#include "runcollect.h"
#include "runhide.h"
#include "stringutils.h"

#include <mutex>
#include <set>

namespace
{
    // Distinct from the recorder and the collector.
    const int HideHandle = 0x52554E33;

#ifdef _WIN64
    const TitanRegister ReturnRegister = UE_RAX;
#else
    const TitanRegister ReturnRegister = UE_EAX;
#endif // _WIN64

    enum class HookKind
    {
        QueryProcess,
        SetThread,
        QueryThread,
    };

    struct Hook
    {
        const char* api;
        HookKind kind;
        size_t argCount;
        duint address = 0;
        const char* status = "not_set";
        uint32_t hits = 0;
        uint32_t answered = 0;
    };

    struct HideState
    {
        bool applied = false;
        bool registered = false;
        bool peb = false;
        bool filtersAdded = false;
        bool environmentSet = false;
        bool hadEnvironment = false;
        std::wstring previousEnvironment;

        std::mutex lock;
        std::vector<Hook> hooks;
        std::set<DWORD> hiddenThreads; // threads whose hide request was skipped
    };

    HideState gHideState;

    const uint32_t FilteredExceptions[] = { RunHide::StatusInvalidHandle, RunHide::StatusHandleNotClosable };

    // Argument `index` at the function's first instruction.
    bool readArgument(size_t index, duint & value)
    {
#ifdef _WIN64
        const TitanRegister registers[] = { UE_RCX, UE_RDX, UE_R8, UE_R9 };
        if(index < 4)
        {
            value = GetContextDataEx(hActiveThread, registers[index]);
            return true;
        }
#endif // _WIN64
        size_t offset = 0;
        if(!RunHide::StackArgumentOffset(sizeof(duint), index, offset))
            return false;
        value = 0;
        return MemRead(GetContextDataEx(hActiveThread, UE_CSP) + offset, &value, sizeof(value));
    }

    // Return from the function to its caller with `status`, without running it.
    bool emulateReturn(uint32_t status, size_t argCount)
    {
        duint csp = GetContextDataEx(hActiveThread, UE_CSP);
        duint returnAddress = 0;
        if(!MemRead(csp, &returnAddress, sizeof(returnAddress)) || !returnAddress)
            return false;
        return SetContextDataEx(hActiveThread, ReturnRegister, duint(status)) &&
               SetContextDataEx(hActiveThread, UE_CSP, csp + RunHide::ReturnStackAdjust(sizeof(duint), argCount)) &&
               SetContextDataEx(hActiveThread, UE_CIP, returnAddress);
    }

    // Write the answer, the optional ReturnLength (argument `lengthIndex`,
    // or none), and return.
    bool answer(const RunHide::Answer & reply, duint buffer, size_t lengthIndex, size_t argCount)
    {
        if(!buffer || !MemWrite(buffer, &reply.value, reply.size))
            return false;
        duint lengthPointer = 0;
        if(lengthIndex < argCount && readArgument(lengthIndex, lengthPointer) && lengthPointer)
        {
            ULONG length = reply.size;
            MemWrite(lengthPointer, &length, sizeof(length));
        }
        return emulateReturn(reply.status, argCount);
    }

    bool isSampleProcess(duint handle)
    {
        if(handle == duint(-1)) // NtCurrentProcess()
            return true;
        if(!fdProcessInfo)
            return false;
        HANDLE local = nullptr;
        if(!DuplicateHandle(fdProcessInfo->hProcess, HANDLE(handle), GetCurrentProcess(), &local, PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0))
            return false;
        bool same = GetProcessId(local) == fdProcessInfo->dwProcessId;
        CloseHandle(local);
        return same;
    }

    // The id of a thread of the sample that `handle` refers to, or 0.
    DWORD sampleThreadId(duint handle)
    {
        if(handle == duint(-2)) // NtCurrentThread()
        {
            auto debugEvent = GetDebugData();
            return debugEvent ? debugEvent->dwThreadId : 0;
        }
        if(!fdProcessInfo)
            return 0;
        HANDLE local = nullptr;
        if(!DuplicateHandle(fdProcessInfo->hProcess, HANDLE(handle), GetCurrentProcess(), &local, THREAD_QUERY_LIMITED_INFORMATION, FALSE, 0))
            return 0;
        DWORD id = GetProcessIdOfThread(local) == fdProcessInfo->dwProcessId ? GetThreadId(local) : 0;
        CloseHandle(local);
        return id;
    }

    // Runs on the debug thread at a hook, with the sample stopped there.
    // Returns true when the call was answered without running it.
    bool handleHook(HookKind kind, size_t argCount)
    {
        duint handle = 0, infoClass = 0, buffer = 0, length = 0;
        if(!readArgument(0, handle) || !readArgument(1, infoClass) || !readArgument(2, buffer) || !readArgument(3, length))
            return false;
        RunHide::Answer reply;
        switch(kind)
        {
        case HookKind::QueryProcess:
            if(!RunHide::AnswerQueryProcess(uint32_t(infoClass), uint32_t(length), sizeof(duint), reply) || !isSampleProcess(handle))
                return false;
            return answer(reply, buffer, 4, argCount);

        case HookKind::SetThread:
        {
            if(uint32_t(infoClass) != RunHide::ThreadHideFromDebugger)
                return false;
            DWORD threadId = sampleThreadId(handle);
            if(!RunHide::EmulateSetThreadHide(uint32_t(infoClass), uint32_t(length), threadId != 0))
                return false;
            if(!emulateReturn(RunHide::StatusSuccess, argCount))
                return false;
            std::lock_guard<std::mutex> guard(gHideState.lock);
            gHideState.hiddenThreads.insert(threadId);
            return true;
        }

        case HookKind::QueryThread:
        {
            if(uint32_t(infoClass) != RunHide::ThreadHideFromDebugger)
                return false;
            DWORD threadId = sampleThreadId(handle);
            bool skipped = false;
            {
                std::lock_guard<std::mutex> guard(gHideState.lock);
                skipped = threadId && gHideState.hiddenThreads.count(threadId) != 0;
            }
            if(!RunHide::AnswerQueryThreadHide(uint32_t(infoClass), uint32_t(length), skipped, reply))
                return false;
            return answer(reply, buffer, 4, argCount);
        }
        }
        return false;
    }

    void cbHide(CBTYPE type, void* info)
    {
        if(type != CB_BREAKPOINT || !info)
            return;
        auto data = (PLUG_CB_BREAKPOINT*)info;
        if(!data->breakpoint || data->breakpoint->type != bp_normal)
            return;
        duint address = data->breakpoint->addr;
        HookKind kind;
        size_t argCount = 0;
        size_t index = 0;
        {
            std::lock_guard<std::mutex> guard(gHideState.lock);
            for(index = 0; index < gHideState.hooks.size(); index++)
                if(gHideState.hooks[index].address == address && strcmp(gHideState.hooks[index].status, "set") == 0)
                    break;
            if(index == gHideState.hooks.size())
                return;
            gHideState.hooks[index].hits++;
            kind = gHideState.hooks[index].kind;
            argCount = gHideState.hooks[index].argCount;
        }
        if(handleHook(kind, argCount))
        {
            std::lock_guard<std::mutex> guard(gHideState.lock);
            gHideState.hooks[index].answered++;
        }
    }

    void resetHooks()
    {
        std::lock_guard<std::mutex> guard(gHideState.lock);
        gHideState.hooks.clear();
        gHideState.hooks.push_back(Hook{ "ntdll!NtQueryInformationProcess", HookKind::QueryProcess, 5 });
        gHideState.hooks.push_back(Hook{ "ntdll!NtSetInformationThread", HookKind::SetThread, 4 });
        gHideState.hooks.push_back(Hook{ "ntdll!NtQueryInformationThread", HookKind::QueryThread, 5 });
        gHideState.hiddenThreads.clear();
    }
}

namespace DynamicHide
{
    void PrepareEnvironment()
    {
        wchar_t previous[256] = L"";
        DWORD length = GetEnvironmentVariableW(L"_NO_DEBUG_HEAP", previous, _countof(previous));
        gHideState.hadEnvironment = length > 0 && length < _countof(previous);
        gHideState.previousEnvironment = gHideState.hadEnvironment ? previous : L"";
        // CreateProcess without an environment block hands this process's
        // environment to the sample, and the loader then skips the debug heap.
        gHideState.environmentSet = SetEnvironmentVariableW(L"_NO_DEBUG_HEAP", L"1") != FALSE;
    }

    void RestoreEnvironment()
    {
        if(!gHideState.environmentSet)
            return;
        SetEnvironmentVariableW(L"_NO_DEBUG_HEAP", gHideState.hadEnvironment ? gHideState.previousEnvironment.c_str() : nullptr);
    }

    void Apply()
    {
        resetHooks();
        gHideState.peb = DebugHidePeb();
        if(!gHideState.peb)
            dputs("Could not clear the debugger flags in the PEB.");

        for(uint32_t code : FilteredExceptions)
        {
            ExceptionFilter filter;
            filter.range.start = filter.range.end = code;
            filter.breakOn = ExceptionBreakOn::DoNotBreak;
            filter.logException = false;
            filter.handledBy = ExceptionHandledBy::Debugger;
            dbginsertexceptionfilter(filter);
        }
        gHideState.filtersAdded = true;

        std::vector<std::pair<size_t, String>> targets;
        {
            std::lock_guard<std::mutex> guard(gHideState.lock);
            for(size_t i = 0; i < gHideState.hooks.size(); i++)
                targets.emplace_back(i, gHideState.hooks[i].api);
        }
        for(const auto & target : targets)
        {
            RunCollect::ApiSpec spec;
            RunCollect::ParseApiSpec(target.second, spec);
            duint address = DynamicCollect::ResolveExport("ntdll.dll", spec.function);
            const char* status = address ? DynamicCollect::SetBreakpoint(address, String(DynamicCollect::BreakpointPrefix) + "hide:" + spec.function, false) : "unresolved";
            std::lock_guard<std::mutex> guard(gHideState.lock);
            gHideState.hooks[target.first].address = address;
            gHideState.hooks[target.first].status = status;
        }
        pluginregistercallback(HideHandle, CB_BREAKPOINT, cbHide);
        gHideState.registered = true;
        gHideState.applied = true;
    }

    void Stop()
    {
        if(gHideState.registered)
        {
            pluginunregistercallback(HideHandle, CB_BREAKPOINT);
            gHideState.registered = false;
        }
        // The debug loop reads the filter list without a lock, so only touch
        // it once the session is over.
        if(gHideState.filtersAdded && !dbgisdebugging())
        {
            for(uint32_t code : FilteredExceptions)
            {
                ExceptionRange range;
                range.start = range.end = code;
                dbgremoveexceptionfilter(range);
            }
            gHideState.filtersAdded = false;
        }
    }

    void Report(json_t* root)
    {
        if(!gHideState.applied)
            return;
        JSON hide = json_object();
        json_object_set_new(hide, "peb", json_boolean(gHideState.peb));
        json_object_set_new(hide, "no_debug_heap", json_boolean(gHideState.environmentSet));
        JSON filters = json_array();
        for(uint32_t code : FilteredExceptions)
            json_array_append_new(filters, json_string(RunCollect::Hex(code).c_str()));
        json_object_set_new(hide, "swallowed_exceptions", filters);
        JSON hooks = json_array();
        std::lock_guard<std::mutex> guard(gHideState.lock);
        for(const auto & hook : gHideState.hooks)
        {
            JSON item = json_object();
            json_object_set_new(item, "api", json_string(hook.api));
            json_object_set_new(item, "status", json_string(hook.status));
            json_object_set_new(item, "hits", json_integer(hook.hits));
            json_object_set_new(item, "answered", json_integer(hook.answered));
            json_array_append_new(hooks, item);
        }
        json_object_set_new(hide, "hooks", hooks);
        json_object_set_new(hide, "threads_hide_skipped", json_integer((json_int_t)gHideState.hiddenThreads.size()));
        json_object_set_new(root, "hide", hide);
    }
}
