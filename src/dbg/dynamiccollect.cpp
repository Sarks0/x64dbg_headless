#include "dynamiccollect.h"
#include "analysisexport.h"
#include "analyze.h"
#include "breakpoint.h"
#include "command.h"
#include "console.h"
#include "debugger.h"
#include "jansson/jansson_x64dbg.h"
#include "memory.h"
#include "module.h"
#include "plugin_loader.h"
#include "sha256.h"
#include "stringutils.h"
#include "../headless/workdir.h"
#include "threading.h"
#include "value.h"

#include <mutex>
#include <unordered_map>

using namespace RunCollect;

namespace
{
    // Distinct from dynamicrun.cpp's recorder: the core keeps one callback
    // per handle and event type.
    const int CollectorHandle = 0x52554E32;
    const size_t MaxApiCalls = 50000;
    const size_t ArgumentCount = 4;
    const size_t ProbeBytes = 512;
    const duint PageSize = 0x1000;

    struct TraceApi
    {
        ApiSpec spec;
        const char* status = "pending"; // pending, set, unresolved, conflict, duplicate, failed
        duint address = 0;
        uint32_t hits = 0;
        bool limitReached = false;
    };

    struct State
    {
        DynamicCollect::Options options;
        uint64_t startTick = 0;
        bool started = false;

        duint exitHook = 0;
        bool exitCollected = false;
        std::vector<String> collections; // reasons, in order

        std::mutex lock; // guards everything below
        std::vector<TraceApi> apis;
        std::unordered_map<duint, size_t> apiByAddress;
        std::vector<duint> toDisable;
        JSON calls = nullptr;
        size_t callCount = 0;
        bool callsTruncated = false;

        // Main thread only.
        JSON dumps = nullptr;
        JSON analysis = nullptr;
        uint64_t dumpBytes = 0;
    };

    State gState;

    String hexText(duint value)
    {
        return Hex(value);
    }

    JSON hexJson(duint value)
    {
        return json_string(Hex(value).c_str());
    }

    // Read as much of [address, address + size) as is readable from the
    // start, page by page.
    size_t readUpTo(duint address, uint8_t* buffer, size_t size)
    {
        size_t total = 0;
        while(total < size)
        {
            duint current = address + total;
            duint pageEnd = (current + PageSize) & ~(PageSize - 1);
            size_t chunk = size - total;
            if(pageEnd > current && pageEnd - current < chunk)
                chunk = size_t(pageEnd - current);
            if(!MemRead(current, buffer + total, chunk))
                break;
            total += chunk;
        }
        return total;
    }

    bool readUnicodeString(duint address, String & text)
    {
        uint8_t header[16] = {};
        size_t size = UnicodeStringSize(sizeof(duint));
        if(readUpTo(address, header, size) != size)
            return false;
        uint32_t length = 0;
        uint64_t buffer = 0;
        if(!ParseUnicodeString(header, size, sizeof(duint), length, buffer))
            return false;
        std::vector<uint8_t> data(length);
        if(readUpTo(duint(buffer), data.data(), length) != length)
            return false;
        return RunCollect::Utf16ToUtf8(data.data(), length / 2, text);
    }

    // A readable description of what a pointer argument points at: an
    // OBJECT_ATTRIBUTES or UNICODE_STRING name, a UTF-16 or ANSI string, or
    // an IPv4 sockaddr. Empty when nothing is recognised.
    String describePointer(duint value)
    {
        if(value < 0x10000)
            return String();
        uint8_t probe[ProbeBytes];
        size_t got = readUpTo(value, probe, sizeof(probe));
        if(!got)
            return String();
        String text;
        uint64_t objectName = 0;
        if(ParseObjectAttributes(probe, got, sizeof(duint), objectName) && readUnicodeString(duint(objectName), text))
            return text;
        if(got >= UnicodeStringSize(sizeof(duint)) && readUnicodeString(value, text))
            return text;
        if(DecodeWide(probe, got, text, 4, got == sizeof(probe)))
            return text;
        if(DecodeAnsi(probe, got, text))
            return text;
        if(FormatSockaddrIn(probe, got, text))
            return text;
        return String();
    }

    // Integer arguments at a function's first instruction.
    void readArguments(duint csp, duint(&args)[ArgumentCount])
    {
#ifdef _WIN64
        const TitanRegister registers[ArgumentCount] = { UE_RCX, UE_RDX, UE_R8, UE_R9 };
        for(size_t i = 0; i < ArgumentCount; i++)
            args[i] = GetContextDataEx(hActiveThread, registers[i]);
        (void)csp;
#else
        for(size_t i = 0; i < ArgumentCount; i++)
        {
            args[i] = 0;
            MemRead(csp + sizeof(duint) * (i + 1), &args[i], sizeof(duint));
        }
#endif // _WIN64
    }

    // Set a software breakpoint named `name`. A trace breakpoint (breaking
    // false) has break condition 0: the core runs the plugin callbacks and
    // resumes without pausing. Never touches a breakpoint the user set.
    // noTrap: API trace only. Re-arm with a one-shot breakpoint instead of
    // EFLAGS.TF (bit 0x100). StepInternal on an ntdll syscall stub delivers a
    // storm of first-chance STATUS_SINGLE_STEP (0x80000004) at ntdll!NtTraceEvent
    // and the sample never leaves CRT startup. Hits, module!name and arguments
    // still come from the breakpoint callback. A run without --trace-api does
    // not pass notrap.
    const char* setBreakpoint(duint address, const String & name, bool breaking, bool noTrap)
    {
        BREAKPOINT existing;
        if(BpGet(address, BPNORMAL, nullptr, &existing))
            return "conflict";
        if(!cmddirectexec(StringUtils::sprintf("bp %p, \"%s\"%s", address, name.c_str(), noTrap ? ", notrap" : "").c_str()))
            return "failed";
        if(!breaking && !cmddirectexec(StringUtils::sprintf("bpcond %p, 0", address).c_str()))
        {
            cmddirectexec(StringUtils::sprintf("bc %p", address).c_str());
            return "failed";
        }
        return "set";
    }

    duint resolveExport(const String & moduleFile, const String & function)
    {
        String name = function;
        if(!name.empty() && name[0] == '#')
            name = "." + name.substr(1); // valapifromstring: '.' marks a decimal ordinal
        String expression = moduleFile + ":" + name;
        duint address = 0;
        if(!valapifromstring(expression.c_str(), &address, true))
            return 0;
        return address;
    }

    // Resolve and set every pending trace for one loaded module. Called with
    // the process paused (system breakpoint or a DLL load event).
    void installTraces(const String & moduleFile)
    {
        std::vector<size_t> pending;
        {
            std::lock_guard<std::mutex> guard(gState.lock);
            for(size_t i = 0; i < gState.apis.size(); i++)
                if(strcmp(gState.apis[i].status, "pending") == 0 && ModuleMatches(gState.apis[i].spec.module, moduleFile))
                    pending.push_back(i);
        }
        for(size_t index : pending)
        {
            ApiSpec spec;
            {
                std::lock_guard<std::mutex> guard(gState.lock);
                spec = gState.apis[index].spec;
            }
            duint address = resolveExport(moduleFile, spec.function);
            const char* status = "unresolved";
            if(address)
            {
                bool duplicate = false;
                {
                    std::lock_guard<std::mutex> guard(gState.lock);
                    duplicate = gState.apiByAddress.count(address) != 0;
                }
                status = duplicate ? "duplicate" : setBreakpoint(address, DynamicCollect::BreakpointPrefix + spec.text(), false, true);
            }
            std::lock_guard<std::mutex> guard(gState.lock);
            auto & api = gState.apis[index];
            api.status = status;
            api.address = address;
            if(strcmp(status, "set") == 0)
                gState.apiByAddress[address] = index;
        }
    }

    void recordCall(size_t index, duint address)
    {
        duint csp = GetContextDataEx(hActiveThread, UE_CSP);
        duint returnAddress = 0;
        MemRead(csp, &returnAddress, sizeof(returnAddress));
        duint args[ArgumentCount];
        readArguments(csp, args);

        JSON call = json_object();
        json_object_set_new(call, "t_ms", json_integer((json_int_t)(GetTickCount64() - gState.startTick)));
        if(auto debugEvent = GetDebugData())
            json_object_set_new(call, "tid", json_integer(debugEvent->dwThreadId));
        json_object_set_new(call, "return", hexJson(returnAddress));
        JSON list = json_array();
        for(duint value : args)
        {
            JSON arg = json_object();
            json_object_set_new(arg, "value", hexJson(value));
            String text = describePointer(value);
            if(!text.empty())
            {
                if(JSON textJson = json_string(text.c_str()))
                    json_object_set_new(arg, "text", textJson);
            }
            json_array_append_new(list, arg);
        }
        json_object_set_new(call, "args", list);

        std::lock_guard<std::mutex> guard(gState.lock);
        json_object_set_new(call, "api", json_string(gState.apis[index].spec.text().c_str()));
        json_object_set_new(call, "address", hexJson(address));
        if(!gState.calls || gState.callCount >= MaxApiCalls)
        {
            gState.callsTruncated = gState.calls != nullptr;
            json_decref(call);
            return;
        }
        json_array_append_new(gState.calls, call);
        gState.callCount++;
    }

    void cbCollector(CBTYPE type, void* info)
    {
        if(!info)
            return;
        if(type == CB_LOADDLL)
        {
            auto data = (PLUG_CB_LOADDLL*)info;
            if(data->modname && *data->modname)
                installTraces(data->modname);
            return;
        }
        if(type != CB_BREAKPOINT)
            return;
        auto data = (PLUG_CB_BREAKPOINT*)info;
        if(!data->breakpoint || data->breakpoint->type != bp_normal)
            return;
        duint address = data->breakpoint->addr;
        size_t index = 0;
        {
            std::lock_guard<std::mutex> guard(gState.lock);
            auto found = gState.apiByAddress.find(address);
            if(found == gState.apiByAddress.end())
                return;
            index = found->second;
            auto & api = gState.apis[index];
            if(api.limitReached)
                return;
            api.hits++;
            if(api.hits >= gState.options.maxHitsPerApi)
            {
                // Disabled from the run loop: changing the breakpoint that
                // is being handled is not safe from inside its callback.
                api.limitReached = true;
                gState.toDisable.push_back(address);
            }
        }
        recordCall(index, address);
    }

    String fullPath(const String & path)
    {
        wchar_t buffer[MAX_PATH * 2] = L"";
        DWORD length = GetFullPathNameW(StringUtils::Utf8ToUtf16(path).c_str(), _countof(buffer), buffer, nullptr);
        if(length == 0 || length >= _countof(buffer))
            return path;
        return StringUtils::Utf16ToUtf8(buffer);
    }

    String windowsDirectory()
    {
        wchar_t buffer[MAX_PATH] = L"";
        UINT length = GetWindowsDirectoryW(buffer, _countof(buffer));
        if(length == 0 || length >= _countof(buffer))
            return String();
        return StringUtils::Utf16ToUtf8(buffer);
    }

    // Write [base, base + size) to `file`, page by page; unreadable pages
    // are written as zeros and counted.
    bool writeRange(const String & file, duint base, duint size, uint64_t & unreadable)
    {
        HANDLE handle = Serve::CreateOutputFile(StringUtils::Utf8ToUtf16(file).c_str());
        if(handle == INVALID_HANDLE_VALUE)
            return false;
        std::vector<uint8_t> page(PageSize);
        bool ok = true;
        unreadable = 0;
        for(duint offset = 0; offset < size && ok; offset += PageSize)
        {
            size_t chunk = size_t(size - offset < PageSize ? size - offset : PageSize);
            if(!MemRead(base + offset, page.data(), chunk))
            {
                memset(page.data(), 0, chunk);
                unreadable += chunk;
            }
            DWORD written = 0;
            ok = WriteFile(handle, page.data(), DWORD(chunk), &written, nullptr) && written == chunk;
        }
        CloseHandle(handle);
        if(!ok)
            DeleteFileW(StringUtils::Utf8ToUtf16(file).c_str());
        return ok;
    }

    DumpBudget* gBudget = nullptr;

    void dumpRange(const char* reason, const char* kind, duint base, duint size, JSON entry, const String & label)
    {
        json_object_set_new(entry, "reason", json_string(reason));
        json_object_set_new(entry, "kind", json_string(kind));
        json_object_set_new(entry, "base", hexJson(base));
        json_object_set_new(entry, "size", hexJson(size));
        const char* limit = nullptr;
        if(!gBudget->take(size, &limit))
        {
            json_object_set_new(entry, "skipped", json_string(limit));
            json_array_append_new(gState.dumps, entry);
            return;
        }
        String name = StringUtils::sprintf("%s_%s_%s", reason, kind, hexText(base).c_str());
        if(!label.empty())
            name += "_" + SafeFileComponent(label);
        name += ".bin";
        String path = gState.options.dumpDir + "\\" + name;
        uint64_t unreadable = 0;
        if(writeRange(path, base, size, unreadable))
        {
            gState.dumpBytes += size;
            json_object_set_new(entry, "file", json_string(name.c_str()));
            char sha[65] = "";
            if(Sha256OfFile(path.c_str(), sha))
                json_object_set_new(entry, "sha256", json_string(sha));
            if(unreadable)
                json_object_set_new(entry, "unreadable_bytes", json_integer((json_int_t)unreadable));
        }
        else
            json_object_set_new(entry, "skipped", json_string("write_failed"));
        json_array_append_new(gState.dumps, entry);
    }

    struct ModuleRange
    {
        duint base;
        duint size;
        String file;
        String path;
    };

    void dumpMemory(const char* reason)
    {
        MemUpdateMap();
        std::vector<MEMORY_BASIC_INFORMATION> regions;
        {
            SHARED_ACQUIRE(LockMemoryPages);
            for(const auto & page : memoryPages)
                regions.push_back(page.second.mbi);
        }
        std::vector<ModuleRange> modules;
        ModEnum([&modules](const MODINFO & info)
        {
            ModuleRange range;
            range.base = info.base;
            range.size = info.size;
            range.file = String(info.name) + info.extension;
            range.path = info.path;
            modules.push_back(range);
        });

        for(const auto & region : regions)
        {
            duint base = duint(region.BaseAddress);
            duint size = duint(region.RegionSize);
            if(!size || region.State != MemCommit || region.Type == MemImage || !IsReadable(region.Protect))
                continue;
            uint8_t header[PageSize];
            size_t probe = size < sizeof(header) ? size_t(size) : sizeof(header);
            bool pe = readUpTo(base, header, probe) == probe && LooksLikePe(header, probe);
            if(!ShouldDumpRegion(region.State, region.Type, region.Protect, pe))
                continue;
            JSON entry = json_object();
            json_object_set_new(entry, "type", json_string(RegionTypeName(region.Type)));
            json_object_set_new(entry, "protect", hexJson(region.Protect));
            json_object_set_new(entry, "pe_header", json_boolean(pe));
            dumpRange(reason, "region", base, size, entry, String());
        }

        // The main module, and modules loaded from outside the Windows
        // directory (dropped or bundled DLLs). System DLLs are left out.
        duint mainBase = dbgdebuggedbase();
        String windows = windowsDirectory();
        for(const auto & module : modules)
        {
            bool main = module.base == mainBase;
            if(!main && !windows.empty() && IsUnderDirectory(module.path, windows))
                continue;
            JSON entry = json_object();
            json_object_set_new(entry, "module", json_string(module.file.c_str()));
            json_object_set_new(entry, "path", json_string(module.path.c_str()));
            json_object_set_new(entry, "main", json_boolean(main));
            dumpRange(reason, "module", module.base, module.size, entry, module.file);
        }
    }

    void writeAnalysis(const char* reason)
    {
        json_decref(gState.analysis);
        gState.analysis = json_object();
        json_object_set_new(gState.analysis, "path", json_string(gState.options.analysisOut.c_str()));
        json_object_set_new(gState.analysis, "reason", json_string(reason));
        const char* status = "ok";
        if(!HeadlessBatch::RefreshAnalysis())
            status = "analysis_failed";
        else if(!AnalysisExportWrite(gState.options.analysisOut.c_str(), "dynamic"))
            status = "write_failed";
        json_object_set_new(gState.analysis, "status", json_string(status));
    }

    void collect(const char* reason)
    {
        if(gState.options.dumpDir.empty() && gState.options.analysisOut.empty())
            return;
        gState.collections.push_back(reason);
        if(!gState.options.dumpDir.empty())
            dumpMemory(reason);
        if(!gState.options.analysisOut.empty())
            writeAnalysis(reason);
    }

    const CBTYPE CollectorEvents[] = { CB_LOADDLL, CB_BREAKPOINT };
}

namespace DynamicCollect
{
    bool Prepare(const Options & options, String & error)
    {
        Stop();
        delete gBudget;
        gBudget = new DumpBudget(options.dumpLimitBytes, options.dumpItemLimitBytes);
        gState.options = options;
        gState.exitHook = 0;
        gState.exitCollected = false;
        gState.collections.clear();
        gState.dumpBytes = 0;
        json_decref(gState.dumps);
        gState.dumps = json_array();
        json_decref(gState.analysis);
        gState.analysis = nullptr;
        {
            std::lock_guard<std::mutex> guard(gState.lock);
            gState.apis.clear();
            for(const auto & spec : options.apis)
            {
                TraceApi api;
                api.spec = spec;
                gState.apis.push_back(api);
            }
            gState.apiByAddress.clear();
            gState.toDisable.clear();
            json_decref(gState.calls);
            gState.calls = json_array();
            gState.callCount = 0;
            gState.callsTruncated = false;
        }
        if(!options.dumpDir.empty())
        {
            gState.options.dumpDir = fullPath(options.dumpDir);
            auto wide = StringUtils::Utf8ToUtf16(gState.options.dumpDir);
            if(!Serve::CreateOutputDirectory(wide.c_str()))
            {
                error = "Could not create the dump directory: " + gState.options.dumpDir;
                return false;
            }
            if(!DirExists(gState.options.dumpDir.c_str()))
            {
                error = "The dump path is not a directory: " + gState.options.dumpDir;
                return false;
            }
        }
        if(!options.analysisOut.empty())
            gState.options.analysisOut = fullPath(options.analysisOut);
        return true;
    }

    void Start(uint64_t startTick)
    {
        gState.startTick = startTick;
        if(!gState.options.dumpDir.empty() || !gState.options.analysisOut.empty())
        {
            // ExitProcess and TerminateProcess(GetCurrentProcess()) both end
            // in NtTerminateProcess, while the address space is still intact.
            duint address = resolveExport("ntdll.dll", "NtTerminateProcess");
            if(address && strcmp(setBreakpoint(address, String(BreakpointPrefix) + "exit", true, false), "set") == 0)
                gState.exitHook = address;
            else
                dputs("Could not set the exit hook; collection happens only at the timeout.");
        }
        std::vector<String> loaded;
        ModEnum([&loaded](const MODINFO & info)
        {
            loaded.push_back(String(info.name) + info.extension);
        });
        for(const auto & file : loaded)
            installTraces(file);
        for(auto type : CollectorEvents)
            pluginregistercallback(CollectorHandle, type, cbCollector);
        gState.started = true;
    }

    void OnPaused()
    {
        if(!gState.exitHook || gState.exitCollected || !hActiveThread)
            return;
        if(GetContextDataEx(hActiveThread, UE_CIP) != gState.exitHook)
            return;
        duint args[ArgumentCount];
        readArguments(GetContextDataEx(hActiveThread, UE_CSP), args);
        // NtTerminateProcess(NULL) ends the other threads first and
        // NtTerminateProcess(NtCurrentProcess()) the process; a different
        // handle is another process being killed.
        if(args[0] != 0 && args[0] != duint(-1))
            return;
        gState.exitCollected = true;
        collect("exit");
        cmddirectexec(StringUtils::sprintf("bc %p", gState.exitHook).c_str());
    }

    void Poll()
    {
        std::vector<duint> disable;
        {
            std::lock_guard<std::mutex> guard(gState.lock);
            disable.swap(gState.toDisable);
        }
        for(duint address : disable)
            cmddirectexec(StringUtils::sprintf("bpd %p", address).c_str());
    }

    void CollectAtTimeout()
    {
        collect("timeout");
    }

    void CollectAtCrash()
    {
        collect("crash");
    }

    const char* SetBreakpoint(duint address, const String & name, bool breaking)
    {
        return setBreakpoint(address, name, breaking, false);
    }

    duint ResolveExport(const String & moduleFile, const String & function)
    {
        return resolveExport(moduleFile, function);
    }

    void Stop()
    {
        if(!gState.started)
            return;
        for(auto type : CollectorEvents)
            pluginunregistercallback(CollectorHandle, type);
        gState.started = false;
    }

    void Report(json_t* root)
    {
        if(!gState.options.dumpDir.empty() || !gState.options.analysisOut.empty())
        {
            JSON collection = json_object();
            if(!gState.options.dumpDir.empty())
            {
                json_object_set_new(collection, "dump_dir", json_string(gState.options.dumpDir.c_str()));
                json_object_set_new(collection, "dump_bytes", json_integer((json_int_t)gState.dumpBytes));
                json_object_set_new(collection, "dumps", gState.dumps);
                gState.dumps = json_array();
            }
            json_object_set_new(collection, "exit_hook", json_boolean(gState.exitHook != 0));
            json_object_set_new(collection, "collected_at_exit", json_boolean(gState.exitCollected));
            JSON reasons = json_array();
            for(const auto & reason : gState.collections)
                json_array_append_new(reasons, json_string(reason.c_str()));
            json_object_set_new(collection, "collections", reasons);
            if(gState.analysis)
            {
                json_object_set_new(collection, "analysis", gState.analysis);
                gState.analysis = nullptr;
            }
            json_object_set_new(root, "collection", collection);
        }

        std::lock_guard<std::mutex> guard(gState.lock);
        if(gState.apis.empty())
            return;
        JSON trace = json_object();
        json_object_set_new(trace, "max_hits_per_api", json_integer(gState.options.maxHitsPerApi));
        JSON apis = json_array();
        for(const auto & api : gState.apis)
        {
            JSON item = json_object();
            json_object_set_new(item, "api", json_string(api.spec.text().c_str()));
            json_object_set_new(item, "status", json_string(api.status));
            if(api.address)
                json_object_set_new(item, "address", hexJson(api.address));
            json_object_set_new(item, "hits", json_integer(api.hits));
            json_object_set_new(item, "limit_reached", json_boolean(api.limitReached));
            json_array_append_new(apis, item);
        }
        json_object_set_new(trace, "apis", apis);
        json_object_set_new(trace, "calls", gState.calls ? gState.calls : json_array());
        gState.calls = json_array();
        json_object_set_new(trace, "calls_truncated", json_boolean(gState.callsTruncated));
        json_object_set_new(root, "api_trace", trace);
    }
}
