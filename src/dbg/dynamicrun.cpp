// `headless run`: launch a sample under the debugger, run it to exit or a
// timeout, and write a report. See docs/developers/headless-engine.md
// (Dynamic analysis, D2).

#include "analyze.h"
#include "command.h"
#include "console.h"
#include "database.h"
#include "debugger.h"
#include "dynamiccollect.h"
#include "dynamichide.h"
#include "filehelper.h"
#include "jansson/jansson_x64dbg.h"
#include "memory.h"
#include "plugin_loader.h"
#include "runpolicy.h"
#include "sha256.h"
#include "stringutils.h"
#include "../headless/workdir.h"

#include <userenv.h>

#include <atomic>
#include <memory>
#include <mutex>
#include <vector>

namespace
{
    // Callback registrations are keyed by plugin handle. Loaded plugins get
    // small sequential handles; this value does not collide with them.
    const int RecorderHandle = 0x52554E31;
    const size_t MaxEvents = 20000;
    const size_t MaxDebugString = 4096;
    const uint64_t DefaultTimeoutSeconds = 60;
    const uint64_t MaxTimeoutSeconds = 7ull * 24 * 60 * 60;
    const uint64_t DefaultDumpLimitMiB = 512;
    const uint64_t MaxDumpLimitMiB = 64 * 1024;
    const uint64_t DumpItemLimitBytes = 256ull * 1024 * 1024;
    const uint64_t DefaultTraceMaxHits = 1000;
    const uint64_t MaxTraceMaxHits = 1000000;
    const uint64_t DefaultWatchdogSeconds = 300;
    const uint64_t MinWatchdogSeconds = 10;
    const uint64_t MaxWatchdogSeconds = 86400;
    // Exit code when the watchdog had to step in (see RunExitCode for 0-5).
    const int WatchdogExitCode = 6;
    // After the watchdog kills the process tree, how long the run gets to
    // come unstuck before headless.exe is terminated.
    const DWORD WatchdogRecoveryMs = 30000;
    const DWORD MaxChildrenListed = 256;

    struct RunOptions
    {
        String file;
        String arguments;
        String pre;
        String post;
        String db;
        String out;
        uint64_t timeoutSeconds = DefaultTimeoutSeconds;
        String dumpDir;
        uint64_t dumpLimitMiB = DefaultDumpLimitMiB;
        String analysisOut;
        std::vector<RunCollect::ApiSpec> apis;
        uint64_t traceMaxHits = DefaultTraceMaxHits;
        bool hide = false;
        uint64_t watchdogSeconds = DefaultWatchdogSeconds;
    };

    const char* const Usage =
        "Usage: x64dbg-headless run --file <sample> [--args \"...\"] [--pre <script>] [--post <script>]\n"
        "                          [--timeout <seconds>] [--db <path>] [--out report.json]\n"
        "                          [--dump-dir <dir>] [--dump-limit <MiB>] [--analysis-out <file>]\n"
        "                          [--trace-api <module!function,...|@common>] [--trace-api-file <file>]\n"
        "                          [--trace-max-hits <n>] [--hide] [--watchdog <seconds>]";

    JSON runHexJson(duint value)
    {
        char buffer[32];
        sprintf_s(buffer, "0x%llx", (unsigned long long)value);
        return json_string(buffer);
    }

    bool parseNumber(const String & text, uint64_t & out)
    {
        if(text.empty() || text.size() > 12)
            return false;
        uint64_t value = 0;
        for(char ch : text)
        {
            if(ch < '0' || ch > '9')
                return false;
            value = value * 10 + uint64_t(ch - '0');
        }
        out = value;
        return true;
    }

    bool readApiFile(const String & path, std::vector<RunCollect::ApiSpec> & apis, String & error)
    {
        std::vector<String> lines;
        if(!FileHelper::ReadAllLines(path, lines))
        {
            error = "Could not read the API list: " + path;
            return false;
        }
        for(const auto & line : lines)
        {
            String text = RunCollect::Trim(line);
            if(text.empty() || text[0] == '#' || text[0] == ';')
                continue;
            if(!RunCollect::AddApiList(text, apis, error))
                return false;
        }
        return true;
    }

    bool parseRunOptions(int argc, const char* const* argv, RunOptions & options, String & error)
    {
        auto take = [&](int & i, String & value) -> bool
        {
            if(i + 1 >= argc)
                return false;
            value = argv[++i];
            return true;
        };
        for(int i = 0; i < argc; i++)
        {
            String arg = argv[i];
            String* target = nullptr;
            if(arg == "--file")
                target = &options.file;
            else if(arg == "--args")
                target = &options.arguments;
            else if(arg == "--pre")
                target = &options.pre;
            else if(arg == "--post")
                target = &options.post;
            else if(arg == "--db")
                target = &options.db;
            else if(arg == "--out")
                target = &options.out;
            else if(arg == "--dump-dir")
                target = &options.dumpDir;
            else if(arg == "--analysis-out")
                target = &options.analysisOut;
            else if(arg == "--timeout")
            {
                String text;
                if(!take(i, text) || !parseNumber(text, options.timeoutSeconds) || options.timeoutSeconds == 0 || options.timeoutSeconds > MaxTimeoutSeconds)
                {
                    error = "--timeout requires whole seconds from 1 to 604800.";
                    return false;
                }
                continue;
            }
            else if(arg == "--dump-limit")
            {
                String text;
                if(!take(i, text) || !parseNumber(text, options.dumpLimitMiB) || options.dumpLimitMiB == 0 || options.dumpLimitMiB > MaxDumpLimitMiB)
                {
                    error = "--dump-limit requires whole MiB from 1 to 65536.";
                    return false;
                }
                continue;
            }
            else if(arg == "--trace-max-hits")
            {
                String text;
                if(!take(i, text) || !parseNumber(text, options.traceMaxHits) || options.traceMaxHits == 0 || options.traceMaxHits > MaxTraceMaxHits)
                {
                    error = "--trace-max-hits requires a count from 1 to 1000000.";
                    return false;
                }
                continue;
            }
            else if(arg == "--trace-api" || arg == "--trace-api-file")
            {
                String text;
                if(!take(i, text))
                {
                    error = arg + " requires a value.";
                    return false;
                }
                if(arg == "--trace-api" ? !RunCollect::AddApiList(text, options.apis, error) : !readApiFile(text, options.apis, error))
                    return false;
                continue;
            }
            else if(arg == "--hide")
            {
                options.hide = true;
                continue;
            }
            else if(arg == "--watchdog")
            {
                String text;
                if(!take(i, text) || !parseNumber(text, options.watchdogSeconds) || options.watchdogSeconds < MinWatchdogSeconds || options.watchdogSeconds > MaxWatchdogSeconds)
                {
                    error = "--watchdog requires whole seconds from 10 to 86400.";
                    return false;
                }
                continue;
            }
            else if(arg == "--help" || arg == "-h")
            {
                error = Usage;
                return false;
            }
            else
            {
                error = "Unknown run option: " + arg;
                return false;
            }
            if(!take(i, *target))
            {
                error = arg + " requires a value.";
                return false;
            }
        }
        if(options.file.empty())
        {
            error = "--file is required.";
            return false;
        }
        if(options.arguments.size() >= deflen)
        {
            error = "--args is too long.";
            return false;
        }
        if(options.db.size() >= deflen)
        {
            error = "--db path is too long.";
            return false;
        }
        return true;
    }

    // Events recorded from the debug loop. Field names match the JSON protocol's
    // events (docs/developers/headless-protocol.md), plus t_ms since launch.
    std::mutex gEventLock;
    JSON gEvents = nullptr;
    size_t gEventCount = 0;
    bool gEventsTruncated = false;
    std::atomic<bool> gSawExit{ false };
    std::atomic<DWORD> gExitCode{ 0 };
    ULONGLONG gStartTick = 0;

    JSON newEvent(const char* name)
    {
        JSON item = json_object();
        json_object_set_new(item, "event", json_string(name));
        return item;
    }

    void record(JSON item)
    {
        json_object_set_new(item, "t_ms", json_integer((json_int_t)(GetTickCount64() - gStartTick)));
        std::lock_guard<std::mutex> lock(gEventLock);
        if(!gEvents || gEventCount >= MaxEvents)
        {
            if(gEvents)
                gEventsTruncated = true;
            json_decref(item);
            return;
        }
        json_array_append_new(gEvents, item);
        gEventCount++;
    }

    const char* breakpointType(BPXTYPE type)
    {
        switch(type)
        {
        case bp_normal:
            return "software";
        case bp_hardware:
            return "hardware";
        case bp_memory:
            return "memory";
        case bp_dll:
            return "dll";
        case bp_exception:
            return "exception";
        default:
            return "none";
        }
    }

    String debugString(const OUTPUT_DEBUG_STRING_INFO* info)
    {
        size_t units = info->nDebugStringLength;
        if(units > MaxDebugString)
            units = MaxDebugString;
        if(!units || !info->lpDebugStringData)
            return String();
        if(info->fUnicode)
        {
            std::vector<wchar_t> wide(units + 1, L'\0');
            if(!MemRead((duint)info->lpDebugStringData, wide.data(), units * sizeof(wchar_t)))
                return String();
            return StringUtils::Utf16ToUtf8(wide.data());
        }
        std::vector<char> narrow(units + 1, '\0');
        if(!MemRead((duint)info->lpDebugStringData, narrow.data(), units))
            return String();
        return String(narrow.data());
    }

    void cbRecord(CBTYPE type, void* info)
    {
        if(!info)
            return;
        switch(type)
        {
        case CB_CREATEPROCESS:
        {
            auto data = (PLUG_CB_CREATEPROCESS*)info;
            JSON item = newEvent("create_process");
            if(data->fdProcessInfo)
            {
                json_object_set_new(item, "pid", json_integer(data->fdProcessInfo->dwProcessId));
                json_object_set_new(item, "tid", json_integer(data->fdProcessInfo->dwThreadId));
            }
            if(data->CreateProcessInfo)
            {
                json_object_set_new(item, "base", runHexJson((duint)data->CreateProcessInfo->lpBaseOfImage));
                json_object_set_new(item, "entry", runHexJson((duint)data->CreateProcessInfo->lpStartAddress));
            }
            if(data->DebugFileName)
                json_object_set_new(item, "path", json_string(data->DebugFileName));
            record(item);
            break;
        }
        case CB_EXITPROCESS:
        {
            auto data = (PLUG_CB_EXITPROCESS*)info;
            JSON item = newEvent("exit_process");
            if(data->ExitProcess)
            {
                gExitCode = data->ExitProcess->dwExitCode;
                json_object_set_new(item, "code", json_integer(data->ExitProcess->dwExitCode));
                json_object_set_new(item, "code_hex", runHexJson(data->ExitProcess->dwExitCode));
            }
            record(item);
            gSawExit = true;
            break;
        }
        case CB_CREATETHREAD:
        {
            auto data = (PLUG_CB_CREATETHREAD*)info;
            JSON item = newEvent("create_thread");
            json_object_set_new(item, "tid", json_integer(data->dwThreadId));
            if(data->CreateThread)
                json_object_set_new(item, "start", runHexJson((duint)data->CreateThread->lpStartAddress));
            record(item);
            break;
        }
        case CB_EXITTHREAD:
        {
            auto data = (PLUG_CB_EXITTHREAD*)info;
            JSON item = newEvent("exit_thread");
            json_object_set_new(item, "tid", json_integer(data->dwThreadId));
            if(data->ExitThread)
                json_object_set_new(item, "code", json_integer(data->ExitThread->dwExitCode));
            record(item);
            break;
        }
        case CB_SYSTEMBREAKPOINT:
            record(newEvent("system_breakpoint"));
            break;
        case CB_LOADDLL:
        {
            auto data = (PLUG_CB_LOADDLL*)info;
            JSON item = newEvent("load_dll");
            if(data->modname)
                json_object_set_new(item, "name", json_string(data->modname));
            if(data->LoadDll)
                json_object_set_new(item, "base", runHexJson((duint)data->LoadDll->lpBaseOfDll));
            if(data->modInfo)
            {
                if(data->modInfo->ImageSize)
                    json_object_set_new(item, "size", runHexJson(data->modInfo->ImageSize));
                if(data->modInfo->LoadedImageName[0])
                    json_object_set_new(item, "path", json_string(data->modInfo->LoadedImageName));
            }
            record(item);
            break;
        }
        case CB_UNLOADDLL:
        {
            auto data = (PLUG_CB_UNLOADDLL*)info;
            JSON item = newEvent("unload_dll");
            if(data->UnloadDll)
                json_object_set_new(item, "base", runHexJson((duint)data->UnloadDll->lpBaseOfDll));
            record(item);
            break;
        }
        case CB_OUTPUTDEBUGSTRING:
        {
            auto data = (PLUG_CB_OUTPUTDEBUGSTRING*)info;
            if(!data->DebugString)
                break;
            JSON item = newEvent("debug_string");
            // json_string rejects invalid UTF-8 (an ANSI string, for example);
            // keep the event and drop the text in that case.
            if(JSON text = json_string(debugString(data->DebugString).c_str()))
                json_object_set_new(item, "text", text);
            record(item);
            break;
        }
        case CB_EXCEPTION:
        {
            auto data = (PLUG_CB_EXCEPTION*)info;
            if(!data->Exception)
                break;
            const auto & exceptionRecord = data->Exception->ExceptionRecord;
            JSON item = newEvent("exception");
            json_object_set_new(item, "code", runHexJson(exceptionRecord.ExceptionCode));
            json_object_set_new(item, "address", runHexJson((duint)exceptionRecord.ExceptionAddress));
            json_object_set_new(item, "first_chance", json_boolean(data->Exception->dwFirstChance != 0));
            json_object_set_new(item, "flags", runHexJson(exceptionRecord.ExceptionFlags));
            JSON parameters = json_array();
            DWORD count = exceptionRecord.NumberParameters;
            if(count > EXCEPTION_MAXIMUM_PARAMETERS)
                count = EXCEPTION_MAXIMUM_PARAMETERS;
            for(DWORD i = 0; i < count; i++)
                json_array_append_new(parameters, runHexJson(exceptionRecord.ExceptionInformation[i]));
            json_object_set_new(item, "parameters", parameters);
            record(item);
            break;
        }
        case CB_BREAKPOINT:
        {
            auto data = (PLUG_CB_BREAKPOINT*)info;
            if(!data->breakpoint)
                break;
            const auto & bp = *data->breakpoint;
            // The collector's own breakpoints (exit hook, API traces) are
            // reported in "collection" and "api_trace" instead.
            if(strncmp(bp.name, DynamicCollect::BreakpointPrefix, strlen(DynamicCollect::BreakpointPrefix)) == 0)
                break;
            JSON item = newEvent("breakpoint");
            json_object_set_new(item, "type", json_string(breakpointType(bp.type)));
            json_object_set_new(item, "address", runHexJson(bp.addr));
            json_object_set_new(item, "hit_count", json_integer(bp.hitCount));
            if(bp.name[0])
                json_object_set_new(item, "name", json_string(bp.name));
            if(bp.mod[0])
                json_object_set_new(item, "module", json_string(bp.mod));
            record(item);
            break;
        }
        default:
            break;
        }
    }

    const CBTYPE RecordedEvents[] =
    {
        CB_CREATEPROCESS,
        CB_EXITPROCESS,
        CB_CREATETHREAD,
        CB_EXITTHREAD,
        CB_SYSTEMBREAKPOINT,
        CB_LOADDLL,
        CB_UNLOADDLL,
        CB_OUTPUTDEBUGSTRING,
        CB_EXCEPTION,
        CB_BREAKPOINT,
    };

    void startRecording()
    {
        {
            std::lock_guard<std::mutex> lock(gEventLock);
            gEvents = json_array();
            gEventCount = 0;
            gEventsTruncated = false;
        }
        gSawExit = false;
        gExitCode = 0;
        gStartTick = GetTickCount64();
        for(auto type : RecordedEvents)
            pluginregistercallback(RecorderHandle, type, cbRecord);
    }

    // Returns the recorded events (owned by the caller) and stops recording.
    JSON stopRecording(bool & truncated)
    {
        for(auto type : RecordedEvents)
            pluginunregistercallback(RecorderHandle, type);
        std::lock_guard<std::mutex> lock(gEventLock);
        JSON events = gEvents ? gEvents : json_array();
        gEvents = nullptr;
        truncated = gEventsTruncated;
        return events;
    }

    // Every process the sample starts stays in this job, and closing the job
    // (including when headless.exe exits or crashes) terminates all of them.
    class ProcessJob
    {
    public:
        ~ProcessJob()
        {
            close();
        }

        bool create(String & error)
        {
            mJob = CreateJobObjectW(nullptr, nullptr);
            if(!mJob)
            {
                error = "Could not create a job object for the process tree.";
                return false;
            }
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = {};
            // Also suppress error dialogs for children: nobody is there to close them.
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
            if(!SetInformationJobObject(mJob, JobObjectExtendedLimitInformation, &limits, sizeof(limits)))
            {
                error = "Could not configure the job object.";
                return false;
            }
            return true;
        }

        bool assign(HANDLE process, String & error)
        {
            if(!mJob || !process || !AssignProcessToJobObject(mJob, process))
            {
                error = "Could not place the process in a job object, so its child processes could not be contained.";
                return false;
            }
            return true;
        }

        bool contain(HANDLE process, String & error)
        {
            return create(error) && assign(process, error);
        }

        // Processes still alive in the job, other than the sample itself.
        JSON survivors(DWORD samplePid) const
        {
            JSON list = json_array();
            if(!mJob)
                return list;
            std::vector<unsigned char> buffer(sizeof(JOBOBJECT_BASIC_PROCESS_ID_LIST) + MaxChildrenListed * sizeof(ULONG_PTR));
            auto ids = (JOBOBJECT_BASIC_PROCESS_ID_LIST*)buffer.data();
            // ERROR_MORE_DATA still fills the list as far as it fits.
            if(!QueryInformationJobObject(mJob, JobObjectBasicProcessIdList, ids, (DWORD)buffer.size(), nullptr) && GetLastError() != ERROR_MORE_DATA)
                return list;
            for(DWORD i = 0; i < ids->NumberOfProcessIdsInList; i++)
            {
                DWORD pid = (DWORD)ids->ProcessIdList[i];
                if(pid == samplePid)
                    continue;
                JSON item = json_object();
                json_object_set_new(item, "pid", json_integer(pid));
                if(HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid))
                {
                    wchar_t image[MAX_PATH * 2] = L"";
                    DWORD size = _countof(image);
                    if(QueryFullProcessImageNameW(process, 0, image, &size))
                        json_object_set_new(item, "image", json_string(StringUtils::Utf16ToUtf8(image).c_str()));
                    CloseHandle(process);
                }
                json_array_append_new(list, item);
            }
            return list;
        }

        HANDLE handle() const
        {
            return mJob;
        }

        void close()
        {
            if(!mJob)
                return;
            TerminateJobObject(mJob, 1);
            CloseHandle(mJob);
            mJob = nullptr;
        }

    private:
        HANDLE mJob = nullptr;
    };

    ProcessJob* gActiveJob = nullptr;
    String gContainError;

    bool containNewProcess(HANDLE process)
    {
        return gActiveJob && gActiveJob->assign(process, gContainError);
    }

    bool writeJsonFile(const String & path, JSON root)
    {
        HANDLE hFile = Serve::CreateOutputFile(StringUtils::Utf8ToUtf16(path).c_str());
        if(hFile == INVALID_HANDLE_VALUE)
            return false;
        bool ok = json_dump_callback(root, [](const char* buffer, size_t size, void* data) -> int
        {
            DWORD written = 0;
            return WriteFile((HANDLE)data, buffer, (DWORD)size, &written, nullptr) && written == size ? 0 : -1;
        }, hFile, JSON_INDENT(1)) == 0;
        CloseHandle(hFile);
        return ok;
    }

    String runFullPath(const String & path)
    {
        wchar_t buffer[MAX_PATH * 2] = L"";
        DWORD length = GetFullPathNameW(StringUtils::Utf8ToUtf16(path).c_str(), _countof(buffer), buffer, nullptr);
        if(length == 0 || length >= _countof(buffer))
            return path;
        return StringUtils::Utf16ToUtf8(buffer);
    }

    String temporaryDatabase()
    {
        wchar_t directory[MAX_PATH] = L"";
        wchar_t file[MAX_PATH] = L"";
        if(!GetTempPathW(_countof(directory), directory) || !GetTempFileNameW(directory, L"xrn", 0, file))
            return String();
        // GetTempFileName creates the file. Remove it, so the session starts
        // with no database to load.
        DeleteFileW(file);
        return StringUtils::Utf16ToUtf8(file);
    }

    const char* resultName(RunEnd end)
    {
        switch(end)
        {
        case RunEnd::Exited:
            return "exited";
        case RunEnd::Timeout:
            return "timeout";
        case RunEnd::Lost:
            return "lost";
        default:
            return "none";
        }
    }

    // Modules seen during the run, from the event log: the sample, then each
    // load_dll with the time it was unloaded, if it was.
    JSON modulesFromEvents(JSON events)
    {
        JSON modules = json_array();
        size_t count = json_array_size(events);
        for(size_t i = 0; i < count; i++)
        {
            JSON event = json_array_get(events, i);
            const char* name = json_string_value(json_object_get(event, "event"));
            if(!name)
                continue;
            if(strcmp(name, "create_process") == 0 || strcmp(name, "load_dll") == 0)
            {
                JSON module = json_object();
                for(const char* key : { "name", "path", "base", "size" })
                {
                    if(JSON value = json_object_get(event, key))
                        json_object_set(module, key, value);
                }
                json_object_set_new(module, "main", json_boolean(strcmp(name, "create_process") == 0));
                if(JSON time = json_object_get(event, "t_ms"))
                    json_object_set(module, "loaded_t_ms", time);
                json_array_append_new(modules, module);
            }
            else if(strcmp(name, "unload_dll") == 0)
            {
                const char* base = json_string_value(json_object_get(event, "base"));
                for(size_t j = json_array_size(modules); base && j > 0; j--)
                {
                    JSON module = json_array_get(modules, j - 1);
                    const char* moduleBase = json_string_value(json_object_get(module, "base"));
                    if(moduleBase && strcmp(moduleBase, base) == 0 && !json_object_get(module, "unloaded_t_ms"))
                    {
                        if(JSON time = json_object_get(event, "t_ms"))
                            json_object_set(module, "unloaded_t_ms", time);
                        break;
                    }
                }
            }
        }
        return modules;
    }

    JSON scriptJson(const String & path, const char* status)
    {
        JSON item = json_object();
        json_object_set_new(item, "path", json_string(path.c_str()));
        json_object_set_new(item, "status", json_string(status));
        return item;
    }

    // Everything that must happen however the run ends: stop the session, kill
    // the process tree, stop recording, and put the database path back.
    // Who writes the report: the run (Reporting) or, if the run is stuck,
    // the watchdog (Watchdog). Whoever moves it from Running wins.
    enum RunPhase
    {
        PhaseRunning,
        PhaseReporting,
        PhaseWatchdog,
    };
    std::atomic<int> gRunPhase{ PhaseRunning };

    // Bounds the whole run: if it is still going `budgetMs` after launch,
    // kill the process tree (which unblocks a debug loop waiting on the
    // sample); if the run is still stuck after WatchdogRecoveryMs, write a
    // minimal report and terminate headless.exe with WatchdogExitCode.
    class Watchdog
    {
    public:
        ~Watchdog()
        {
            finish();
            if(mJob)
                CloseHandle(mJob);
        }

        bool start(uint64_t budgetMs, const String & out, const String & sample, uint64_t timeoutSeconds, uint64_t watchdogSeconds)
        {
            mBudgetMs = budgetMs;
            mOut = out;
            mSample = sample;
            mTimeoutSeconds = timeoutSeconds;
            mWatchdogSeconds = watchdogSeconds;
            mDone = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            if(!mDone)
                return false;
            mThread = CreateThread(nullptr, 0, threadProc, this, 0, nullptr);
            return mThread != nullptr;
        }

        // A private handle to the job, so the watchdog never races the run
        // closing its own.
        void watchJob(HANDLE job)
        {
            HANDLE copy = nullptr;
            if(job && DuplicateHandle(GetCurrentProcess(), job, GetCurrentProcess(), &copy, 0, FALSE, DUPLICATE_SAME_ACCESS))
                mJob.store(copy);
        }

        void finish()
        {
            if(mDone)
                SetEvent(mDone);
            if(mThread)
            {
                WaitForSingleObject(mThread, INFINITE);
                CloseHandle(mThread);
                mThread = nullptr;
            }
            if(mDone)
            {
                CloseHandle(mDone);
                mDone = nullptr;
            }
        }

        bool fired() const
        {
            return mFired;
        }

    private:
        static DWORD WINAPI threadProc(void* parameter)
        {
            ((Watchdog*)parameter)->watch();
            return 0;
        }

        void watch()
        {
            DWORD budget = mBudgetMs > 0xFFFFFFF0ull ? 0xFFFFFFF0 : DWORD(mBudgetMs);
            if(WaitForSingleObject(mDone, budget) == WAIT_OBJECT_0)
                return;
            mFired = true;
            puts("Watchdog: the run did not finish in time; terminating the process tree.");
            fflush(stdout);
            if(HANDLE job = mJob.load())
                TerminateJobObject(job, 1);
            if(WaitForSingleObject(mDone, WatchdogRecoveryMs) == WAIT_OBJECT_0)
                return;
            int expected = PhaseRunning;
            if(gRunPhase.compare_exchange_strong(expected, PhaseWatchdog) && !mOut.empty())
                writeMinimalReport();
            puts("Watchdog: the debugger is stuck; exiting.");
            fflush(stdout);
            TerminateProcess(GetCurrentProcess(), WatchdogExitCode);
        }

        void writeMinimalReport();

        uint64_t mBudgetMs = 0;
        String mOut;
        String mSample;
        uint64_t mTimeoutSeconds = 0;
        uint64_t mWatchdogSeconds = 0;
        HANDLE mDone = nullptr;
        HANDLE mThread = nullptr;
        std::atomic<HANDLE> mJob{ nullptr };
        std::atomic<bool> mFired{ false };
    };

    struct RunGuard
    {
        ProcessJob job;
        String temporaryDb;
        bool recording = false;

        ~RunGuard()
        {
            DynamicCollect::Stop();
            DynamicHide::Stop();
            DynamicHide::RestoreEnvironment();
            if(dbgisdebugging())
                cmddirectexec("stop");
            job.close();
            DynamicHide::Stop();
            if(recording)
            {
                bool truncated = false;
                json_decref(stopRecording(truncated));
            }
            DbSetPathOverride(nullptr);
            if(!temporaryDb.empty())
            {
                DeleteFileW(StringUtils::Utf8ToUtf16(temporaryDb).c_str());
                DeleteFileW(StringUtils::Utf8ToUtf16(temporaryDb + ".bak").c_str());
            }
        }
    };
}

void Watchdog::writeMinimalReport()
{
    // The run is stuck, possibly holding locks the full report needs, so
    // this uses only what the watchdog was given at the start.
    JSON root = json_object();
    json_object_set_new(root, "schema", json_string("x64dbg-headless/run-1"));
    JSON sample = json_object();
    json_object_set_new(sample, "path", json_string(mSample.c_str()));
    json_object_set_new(root, "sample", sample);
    json_object_set_new(root, "result", json_string("watchdog"));
    json_object_set_new(root, "timeout_seconds", json_integer((json_int_t)mTimeoutSeconds));
    json_object_set_new(root, "watchdog_seconds", json_integer((json_int_t)mWatchdogSeconds));
    json_object_set_new(root, "watchdog_fired", json_boolean(true));
    json_object_set_new(root, "complete", json_boolean(false));
    writeJsonFile(mOut, root);
    json_decref(root);
}

// When the VM sets these, the sample is a standard batch account. InitDebugW
// calls CreateProcessW inside TitanEngine, which this redirects for the launch
// only. The sample gets its own environment, so it does not inherit the token
// or the account password. TitanEngine itself is an upstream submodule and is
// left unchanged.
struct SampleAccount
{
    HANDLE token = nullptr;
    HANDLE profile = nullptr;
    HMODULE userenv = nullptr;
    LPVOID environment = nullptr;
    bool environmentOwned = false;
    ULONG_PTR* importSlot = nullptr;
    ULONG_PTR originalImport = 0;

    using LoadUserProfileW_t = BOOL(WINAPI*)(HANDLE, PROFILEINFOW*);
    using UnloadUserProfile_t = BOOL(WINAPI*)(HANDLE, HANDLE);
    using CreateEnvironmentBlock_t = BOOL(WINAPI*)(LPVOID*, HANDLE, BOOL);
    using DestroyEnvironmentBlock_t = BOOL(WINAPI*)(LPVOID);

    ~SampleAccount()
    {
        disarm();
        if(environment != nullptr)
        {
            if(environmentOwned)
                HeapFree(GetProcessHeap(), 0, environment);
            else if(userenv != nullptr)
            {
                auto destroy = (DestroyEnvironmentBlock_t)GetProcAddress(userenv, "DestroyEnvironmentBlock");
                if(destroy != nullptr)
                    destroy(environment);
            }
        }
        if(profile != nullptr && userenv != nullptr)
        {
            auto unload = (UnloadUserProfile_t)GetProcAddress(userenv, "UnloadUserProfile");
            if(unload != nullptr)
                unload(token, profile);
        }
        if(token != nullptr)
            CloseHandle(token);
        if(userenv != nullptr)
            FreeLibrary(userenv);
    }

    bool arm(String & error, bool keepEnvironment)
    {
        wchar_t user[256] = {};
        wchar_t password[256] = {};
        DWORD userLen = GetEnvironmentVariableW(L"X64DBG_HEADLESS_SAMPLE_USER", user, _countof(user));
        DWORD userError = GetLastError();
        DWORD passLen = GetEnvironmentVariableW(L"X64DBG_HEADLESS_SAMPLE_PASSWORD", password, _countof(password));
        DWORD passError = GetLastError();
        // Serve must keep the credential for later init/run commands; the
        // sample still gets its own environment from CreateEnvironmentBlock.
        if(!keepEnvironment)
            SetEnvironmentVariableW(L"X64DBG_HEADLESS_SAMPLE_PASSWORD", nullptr);
        bool userAbsent = userLen == 0 && userError == ERROR_ENVVAR_NOT_FOUND;
        bool passwordAbsent = passLen == 0 && passError == ERROR_ENVVAR_NOT_FOUND;
        bool haveUser = userLen > 0 && userLen < _countof(user);
        bool havePassword = passLen > 0 && passLen < _countof(password);
        if(userAbsent && passwordAbsent)
        {
            SecureZeroMemory(password, sizeof(password));
            return true;
        }
        if(!haveUser || !havePassword)
        {
            SecureZeroMemory(password, sizeof(password));
            error = "X64DBG_HEADLESS_SAMPLE_USER and X64DBG_HEADLESS_SAMPLE_PASSWORD must both be set, within 255 characters.";
            return false;
        }
        if(!LogonUserW(user, L".", password, LOGON32_LOGON_BATCH, LOGON32_PROVIDER_DEFAULT, &token))
        {
            SecureZeroMemory(password, sizeof(password));
            char message[180];
            sprintf_s(message, "Could not log on the sample account (error %lu). It needs 'Log on as a batch job'.", GetLastError());
            error = message;
            return false;
        }
        SecureZeroMemory(password, sizeof(password));
        if(!loadProfile(user, error) || !buildEnvironment(error) || !redirectCreateProcess(error))
            return false;
        return true;
    }

    void disarm()
    {
        if(importSlot != nullptr)
        {
            DWORD old = 0;
            if(VirtualProtect(importSlot, sizeof(ULONG_PTR), PAGE_READWRITE, &old))
            {
                *importSlot = originalImport;
                VirtualProtect(importSlot, sizeof(ULONG_PTR), old, &old);
            }
            importSlot = nullptr;
        }
        if(gActive == this)
            gActive = nullptr;
    }

private:
    static void enableLaunchPrivileges()
    {
        HANDLE processToken = nullptr;
        if(!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &processToken))
            return;
        TOKEN_PRIVILEGES privileges = {};
        privileges.PrivilegeCount = 2;
        LookupPrivilegeValueW(nullptr, L"SeAssignPrimaryTokenPrivilege", &privileges.Privileges[0].Luid);
        privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        LookupPrivilegeValueW(nullptr, L"SeIncreaseQuotaPrivilege", &privileges.Privileges[1].Luid);
        privileges.Privileges[1].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(processToken, FALSE, &privileges, 0, nullptr, nullptr);
        CloseHandle(processToken);
    }

    bool loadProfile(const wchar_t* user, String & error)
    {
        userenv = LoadLibraryW(L"userenv.dll");
        if(userenv == nullptr)
        {
            error = "Could not load userenv.dll.";
            return false;
        }
        auto load = (LoadUserProfileW_t)GetProcAddress(userenv, "LoadUserProfileW");
        if(load == nullptr)
        {
            error = "LoadUserProfileW is missing.";
            return false;
        }
        PROFILEINFOW info = {};
        info.dwSize = sizeof(info);
        info.lpUserName = const_cast<wchar_t*>(user);
        if(!load(token, &info))
        {
            char message[120];
            sprintf_s(message, "Could not load the sample profile (error %lu).", GetLastError());
            error = message;
            return false;
        }
        profile = info.hProfile;
        return true;
    }

    bool buildEnvironment(String & error)
    {
        auto create = (CreateEnvironmentBlock_t)GetProcAddress(userenv, "CreateEnvironmentBlock");
        if(create == nullptr || !create(&environment, token, FALSE) || environment == nullptr)
        {
            char message[120];
            sprintf_s(message, "Could not build the sample environment (error %lu).", GetLastError());
            error = message;
            return false;
        }
        wchar_t heapValue[8] = {};
        DWORD heapLen = GetEnvironmentVariableW(L"_NO_DEBUG_HEAP", heapValue, _countof(heapValue));
        if(heapLen == 0 || heapLen >= _countof(heapValue))
            return true;
        const wchar_t* text = (const wchar_t*)environment;
        size_t count = 0;
        while(text[count] != L'\0')
            count += wcslen(text + count) + 1;
        const wchar_t extra[] = L"_NO_DEBUG_HEAP=";
        size_t prefix = wcslen(extra);
        size_t value = wcslen(heapValue);
        wchar_t* copy = (wchar_t*)HeapAlloc(GetProcessHeap(), 0, (count + prefix + value + 2) * sizeof(wchar_t));
        if(copy == nullptr)
        {
            error = "Could not extend the sample environment.";
            return false;
        }
        memcpy(copy, text, count * sizeof(wchar_t));
        memcpy(copy + count, extra, prefix * sizeof(wchar_t));
        memcpy(copy + count + prefix, heapValue, (value + 1) * sizeof(wchar_t));
        copy[count + prefix + value + 1] = L'\0';
        auto destroy = (DestroyEnvironmentBlock_t)GetProcAddress(userenv, "DestroyEnvironmentBlock");
        if(destroy != nullptr)
            destroy(environment);
        environment = copy;
        environmentOwned = true;
        return true;
    }

    bool redirectCreateProcess(String & error)
    {
        HMODULE engine = GetModuleHandleW(L"TitanEngine.dll");
        if(engine == nullptr)
        {
            error = "TitanEngine.dll is not loaded.";
            return false;
        }
        auto base = (BYTE*)engine;
        auto dos = (IMAGE_DOS_HEADER*)base;
        auto nt = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
        auto& directory = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        if(directory.VirtualAddress == 0)
        {
            error = "TitanEngine.dll has no import table.";
            return false;
        }
        for(auto imports = (IMAGE_IMPORT_DESCRIPTOR*)(base + directory.VirtualAddress); imports->Name != 0; imports++)
        {
            auto thunk = (IMAGE_THUNK_DATA*)(base + imports->FirstThunk);
            auto original = (IMAGE_THUNK_DATA*)(base + imports->OriginalFirstThunk);
            for(; original->u1.AddressOfData != 0; original++, thunk++)
            {
                if(IMAGE_SNAP_BY_ORDINAL(original->u1.Ordinal))
                    continue;
                auto hint = (IMAGE_IMPORT_BY_NAME*)(base + original->u1.AddressOfData);
                if(strcmp(hint->Name, "CreateProcessW") != 0)
                    continue;
                DWORD old = 0;
                if(!VirtualProtect(&thunk->u1.Function, sizeof(ULONG_PTR), PAGE_READWRITE, &old))
                {
                    error = "Could not rewrite the TitanEngine import.";
                    return false;
                }
                originalImport = thunk->u1.Function;
                importSlot = &thunk->u1.Function;
                thunk->u1.Function = (ULONG_PTR)&SampleAccount::createProcess;
                VirtualProtect(&thunk->u1.Function, sizeof(ULONG_PTR), old, &old);
                gActive = this;
                return true;
            }
        }
        error = "TitanEngine.dll does not import CreateProcessW.";
        return false;
    }

    static SampleAccount* gActive;

    static BOOL WINAPI createProcess(LPCWSTR application, LPWSTR command, LPSECURITY_ATTRIBUTES processAttributes, LPSECURITY_ATTRIBUTES threadAttributes, BOOL, DWORD flags, LPVOID, LPCWSTR directory, LPSTARTUPINFOW startup, LPPROCESS_INFORMATION information)
    {
        SampleAccount* self = gActive;
        if(self == nullptr || self->token == nullptr || self->environment == nullptr)
            return FALSE;
        enableLaunchPrivileges();
        // A batch logon has no interactive desktop. Never inherit the debugger
        // environment or its handles: both would expose the serve token.
        DWORD sampleFlags = (flags & ~CREATE_NEW_CONSOLE) | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT;
        return CreateProcessAsUserW(self->token, application, command, processAttributes, threadAttributes, FALSE, sampleFlags, self->environment, directory, startup, information);
    }
};

SampleAccount* SampleAccount::gActive = nullptr;

namespace
{
    std::unique_ptr<SampleAccount> gSampleAccount;
}

namespace HeadlessBatch
{
    bool SampleAccountBegin(String & error, bool keepEnvironment)
    {
        if(gSampleAccount)
            return true;
        auto account = std::make_unique<SampleAccount>();
        if(!account->arm(error, keepEnvironment))
            return false;
        gSampleAccount = std::move(account);
        return true;
    }

    void SampleAccountEnd()
    {
        // Restore TitanEngine's CreateProcessW import, but keep the token,
        // profile and environment alive until this process exits: the sample
        // is still running and may read %USERPROFILE% or HKCU.
        if(gSampleAccount)
            gSampleAccount->disarm();
    }
}

int RunDynamicCommand(int argc, const char* const* argv)
{
    // Serve reads this into its own token and it must not reach the sample.
    SetEnvironmentVariableW(L"X64DBG_HEADLESS_TOKEN", nullptr);
    // Report, database, dumps, and analysis output refuse junctions.
    struct OutputLinkGuard
    {
        OutputLinkGuard()
        {
            Serve::SetRunOutputNoFollow(true);
        }
        ~OutputLinkGuard()
        {
            Serve::SetRunOutputNoFollow(false);
        }
    } outputLinks;
    RunOptions options;
    String error;
    if(!parseRunOptions(argc, argv, options, error))
    {
        puts(error.c_str());
        return error == Usage ? 0 : 3;
    }
    options.file = runFullPath(options.file);
    if(!FileExists(options.file.c_str()))
    {
        printf("File does not exist: %s\n", options.file.c_str());
        return 3;
    }
    for(const String* script : { &options.pre, &options.post })
    {
        if(!script->empty() && !FileExists(script->c_str()))
        {
            printf("Script does not exist: %s\n", script->c_str());
            return 3;
        }
    }
    if(!HeadlessBatch::CanLaunchNative(options.file))
    {
        puts("The file is not a native or .NET PE for this build's architecture.");
        return 3;
    }

    // Declared before the guard, so it still runs while the guard cleans up.
    Watchdog watchdog;
    gRunPhase = PhaseRunning;
    if(!watchdog.start((options.timeoutSeconds + options.watchdogSeconds) * 1000, options.out, options.file, options.timeoutSeconds, options.watchdogSeconds))
    {
        puts("Could not start the watchdog.");
        return 3;
    }
    RunGuard guard;
    DynamicCollect::Options collectOptions;
    collectOptions.dumpDir = options.dumpDir;
    collectOptions.dumpLimitBytes = options.dumpLimitMiB * 1024 * 1024;
    collectOptions.dumpItemLimitBytes = DumpItemLimitBytes;
    collectOptions.analysisOut = options.analysisOut;
    collectOptions.apis = options.apis;
    collectOptions.maxHitsPerApi = uint32_t(options.traceMaxHits);
    if(!DynamicCollect::Prepare(collectOptions, error))
    {
        puts(error.c_str());
        return 3;
    }
    // The session reads and writes only --db, or a temporary database that is
    // deleted afterwards. A database from an earlier run of a same-named
    // sample (with its breakpoints) is never loaded.
    String database = options.db.empty() ? temporaryDatabase() : runFullPath(options.db);
    if(database.empty() || database.size() >= deflen)
    {
        puts("Could not choose a database file.");
        return 3;
    }
    if(options.db.empty())
        guard.temporaryDb = database;
    DbSetPathOverride(database.c_str());

    if(!guard.job.create(error))
    {
        puts(error.c_str());
        return 3;
    }
    // The watchdog can kill the tree from launch on.
    watchdog.watchJob(guard.job.handle());
    gContainError.clear();
    gActiveJob = &guard.job;
    dbgsetprocesscontain(containNewProcess);

    startRecording();
    guard.recording = true;
    ULONGLONG started = GetTickCount64();

    if(options.hide)
        DynamicHide::PrepareEnvironment();
    if(!HeadlessBatch::SampleAccountBegin(error, false))
    {
        if(options.hide)
            DynamicHide::RestoreEnvironment();
        puts(error.c_str());
        return 3;
    }
    bool launched = HeadlessBatch::OpenSuspended(options.file, options.arguments) && !dbgprocesscontainfailed() && fdProcessInfo && fdProcessInfo->hProcess;
    HeadlessBatch::SampleAccountEnd();
    if(options.hide)
        DynamicHide::RestoreEnvironment();
    dbgsetprocesscontain(nullptr);
    gActiveJob = nullptr;
    if(!launched)
    {
        if(!gContainError.empty())
            puts(gContainError.c_str());
        else
            puts("Failed to start the process at the system breakpoint.");
        return 3;
    }
    // The process was placed in the job before DebugLoop continued it.
    DWORD samplePid = fdProcessInfo->dwProcessId;
    // Before the pre-script, so the sample's first instruction already sees
    // the hidden state.
    if(options.hide)
        DynamicHide::Apply();

    const char* preStatus = options.pre.empty() ? "none" : "ok";
    const char* postStatus = options.post.empty() ? "none" : "skipped";
    bool scriptFailed = false;
    JSON crash = nullptr;
    RunPolicy policy(GetTickCount64() + options.timeoutSeconds * 1000);

    if(!options.pre.empty() && !HeadlessBatch::RunScriptLines(options.pre, error))
    {
        printf("Pre-script failed: %s\n", error.c_str());
        preStatus = "failed";
        scriptFailed = true;
    }

    if(!scriptFailed)
    {
        // After the pre-script, so a breakpoint it set is never taken over.
        DynamicCollect::Start(gStartTick);
        while(true)
        {
            DynamicCollect::Poll();
            RunObservation observation;
            observation.debugging = dbgisdebugging();
            observation.running = observation.debugging && dbgisrunning();
            observation.sawExitProcess = gSawExit;
            observation.nowMs = GetTickCount64();
            auto action = policy.step(observation);
            if(action == RunAction::Finish)
                break;
            if(action == RunAction::Continue)
            {
                // A last-chance exception: continuing would re-run the faulting
                // instruction forever. Collect while the memory is intact, then
                // hand the exception to the sample so that it ends as it would
                // without a debugger.
                EXCEPTION_DEBUG_INFO last = getLastExceptionInfo();
                if(!crash && !last.dwFirstChance && last.ExceptionRecord.ExceptionCode)
                {
                    crash = json_object();
                    json_object_set_new(crash, "code", runHexJson(last.ExceptionRecord.ExceptionCode));
                    json_object_set_new(crash, "address", runHexJson((duint)last.ExceptionRecord.ExceptionAddress));
                    json_object_set_new(crash, "t_ms", json_integer((json_int_t)(GetTickCount64() - gStartTick)));
                    DynamicCollect::CollectAtCrash();
                    cmddirectexec("con 1");
                }
                // Collects when this pause is the exit hook.
                DynamicCollect::OnPaused();
                // erun passes a pending first-chance exception to the sample's
                // own handlers instead of swallowing it.
                if(!cmddirectexec("erun"))
                    Sleep(10);
            }
            else if(action == RunAction::Pause)
                cmddirectexec("pause");
            else
                Sleep(10);
        }

        if(!options.post.empty() && policy.end() == RunEnd::Timeout && policy.paused() && dbgisdebugging() && !dbgisrunning())
        {
            if(HeadlessBatch::RunScriptLines(options.post, error))
                postStatus = "ok";
            else
            {
                printf("Post-script failed: %s\n", error.c_str());
                postStatus = "failed";
                scriptFailed = true;
            }
        }
        // After the post-script, which may have moved the sample on (to an
        // unpacked entry point, for example).
        if(policy.end() == RunEnd::Timeout && policy.paused() && dbgisdebugging() && !dbgisrunning())
            DynamicCollect::CollectAtTimeout();
    }
    DynamicCollect::Stop();

    // Record what is still running before the tree is killed.
    JSON children = guard.job.survivors(samplePid);
    if(dbgisdebugging())
        cmddirectexec("stop"); // also saves the database
    guard.job.close();
    DynamicHide::Stop();
    bool truncated = false;
    JSON events = stopRecording(truncated);
    guard.recording = false;
    ULONGLONG duration = GetTickCount64() - started;

    const char* result = !options.pre.empty() && strcmp(preStatus, "failed") == 0 ? "pre_script_failed" : resultName(policy.end());
    if(crash && policy.end() == RunEnd::Exited)
        result = "crashed";
    int exitCode = scriptFailed ? 2 : RunExitCode(policy.end());
    if(watchdog.fired())
    {
        result = "watchdog";
        exitCode = WatchdogExitCode;
    }

    bool reportOk = true;
    // The watchdog writes its own report if it gave up on the run.
    int expected = PhaseRunning;
    bool ownReport = gRunPhase.compare_exchange_strong(expected, PhaseReporting);
    if(!options.out.empty() && ownReport)
    {
        JSON root = json_object();
        json_object_set_new(root, "schema", json_string("x64dbg-headless/run-1"));
        JSON sample = json_object();
        json_object_set_new(sample, "path", json_string(options.file.c_str()));
        char sha[65] = "";
        if(Sha256OfFile(options.file.c_str(), sha))
            json_object_set_new(sample, "sha256", json_string(sha));
        json_object_set_new(sample, "arguments", json_string(options.arguments.c_str()));
        json_object_set_new(root, "sample", sample);
        json_object_set_new(root, "result", json_string(result));
        if(crash)
        {
            json_object_set_new(root, "crash", crash);
            crash = nullptr;
        }
        json_object_set_new(root, "watchdog_seconds", json_integer((json_int_t)options.watchdogSeconds));
        json_object_set_new(root, "watchdog_fired", json_boolean(watchdog.fired()));
        if(gSawExit)
            json_object_set_new(root, "exit_code", json_integer(gExitCode.load()));
        if(policy.end() == RunEnd::Timeout)
            json_object_set_new(root, "paused_at_end", json_boolean(policy.paused()));
        json_object_set_new(root, "timeout_seconds", json_integer((json_int_t)options.timeoutSeconds));
        json_object_set_new(root, "duration_ms", json_integer((json_int_t)duration));
        json_object_set_new(root, "continues", json_integer(policy.continues()));
        json_object_set_new(root, "pause_requests", json_integer(policy.pauseRequests()));
        json_object_set_new(root, "pre_script", scriptJson(options.pre, preStatus));
        json_object_set_new(root, "post_script", scriptJson(options.post, postStatus));
        if(!options.db.empty())
            json_object_set_new(root, "database", json_string(database.c_str()));
        json_object_set_new(root, "children_terminated", children);
        children = nullptr;
        json_object_set_new(root, "modules", modulesFromEvents(events));
        DynamicCollect::Report(root);
        DynamicHide::Report(root);
        json_object_set_new(root, "events", events);
        events = nullptr;
        json_object_set_new(root, "events_truncated", json_boolean(truncated));
        reportOk = writeJsonFile(options.out, root);
        json_decref(root);
        if(!reportOk)
            printf("Failed to write the report: %s\n", options.out.c_str());
    }
    json_decref(children);
    json_decref(events);
    json_decref(crash);

    printf("run complete (%s", result);
    if(gSawExit)
        printf(", exit code %u", (unsigned)gExitCode.load());
    printf(")\n");
    if(!reportOk && exitCode == 0)
        return 1;
    return exitCode;
}
