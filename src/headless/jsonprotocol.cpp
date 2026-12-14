#include "jsonprotocol.h"

#include "json.h"
#include "stringutils.h"
#include "../dbg/_plugins.h"

#include <fcntl.h>
#include <io.h>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN64
#define DBG_LIB L"x64dbg.dll"
#define ARCH_NAME "x64"
#else
#define DBG_LIB L"x32dbg.dll"
#define ARCH_NAME "x86"
#endif

namespace JsonProtocol
{
    namespace
    {
        const char* const ProtocolName = "x64dbg-headless/rpc-1";
        const size_t MaxRequestLine = 1 << 20;
        const uint64_t MaxReadMemory = 1 << 20;
        const uint64_t DefaultWaitMs = 30000;
        const uint64_t MaxWaitMs = 24ull * 60 * 60 * 1000;
        const size_t MaxDebugString = 4096;
        // Callback registrations are keyed by plugin handle. Loaded plugins get
        // small sequential handles; this value does not collide with them.
        const int CallbackHandle = 0x48444C53;

        HANDLE gIn = INVALID_HANDLE_VALUE;
        HANDLE gOut = INVALID_HANDLE_VALUE;
        std::atomic<bool> gActive{ false };
        bool gStopped = false; // guarded by gWriteLock
        std::mutex gWriteLock;

        // Log text produced while a cmd request runs is returned in its response.
        // Everything else is a log event.
        std::mutex gCaptureLock;
        std::string* gCapture = nullptr;

        void writeLine(const std::string & json)
        {
            if(!gActive)
                return;
            std::lock_guard<std::mutex> lock(gWriteLock);
            if(gStopped)
                return;
            std::string line = json;
            line.push_back('\n');
            const char* data = line.data();
            size_t left = line.size();
            while(left)
            {
                DWORD written = 0;
                DWORD chunk = left > 0x100000 ? 0x100000 : (DWORD)left;
                if(!WriteFile(gOut, data, chunk, &written, nullptr) || written == 0)
                    return; // the client is gone; the reader sees end of input
                data += written;
                left -= written;
            }
        }

        void emit(const char* name, const std::string & members = "{}")
        {
            writeLine(Json::Event(name, members));
        }

        struct Reply
        {
            bool ok = true;
            std::string result = "{}";
            std::string code;
            std::string message;
            std::string extra;
        };

        Reply success(const std::string & result)
        {
            Reply reply;
            reply.result = result;
            return reply;
        }

        Reply failure(const char* code, const std::string & message, const std::string & extra = std::string())
        {
            Reply reply;
            reply.ok = false;
            reply.code = code;
            reply.message = message;
            reply.extra = extra;
            return reply;
        }

        void respond(const std::string & idJson, const Reply & reply)
        {
            if(reply.ok)
                writeLine(Json::Response(idJson, reply.result));
            else
                writeLine(Json::ErrorResponse(idJson, reply.code, reply.message, reply.extra));
        }

        bool stringParam(const Json::Request & request, const char* key, std::string & out)
        {
            auto value = request.params.get(key);
            if(!value || !value->isString() || value->text.empty())
                return false;
            out = value->text;
            return true;
        }

        // Absent: defaultValue. Present: a non-negative integer no larger than max.
        bool integerParam(const Json::Request & request, const char* key, uint64_t defaultValue, uint64_t max, uint64_t & out)
        {
            auto value = request.params.get(key);
            if(!value)
            {
                out = defaultValue;
                return true;
            }
            return Json::ToUint64(*value, out) && out <= max;
        }

        bool addressParam(const Json::Request & request, const char* key, duint & out, std::string & error)
        {
            std::string expression;
            if(!stringParam(request, key, expression))
            {
                error = std::string("params.") + key + " must be an address or expression string";
                return false;
            }
            if(!DbgIsValidExpression(expression.c_str()))
            {
                error = std::string("params.") + key + " is not a valid expression";
                return false;
            }
            out = DbgValFromString(expression.c_str());
            return true;
        }

        const char* sessionState()
        {
            if(!DbgIsDebugging())
                return "stopped";
            return DbgIsRunning() ? "running" : "paused";
        }

        // Methods below run on the GUI thread, in request order.

        Reply doCmd(const Json::Request & request)
        {
            std::string text;
            if(!stringParam(request, "text", text))
                return failure("invalid_params", "params.text must be a non-empty string");
            std::string log;
            {
                std::lock_guard<std::mutex> lock(gCaptureLock);
                gCapture = &log;
            }
            bool ok = DbgCmdExecDirect(text.c_str());
            {
                std::lock_guard<std::mutex> lock(gCaptureLock);
                gCapture = nullptr;
            }
            if(!ok)
                return failure("command_failed", "the command returned false", "\"log\":" + Json::Quote(log));
            return success(Json::ObjectWriter().str("log", log).done());
        }

        Reply doEval(const Json::Request & request)
        {
            std::string expression;
            if(!stringParam(request, "expr", expression))
                return failure("invalid_params", "params.expr must be a non-empty string");
            if(!DbgIsValidExpression(expression.c_str()))
                return failure("invalid_expression", "the expression is not valid in the current state");
            return success(Json::ObjectWriter().hex("value", DbgValFromString(expression.c_str())).done());
        }

        Reply doState(const Json::Request &)
        {
            bool debugging = DbgIsDebugging();
            bool running = debugging && DbgIsRunning();
            return success(Json::ObjectWriter()
                           .str("state", !debugging ? "stopped" : running ? "running" : "paused")
                           .boolean("debugging", debugging)
                           .boolean("running", running)
                           .done());
        }

        Reply doReadMemory(const Json::Request & request)
        {
            duint address = 0;
            std::string error;
            if(!addressParam(request, "address", address, error))
                return failure("invalid_params", error);
            uint64_t size = 0;
            if(!integerParam(request, "size", 0, MaxReadMemory, size) || size == 0)
                return failure("invalid_params", "params.size must be an integer from 1 to 1048576");
            if(!DbgIsDebugging())
                return failure("not_debugging", "no session is open");
            std::vector<unsigned char> data((size_t)size);
            if(!DbgMemRead(address, data.data(), (duint)size))
                return failure("read_failed", "the range is not fully readable");
            static const char digits[] = "0123456789abcdef";
            std::string hex;
            hex.reserve(data.size() * 2);
            for(auto byte : data)
            {
                hex.push_back(digits[byte >> 4]);
                hex.push_back(digits[byte & 0xF]);
            }
            return success(Json::ObjectWriter().hex("address", address).num("size", (int64_t)size).str("data", hex).done());
        }

        Reply doPing(const Json::Request &)
        {
            return success(Json::ObjectWriter().str("protocol", ProtocolName).str("arch", ARCH_NAME).done());
        }

        // wait blocks only its own thread, so the GUI thread keeps serving the
        // debug loop and later requests.
        void waitThread(std::string idJson, uint64_t timeoutMs)
        {
            ULONGLONG deadline = GetTickCount64() + timeoutMs;
            while(true)
            {
                const char* state = sessionState();
                if(strcmp(state, "running") != 0)
                {
                    respond(idJson, success(Json::ObjectWriter().str("state", state).done()));
                    return;
                }
                if(GetTickCount64() >= deadline)
                {
                    respond(idJson, failure("timeout", "the debuggee is still running", "\"state\":\"running\""));
                    return;
                }
                Sleep(10);
            }
        }

        // Debug-event callbacks. They run on the debug loop thread.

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

        std::string debugString(const OUTPUT_DEBUG_STRING_INFO* info)
        {
            size_t units = info->nDebugStringLength;
            if(units > MaxDebugString)
                units = MaxDebugString;
            if(!units || !info->lpDebugStringData)
                return std::string();
            if(info->fUnicode)
            {
                std::vector<wchar_t> wide(units + 1, L'\0');
                if(!DbgMemRead((duint)info->lpDebugStringData, wide.data(), units * sizeof(wchar_t)))
                    return std::string();
                return Utf16ToUtf8(wide.data());
            }
            std::vector<char> narrow(units + 1, '\0');
            if(!DbgMemRead((duint)info->lpDebugStringData, narrow.data(), units))
                return std::string();
            return std::string(narrow.data());
        }

        void cbDebugEvent(CBTYPE type, void* info)
        {
            if(!info)
                return;
            switch(type)
            {
            case CB_CREATEPROCESS:
            {
                auto data = (PLUG_CB_CREATEPROCESS*)info;
                Json::ObjectWriter w;
                if(data->fdProcessInfo)
                    w.num("pid", data->fdProcessInfo->dwProcessId).num("tid", data->fdProcessInfo->dwThreadId);
                if(data->CreateProcessInfo)
                    w.hex("base", (duint)data->CreateProcessInfo->lpBaseOfImage).hex("entry", (duint)data->CreateProcessInfo->lpStartAddress);
                if(data->DebugFileName)
                    w.str("path", data->DebugFileName);
                emit("create_process", w.done());
                break;
            }
            case CB_EXITPROCESS:
            {
                auto data = (PLUG_CB_EXITPROCESS*)info;
                Json::ObjectWriter w;
                if(data->ExitProcess)
                    w.num("code", data->ExitProcess->dwExitCode).hex("code_hex", data->ExitProcess->dwExitCode);
                emit("exit_process", w.done());
                break;
            }
            case CB_CREATETHREAD:
            {
                auto data = (PLUG_CB_CREATETHREAD*)info;
                Json::ObjectWriter w;
                w.num("tid", data->dwThreadId);
                if(data->CreateThread)
                    w.hex("start", (duint)data->CreateThread->lpStartAddress);
                emit("create_thread", w.done());
                break;
            }
            case CB_EXITTHREAD:
            {
                auto data = (PLUG_CB_EXITTHREAD*)info;
                Json::ObjectWriter w;
                w.num("tid", data->dwThreadId);
                if(data->ExitThread)
                    w.num("code", data->ExitThread->dwExitCode);
                emit("exit_thread", w.done());
                break;
            }
            case CB_SYSTEMBREAKPOINT:
                emit("system_breakpoint");
                break;
            case CB_LOADDLL:
            {
                auto data = (PLUG_CB_LOADDLL*)info;
                Json::ObjectWriter w;
                if(data->modname)
                    w.str("name", data->modname);
                if(data->LoadDll)
                    w.hex("base", (duint)data->LoadDll->lpBaseOfDll);
                if(data->modInfo)
                {
                    if(data->modInfo->ImageSize)
                        w.hex("size", data->modInfo->ImageSize);
                    if(data->modInfo->LoadedImageName[0])
                        w.str("path", data->modInfo->LoadedImageName);
                }
                emit("load_dll", w.done());
                break;
            }
            case CB_UNLOADDLL:
            {
                auto data = (PLUG_CB_UNLOADDLL*)info;
                Json::ObjectWriter w;
                if(data->UnloadDll)
                    w.hex("base", (duint)data->UnloadDll->lpBaseOfDll);
                emit("unload_dll", w.done());
                break;
            }
            case CB_OUTPUTDEBUGSTRING:
            {
                auto data = (PLUG_CB_OUTPUTDEBUGSTRING*)info;
                if(data->DebugString)
                    emit("debug_string", Json::ObjectWriter().str("text", debugString(data->DebugString)).done());
                break;
            }
            case CB_EXCEPTION:
            {
                auto data = (PLUG_CB_EXCEPTION*)info;
                if(!data->Exception)
                    break;
                const auto & record = data->Exception->ExceptionRecord;
                Json::ArrayWriter parameters;
                DWORD count = record.NumberParameters;
                if(count > EXCEPTION_MAXIMUM_PARAMETERS)
                    count = EXCEPTION_MAXIMUM_PARAMETERS;
                for(DWORD i = 0; i < count; i++)
                    parameters.raw(Json::Quote(Json::Hex(record.ExceptionInformation[i])));
                emit("exception", Json::ObjectWriter()
                     .hex("code", record.ExceptionCode)
                     .hex("address", (duint)record.ExceptionAddress)
                     .boolean("first_chance", data->Exception->dwFirstChance != 0)
                     .hex("flags", record.ExceptionFlags)
                     .raw("parameters", parameters.done())
                     .done());
                break;
            }
            case CB_BREAKPOINT:
            {
                auto data = (PLUG_CB_BREAKPOINT*)info;
                if(!data->breakpoint)
                    break;
                const auto & bp = *data->breakpoint;
                Json::ObjectWriter w;
                w.str("type", breakpointType(bp.type)).hex("address", bp.addr).num("hit_count", bp.hitCount);
                if(bp.name[0])
                    w.str("name", bp.name);
                if(bp.mod[0])
                    w.str("module", bp.mod);
                emit("breakpoint", w.done());
                break;
            }
            default:
                break;
            }
        }

        void registerDebugEvents()
        {
            typedef void (*REGISTERCALLBACK)(int pluginHandle, CBTYPE cbType, CBPLUGIN cbPlugin);
            // headless.exe links only the bridge, so the core's plugin API is
            // resolved from the loaded debugger DLL.
            auto dbg = GetModuleHandleW(DBG_LIB);
            auto registerCallback = dbg ? (REGISTERCALLBACK)GetProcAddress(dbg, "_plugin_registercallback") : nullptr;
            if(!registerCallback)
            {
                OnNotice("error", "debug events are unavailable: _plugin_registercallback was not found");
                return;
            }
            const CBTYPE types[] =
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
            for(auto type : types)
                registerCallback(CallbackHandle, type, cbDebugEvent);
        }

        // Returns false when the request ends the session.
        bool handleLine(const std::string & line, const Enqueue & enqueue)
        {
            Json::Request request;
            std::string code;
            std::string message;
            if(!Json::ParseRequest(line, request, code, message))
            {
                writeLine(Json::ErrorResponse(request.idJson, code, message));
                return true;
            }

            const auto & method = request.method;
            if(method == "shutdown")
            {
                // Answer after every earlier request has run; the caller then
                // queues the shutdown behind this.
                enqueue([request]()
                {
                    respond(request.idJson, success("{}"));
                });
                return false;
            }
            if(method == "wait")
            {
                uint64_t timeoutMs = 0;
                if(!integerParam(request, "timeout_ms", DefaultWaitMs, MaxWaitMs, timeoutMs))
                {
                    respond(request.idJson, failure("invalid_params", "params.timeout_ms must be an integer from 0 to 86400000"));
                    return true;
                }
                // Start waiting only after earlier requests (such as "run") ran.
                enqueue([request, timeoutMs]()
                {
                    std::thread(waitThread, request.idJson, timeoutMs).detach();
                });
                return true;
            }

            Reply(*handler)(const Json::Request &) = nullptr;
            if(method == "cmd")
                handler = doCmd;
            else if(method == "eval")
                handler = doEval;
            else if(method == "state")
                handler = doState;
            else if(method == "read_memory")
                handler = doReadMemory;
            else if(method == "ping")
                handler = doPing;
            if(!handler)
            {
                respond(request.idJson, failure("unknown_method", "unknown method: " + method));
                return true;
            }
            enqueue([request, handler]()
            {
                respond(request.idJson, handler(request));
            });
            return true;
        }

        bool isBlank(const std::string & line)
        {
            for(char ch : line)
            {
                if(ch != ' ' && ch != '\t' && ch != '\r')
                    return false;
            }
            return true;
        }

        bool redirectCrtHandle(int fd, HANDLE handle, int flags)
        {
            int newFd = _open_osfhandle((intptr_t)handle, flags);
            if(newFd < 0)
                return false;
            bool ok = _dup2(newFd, fd) == 0;
            _close(newFd); // also closes handle; fd keeps its own duplicate
            return ok;
        }
    }

    bool Start()
    {
        HANDLE process = GetCurrentProcess();
        HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
        HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
        if(in == nullptr || in == INVALID_HANDLE_VALUE || out == nullptr || out == INVALID_HANDLE_VALUE)
            return false;
        // Non-inheritable copies: a debuggee never receives the protocol pipes.
        if(!DuplicateHandle(process, in, process, &gIn, 0, FALSE, DUPLICATE_SAME_ACCESS))
            return false;
        if(!DuplicateHandle(process, out, process, &gOut, 0, FALSE, DUPLICATE_SAME_ACCESS))
        {
            CloseHandle(gIn);
            gIn = INVALID_HANDLE_VALUE;
            return false;
        }

        fflush(stdout);
        // Standard output now goes where standard error goes (or nowhere), and
        // standard input reads from NUL, both for the CRT and for child processes.
        HANDLE err = GetStdHandle(STD_ERROR_HANDLE);
        HANDLE sink = INVALID_HANDLE_VALUE;
        if(err == nullptr || err == INVALID_HANDLE_VALUE)
            sink = CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        else
            DuplicateHandle(process, err, process, &sink, 0, FALSE, DUPLICATE_SAME_ACCESS);
        if(sink != INVALID_HANDLE_VALUE)
        {
            SetStdHandle(STD_OUTPUT_HANDLE, sink);
            // The CRT takes ownership of the handle it is given, so give it its own.
            HANDLE crtSink = INVALID_HANDLE_VALUE;
            if(DuplicateHandle(process, sink, process, &crtSink, 0, FALSE, DUPLICATE_SAME_ACCESS))
                redirectCrtHandle(_fileno(stdout), crtSink, _O_WRONLY | _O_BINARY);
        }
        HANDLE nul = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        if(nul != INVALID_HANDLE_VALUE)
        {
            SetStdHandle(STD_INPUT_HANDLE, nul);
            HANDLE crtNul = INVALID_HANDLE_VALUE;
            if(DuplicateHandle(process, nul, process, &crtNul, 0, FALSE, DUPLICATE_SAME_ACCESS))
                redirectCrtHandle(_fileno(stdin), crtNul, _O_RDONLY | _O_BINARY);
        }

        gActive = true;
        return true;
    }

    bool Active()
    {
        return gActive;
    }

    void Ready()
    {
        registerDebugEvents();
        emit("ready", Json::ObjectWriter().str("protocol", ProtocolName).str("arch", ARCH_NAME).num("pid", GetCurrentProcessId()).done());
    }

    void ReadLoop(const Enqueue & enqueue, const std::function<void()> & requestShutdown, const std::atomic<bool> & shutdownRequested)
    {
        std::vector<char> chunk(0x10000);
        std::string line;
        bool discarding = false; // inside a line longer than MaxRequestLine
        bool running = true;
        auto finishLine = [&]()
        {
            if(discarding)
            {
                discarding = false;
                writeLine(Json::ErrorResponse("null", "request_too_large", "a request line is limited to 1048576 bytes"));
            }
            else if(!isBlank(line))
                running = handleLine(line, enqueue);
            line.clear();
        };
        while(running && !shutdownRequested.load())
        {
            DWORD read = 0;
            if(!ReadFile(gIn, chunk.data(), (DWORD)chunk.size(), &read, nullptr) || read == 0)
            {
                // End of input (or a cancelled read): the last unterminated line still counts.
                if(!line.empty() || discarding)
                    finishLine();
                break;
            }
            for(DWORD i = 0; i < read && running; i++)
            {
                char ch = chunk[i];
                if(ch == '\n')
                {
                    finishLine();
                    continue;
                }
                if(discarding)
                    continue;
                if(line.size() >= MaxRequestLine)
                {
                    discarding = true;
                    line.clear();
                    continue;
                }
                line.push_back(ch);
            }
        }
        requestShutdown();
    }

    void OnLog(const char* text)
    {
        if(!text || !*text)
            return;
        {
            std::lock_guard<std::mutex> lock(gCaptureLock);
            if(gCapture)
            {
                gCapture->append(text);
                return;
            }
        }
        emit("log", Json::ObjectWriter().str("text", text).done());
    }

    void OnState(DBGSTATE state)
    {
        const char* name = "unknown";
        switch(state)
        {
        case initialized:
            name = "initialized";
            break;
        case paused:
            name = "paused";
            break;
        case running:
            name = "running";
            break;
        case stopped:
            name = "stopped";
            break;
        }
        emit("state", Json::ObjectWriter().str("state", name).done());
    }

    void OnNotice(const char* kind, const char* text)
    {
        emit("notice", Json::ObjectWriter().str("kind", kind ? kind : "").str("text", text ? text : "").done());
    }

    void Stop(const char* reason)
    {
        emit("shutdown", Json::ObjectWriter().str("reason", reason ? reason : "").done());
        std::lock_guard<std::mutex> lock(gWriteLock);
        gStopped = true;
    }
}
