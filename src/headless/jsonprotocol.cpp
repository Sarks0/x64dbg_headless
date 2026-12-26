#include "jsonprotocol.h"

#include "json.h"
#include "serverun.h"
#include "stringutils.h"
#include "workdir.h"
#include "transport.h"
#include "../dbg/_plugins.h"

#include <atomic>
#include <cctype>
#include <algorithm>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <fcntl.h>
#include <functional>
#include <io.h>
#include <cstdio>
#include <cstring>
#include <memory>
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

        typedef std::shared_ptr<Transport::Connection> ConnectionPtr;

        std::atomic<bool> gActive{ false };
        std::atomic<bool> gStopped{ false };
        // Where events go: stdout with -json; the authenticated client in serve.
        std::mutex gEventLock;
        ConnectionPtr gEvents;
        ConnectionPtr gStdio;

        // serve
        bool gServe = false;
        ServeConfig gConfig;
        std::vector<std::unique_ptr<Transport::Listener>> gListeners;
        std::vector<std::thread> gThreads; // accept and session threads
        std::mutex gThreadLock;
        std::mutex gClientLock;
        ConnectionPtr gClient; // the one authenticated client (or the only client, when no token is set)
        std::atomic<int> gSessions{ 0 };
        std::atomic<int> gPendingAuth{ 0 };
        // Oldest unauthenticated connection first. Guarded by gClientLock.
        // A new connection displaces the oldest once this reaches MaxPendingAuth,
        // so a client that has the token is not stuck behind a full cap.
        std::deque<ConnectionPtr> gPendingOrder;
        std::atomic<bool> gServing{ false };
        std::atomic<bool> gClosing{ false };
        std::mutex gWaitLock;
        std::condition_variable gWaitCv;
        int gActiveWaits = 0;
        ServeRun::Manager gRuns;
        Serve::ReferenceTable gReferences;

        void (*gNoticeSink)(const char* kind, const char* text) = nullptr;

        const uint64_t MaxFileChunk = 768 * 1024;
        const uint64_t MaxPutFileSize = 1024ull * 1024 * 1024;
        const int MaxHelloFailures = 3;
        const uint64_t AuthWindowMs = 10000;
        const int MaxPendingAuth = 8;

        // Log text produced while a cmd request runs is returned in its response.
        // Everything else is a log event.
        std::mutex gCaptureLock;
        std::string* gCapture = nullptr;

        void writeLine(const ConnectionPtr & connection, const std::string & json)
        {
            if(!gActive || !connection || gStopped.load())
                return;
            std::string line = json;
            line.push_back('\n');
            connection->writeAtomic(line.data(), line.size()); // a failed write closes it
        }

        // The shutdown event is the last line on its connection: once this
        // write returns (even if it fails), every later write is dropped.
        void writeLineFinal(const ConnectionPtr & connection, const std::string & json)
        {
            if(!gActive || !connection)
                return;
            std::string line = json;
            line.push_back('\n');
            connection->writeAtomicFinal(line.data(), line.size());
        }

        ConnectionPtr eventConnection()
        {
            std::lock_guard<std::mutex> lock(gEventLock);
            return gEvents;
        }

        void emit(const char* name, const std::string & members = "{}")
        {
            writeLine(eventConnection(), Json::Event(name, members));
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

        void respond(const ConnectionPtr & connection, const std::string & idJson, const Reply & reply)
        {
            if(reply.ok)
                writeLine(connection, Json::Response(idJson, reply.result));
            else
                writeLine(connection, Json::ErrorResponse(idJson, reply.code, reply.message, reply.extra));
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

        // Disassemble `count` instructions at `address` (an expression) or at
        // the current instruction pointer. Uses the debugger's own disassembler
        // and memory, so it works wherever the debuggee is mapped.
        Reply doDisassemble(const Json::Request & request)
        {
            if(!DbgIsDebugging())
                return failure("not_debugging", "no session is open");
            duint address = 0;
            if(request.params.get("address"))
            {
                std::string error;
                if(!addressParam(request, "address", address, error))
                    return failure("invalid_params", error);
            }
            else
                address = DbgValFromString("cip");
            uint64_t count = 0;
            if(!integerParam(request, "count", 10, 256, count) || count == 0)
                return failure("invalid_params", "params.count must be an integer from 1 to 256");
            Json::ArrayWriter instructions;
            for(uint64_t i = 0; i < count; i++)
            {
                BASIC_INSTRUCTION_INFO info;
                memset(&info, 0, sizeof(info));
                DbgDisasmFastAt(address, &info);
                if(info.size <= 0 || info.instruction[0] == 0)
                    break;
                instructions.raw(Json::ObjectWriter()
                                 .hex("address", address)
                                 .num("size", info.size)
                                 .str("text", info.instruction)
                                 .boolean("call", info.call)
                                 .boolean("branch", info.branch)
                                 .done());
                if(address > ~(duint)0 - (duint)info.size)
                    break;
                address += (duint)info.size;
            }
            return success(Json::ObjectWriter().raw("instructions", instructions.done()).done());
        }

        Reply doPing(const Json::Request &)
        {
            return success(Json::ObjectWriter().str("protocol", ProtocolName).str("arch", ARCH_NAME).done());
        }

        // wait blocks only its own thread, so the GUI thread keeps serving the
        // debug loop and later requests.
        void waitThread(ConnectionPtr connection, std::string idJson, uint64_t timeoutMs)
        {
            ULONGLONG deadline = GetTickCount64() + timeoutMs;
            while(true)
            {
                const char* state = sessionState();
                if(strcmp(state, "running") != 0)
                {
                    respond(connection, idJson, success(Json::ObjectWriter().str("state", state).done()));
                    return;
                }
                if(gClosing.load())
                {
                    respond(connection, idJson, failure("timeout", "the server is shutting down", "\"state\":\"running\""));
                    return;
                }
                if(GetTickCount64() >= deadline)
                {
                    respond(connection, idJson, failure("timeout", "the debuggee is still running", "\"state\":\"running\""));
                    return;
                }
                Sleep(10);
            }
        }

        void waitEntry(ConnectionPtr connection, std::string idJson, uint64_t timeoutMs)
        {
            struct Done
            {
                ~Done()
                {
                    {
                        std::lock_guard<std::mutex> lock(gWaitLock);
                        gActiveWaits--;
                    }
                    gWaitCv.notify_all();
                }
            } done;
            (void)done;
            waitThread(std::move(connection), std::move(idJson), timeoutMs);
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

        bool boolParam(const Json::Request & request, const char* key, bool defaultValue, bool & out)
        {
            auto value = request.params.get(key);
            if(!value)
            {
                out = defaultValue;
                return true;
            }
            if(value->type != Json::Value::Bool)
                return false;
            out = value->boolean;
            return true;
        }

        // Absent: 0 (the default). Present: an integer from min to max.
        bool rangeParam(const Json::Request & request, const char* key, uint64_t min, uint64_t max, uint64_t & out, std::string & error)
        {
            auto value = request.params.get(key);
            out = 0;
            if(!value)
                return true;
            if(!Json::ToUint64(*value, out) || out < min || out > max)
            {
                error = std::string("params.") + key + " must be an integer from " + std::to_string(min) + " to " + std::to_string(max);
                return false;
            }
            return true;
        }

        bool workPath(const std::string & relative, bool allowRoot, std::wstring & out, std::string & code, std::string & error)
        {
            if(gConfig.workDir.empty())
            {
                code = "no_workdir";
                error = "file and run methods need serve --workdir";
                return false;
            }
            if(relative.empty() && allowRoot)
            {
                out = gConfig.workDir;
                return true;
            }
            std::string normalized;
            if(!Serve::SafeRelativePath(relative, normalized, error))
            {
                code = "invalid_params";
                return false;
            }
            out = gConfig.workDir + L"\\" + Utf8ToUtf16(normalized);
            return true;
        }

        bool isAbsoluteWindowsPath(const std::string & path)
        {
            if(path.size() >= 3 && isalpha((unsigned char)path[0]) && path[1] == ':' && (path[2] == '\\' || path[2] == '/'))
                return true;
            return path.size() >= 2 && (path[0] == '\\' || path[0] == '/') && (path[1] == '\\' || path[1] == '/');
        }

        Reply workFailure(Serve::WorkStatus status, const std::string & error)
        {
            if(status == Serve::WorkStatus::Link)
                return failure("invalid_params", error);
            if(status == Serve::WorkStatus::NotFound)
                return failure("not_found", error);
            return failure("io_error", error);
        }

        // The relative path is checked as a string, then opened from the work
        // directory handle. A junction or symlink is refused instead of followed.
        bool openWork(const std::string & relative, bool allowRoot, Serve::WorkTarget target, HANDLE & handle, std::string & code, std::string & error)
        {
            handle = nullptr;
            if(gConfig.workDir.empty())
            {
                code = "no_workdir";
                error = "file and run methods need serve --workdir";
                return false;
            }
            std::wstring normalized;
            if(!(relative.empty() && allowRoot))
            {
                std::string narrow;
                if(!Serve::SafeRelativePath(relative, narrow, error))
                {
                    code = "invalid_params";
                    return false;
                }
                normalized = Utf8ToUtf16(narrow);
            }
            Serve::WorkStatus status = Serve::OpenInWorkDir(gConfig.workDir, normalized, target, handle, error);
            if(status == Serve::WorkStatus::Ok)
                return true;
            code = status == Serve::WorkStatus::Link ? "invalid_params" : status == Serve::WorkStatus::NotFound ? "not_found" : "io_error";
            return false;
        }

        Reply doPutFile(const Json::Request & request)
        {
            std::string relative;
            if(!stringParam(request, "path", relative))
                return failure("invalid_params", "params.path must be a non-empty string");
            auto data = request.params.get("data");
            if(!data || !data->isString())
                return failure("invalid_params", "params.data must be a base64 string");
            uint64_t offset = 0;
            if(!integerParam(request, "offset", 0, MaxPutFileSize, offset))
                return failure("invalid_params", "params.offset must be an integer from 0 to 1073741824");
            std::string bytes;
            if(!Serve::Base64Decode(data->text, bytes))
                return failure("invalid_params", "params.data is not valid base64");
            if(offset + bytes.size() > MaxPutFileSize)
                return failure("too_large", "a file is limited to 1073741824 bytes");
            std::string code;
            std::string error;
            HANDLE file = nullptr;
            if(!openWork(relative, false, offset == 0 ? Serve::WorkTarget::WriteNew : Serve::WorkTarget::WriteExisting, file, code, error))
                return failure(code.c_str(), error);
            LARGE_INTEGER size = {};
            GetFileSizeEx(file, &size);
            if((uint64_t)size.QuadPart != offset)
            {
                CloseHandle(file);
                return failure("invalid_params", "params.offset must be 0 (create) or the file's current size " + std::to_string(size.QuadPart) + " (append)",
                               "\"size\":" + std::to_string(size.QuadPart));
            }
            LARGE_INTEGER end = {};
            SetFilePointerEx(file, end, nullptr, FILE_END);
            DWORD written = 0;
            bool ok = bytes.empty() || (WriteFile(file, bytes.data(), (DWORD)bytes.size(), &written, nullptr) && written == bytes.size());
            CloseHandle(file);
            if(!ok)
                return failure("io_error", "could not write the file");
            return success(Json::ObjectWriter().str("path", relative).num("size", (int64_t)(offset + bytes.size())).done());
        }

        Reply doGetFile(const Json::Request & request)
        {
            std::string relative;
            if(!stringParam(request, "path", relative))
                return failure("invalid_params", "params.path must be a non-empty string");
            uint64_t offset = 0;
            uint64_t want = 0;
            if(!integerParam(request, "offset", 0, UINT64_MAX >> 1, offset))
                return failure("invalid_params", "params.offset must be a non-negative integer");
            if(!integerParam(request, "size", MaxFileChunk, MaxFileChunk, want) || want == 0)
                return failure("invalid_params", "params.size must be an integer from 1 to 786432");
            std::string code;
            std::string error;
            HANDLE file = nullptr;
            if(!openWork(relative, false, Serve::WorkTarget::ReadFile, file, code, error))
                return failure(code.c_str(), error);
            LARGE_INTEGER size = {};
            GetFileSizeEx(file, &size);
            std::string bytes;
            if(offset < (uint64_t)size.QuadPart)
            {
                uint64_t left = (uint64_t)size.QuadPart - offset;
                bytes.resize((size_t)(left < want ? left : want));
                LARGE_INTEGER position;
                position.QuadPart = (LONGLONG)offset;
                DWORD read = 0;
                if(!SetFilePointerEx(file, position, nullptr, FILE_BEGIN) || !ReadFile(file, &bytes[0], (DWORD)bytes.size(), &read, nullptr))
                {
                    CloseHandle(file);
                    return failure("io_error", "could not read the file");
                }
                bytes.resize(read);
            }
            CloseHandle(file);
            return success(Json::ObjectWriter()
                           .str("path", relative)
                           .num("offset", (int64_t)offset)
                           .num("size", (int64_t)size.QuadPart)
                           .boolean("eof", offset + bytes.size() >= (uint64_t)size.QuadPart)
                           .str("data", Serve::Base64Encode(bytes))
                           .done());
        }

        Reply doListFiles(const Json::Request & request)
        {
            std::string relative;
            auto value = request.params.get("path");
            if(value)
            {
                if(!value->isString())
                    return failure("invalid_params", "params.path must be a string");
                relative = value->text;
            }
            std::string code;
            std::string error;
            HANDLE directory = nullptr;
            if(!openWork(relative, true, Serve::WorkTarget::OpenDirectory, directory, code, error))
                return failure(code.c_str(), error);
            std::vector<Serve::WorkEntry> listed;
            bool truncated = false;
            Serve::WorkStatus listedStatus = Serve::ListWorkDirectory(directory, 10000, listed, truncated, error);
            CloseHandle(directory);
            if(listedStatus != Serve::WorkStatus::Ok)
                return workFailure(listedStatus, error);
            Json::ArrayWriter entries;
            for(const auto & item : listed)
            {
                // A link is not a file in this directory. Listing it as a directory
                // would invite a follow that the next call refuses.
                if(item.reparse)
                    continue;
                Json::ObjectWriter entry;
                entry.str("name", Utf16ToUtf8(item.name)).str("type", item.directory ? "dir" : "file");
                if(!item.directory)
                    entry.num("size", (int64_t)item.size);
                entries.raw(entry.done());
            }
            return success(Json::ObjectWriter().str("path", relative).raw("entries", entries.done()).boolean("truncated", truncated).done());
        }

        Reply doReferences(const Json::Request & request)
        {
            uint64_t offset = 0;
            uint64_t limit = 0;
            if(!integerParam(request, "offset", 0, 10000000, offset))
                return failure("invalid_params", "params.offset must be an integer from 0 to 10000000");
            if(!integerParam(request, "limit", 1000, 10000, limit) || limit == 0)
                return failure("invalid_params", "params.limit must be an integer from 1 to 10000");
            auto snapshot = gReferences.snapshot((size_t)offset, (size_t)limit);
            Json::ArrayWriter columns;
            for(const auto & column : snapshot.columns)
                columns.str(column);
            Json::ArrayWriter rows;
            for(const auto & row : snapshot.rows)
            {
                Json::ArrayWriter cells;
                for(const auto & cell : row)
                    cells.str(cell);
                rows.raw(cells.done());
            }
            return success(Json::ObjectWriter()
                           .str("name", snapshot.name)
                           .raw("columns", columns.done())
                           .num("total", (int64_t)snapshot.totalRows)
                           .num("offset", (int64_t)offset)
                           .raw("rows", rows.done())
                           .done());
        }

        bool parseRunRequest(const Json::Request & request, Serve::RunRequest & run, std::wstring & sample, std::string & code, std::string & error)
        {
            code = "invalid_params";
            if(!stringParam(request, "file", run.file))
            {
                error = "params.file must be a non-empty string";
                return false;
            }
            if(auto args = request.params.get("args"))
            {
                if(!args->isString())
                {
                    error = "params.args must be a string";
                    return false;
                }
                run.arguments = args->text;
            }
            if(!rangeParam(request, "timeout", 1, 604800, run.timeoutSeconds, error) ||
                    !rangeParam(request, "dump_limit", 1, 65536, run.dumpLimitMiB, error) ||
                    !rangeParam(request, "trace_max_hits", 1, 1000000, run.traceMaxHits, error) ||
                    !rangeParam(request, "watchdog", 10, 86400, run.watchdogSeconds, error))
                return false;
            if(!boolParam(request, "hide", false, run.hide) || !boolParam(request, "dump", false, run.dump) || !boolParam(request, "analysis", false, run.analysis))
            {
                error = "params.hide, params.dump and params.analysis must be true or false";
                return false;
            }
            if(auto trace = request.params.get("trace_api"))
            {
                std::vector<const Json::Value*> items;
                if(trace->isString())
                    items.push_back(trace);
                else if(trace->type == Json::Value::Array)
                {
                    for(const auto & item : trace->items)
                        items.push_back(&item);
                }
                for(auto item : items)
                {
                    if(!item->isString() || item->text.empty() || item->text.find_first_of("\r\n") != std::string::npos)
                    {
                        error = "params.trace_api must be a string or an array of non-empty strings";
                        return false;
                    }
                    run.traceApi.push_back(item->text);
                }
                if(items.empty() && !trace->isString())
                {
                    error = "params.trace_api must be a string or an array of non-empty strings";
                    return false;
                }
            }
            if(gConfig.workDir.empty())
            {
                code = "no_workdir";
                error = "run needs serve --workdir";
                return false;
            }
            if(isAbsoluteWindowsPath(run.file))
            {
                sample = Utf8ToUtf16(run.file);
                DWORD attributes = GetFileAttributesW(sample.c_str());
                if(attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY))
                {
                    code = "not_found";
                    error = "params.file is not an existing file";
                    return false;
                }
                return true;
            }
            HANDLE file = nullptr;
            if(!openWork(run.file, false, Serve::WorkTarget::ReadFile, file, code, error))
                return false;
            CloseHandle(file);
            if(!workPath(run.file, false, sample, code, error))
                return false;
            return true;
        }

        std::string runResultJson(const ServeRun::Result & result)
        {
            return Json::ObjectWriter()
                   .str("run_id", result.runId)
                   .str("run_dir", result.runDir)
                   .num("exit_code", (int64_t)result.exitCode)
                   .boolean("cancelled", result.cancelled)
                   .boolean("server_timeout", result.serverTimeout)
                   .raw("report", result.reportJson)
                   .raw("files", result.filesJson)
                   .str("console_tail", result.consoleTail)
                   .done();
        }

        struct Session
        {
            ConnectionPtr connection;
            bool needAuth = false;
            bool authenticated = false;
            bool holdsSlot = false;
            int helloFailures = 0;
            uint64_t authDeadline = 0;
            std::shared_ptr<std::atomic<bool>> shutdownDone;
            std::function<void()> requestShutdown;
        };

        enum LineResult
        {
            KeepReading,
            EndConnection,
            EndServer
        };

        void makeEventTarget(const ConnectionPtr & connection)
        {
            std::lock_guard<std::mutex> lock(gEventLock);
            gEvents = connection;
        }

        // Caller holds gClientLock. A connection is pending only until hello
        // succeeds or this removes it.
        void erasePending(const ConnectionPtr & connection)
        {
            auto found = std::find(gPendingOrder.begin(), gPendingOrder.end(), connection);
            if(found == gPendingOrder.end())
                return;
            gPendingOrder.erase(found);
            gPendingAuth--;
        }

        LineResult handleHello(Session & session, const Json::Request & request)
        {
            if(!session.needAuth)
            {
                respond(session.connection, request.idJson, success(Json::ObjectWriter().str("auth", "none").done()));
                return KeepReading;
            }
            std::string token;
            auto value = request.params.get("token");
            if(value && value->isString())
                token = value->text;
            if(!Serve::TokenEquals(gConfig.token, token))
            {
                session.helloFailures++;
                respond(session.connection, request.idJson, failure("unauthorized", "wrong token"));
                return session.helloFailures >= MaxHelloFailures ? EndConnection : KeepReading;
            }
            bool busy = false;
            {
                std::lock_guard<std::mutex> lock(gClientLock);
                if(gClient && gClient != session.connection)
                    busy = true;
                else
                {
                    erasePending(session.connection);
                    gClient = session.connection;
                    session.holdsSlot = true;
                }
            }
            if(busy)
            {
                respond(session.connection, request.idJson, failure("busy", "another client is connected; one client at a time"));
                return EndConnection;
            }
            session.authenticated = true;
            session.connection->setReadTimeoutMs(0);
            makeEventTarget(session.connection);
            respond(session.connection, request.idJson, success(Json::ObjectWriter().str("auth", "token").done()));
            return KeepReading;
        }

        LineResult handleLine(Session & session, const std::string & line, const Enqueue & enqueue)
        {
            const ConnectionPtr connection = session.connection;
            Json::Request request;
            std::string code;
            std::string message;
            if(!Json::ParseRequest(line, request, code, message))
            {
                writeLine(connection, Json::ErrorResponse(request.idJson, code, message));
                return KeepReading;
            }

            const auto & method = request.method;
            if(method == "hello")
                return handleHello(session, request);
            if(method == "ping" && session.needAuth && !session.authenticated)
            {
                respond(connection, request.idJson, doPing(request));
                return KeepReading;
            }
            if(session.needAuth && !session.authenticated && method != "ping")
            {
                respond(connection, request.idJson, failure("unauthorized", "send hello with the token first"));
                return KeepReading;
            }
            if(method == "shutdown")
            {
                // Answer every earlier wait first, then answer shutdown and emit
                // the final event. The connection's final-write gate guarantees
                // no late wait/run callback can write after that event.
                auto done = std::make_shared<std::atomic<bool>>(false);
                session.shutdownDone = done;
                auto shutdown = session.requestShutdown;
                enqueue([connection, request, shutdown, done]()
                {
                    gClosing.store(true);
                    {
                        std::unique_lock<std::mutex> lock(gWaitLock);
                        gWaitCv.wait(lock, []()
                        {
                            return gActiveWaits == 0;
                        });
                    }
                    respond(connection, request.idJson, success("{}"));
                    writeLineFinal(connection, Json::Event("shutdown", Json::ObjectWriter().str("reason", "exit").done()));
                    {
                        std::lock_guard<std::mutex> lock(gEventLock);
                        if(gEvents == connection)
                            gEvents = nullptr;
                    }
                    if(shutdown)
                        shutdown();
                    done->store(true);
                });
                return EndServer;
            }
            if(method == "wait")
            {
                uint64_t timeoutMs = 0;
                if(!integerParam(request, "timeout_ms", DefaultWaitMs, MaxWaitMs, timeoutMs))
                {
                    respond(connection, request.idJson, failure("invalid_params", "params.timeout_ms must be an integer from 0 to 86400000"));
                    return KeepReading;
                }
                // Start waiting only after earlier requests (such as "run") ran.
                enqueue([connection, request, timeoutMs]()
                {
                    {
                        std::lock_guard<std::mutex> lock(gWaitLock);
                        gActiveWaits++;
                    }
                    try
                    {
                        std::thread(waitEntry, connection, request.idJson, timeoutMs).detach();
                    }
                    catch(...)
                    {
                        {
                            std::lock_guard<std::mutex> lock(gWaitLock);
                            gActiveWaits--;
                        }
                        gWaitCv.notify_all();
                        throw;
                    }
                });
                return KeepReading;
            }
            if(method == "run")
            {
                Serve::RunRequest run;
                std::wstring sample;
                if(!parseRunRequest(request, run, sample, code, message))
                {
                    respond(connection, request.idJson, failure(code.c_str(), message));
                    return KeepReading;
                }
                std::string runId;
                unsigned long pid = 0;
                std::string idJson = request.idJson;
                auto onFinished = [connection, idJson](const ServeRun::Result & result)
                {
                    emit("run_finished", Json::ObjectWriter().str("run_id", result.runId).num("exit_code", (int64_t)result.exitCode).boolean("cancelled", result.cancelled).done());
                    respond(connection, idJson, success(runResultJson(result)));
                };
                auto onStarted = [](const std::string & startedId, unsigned long startedPid)
                {
                    emit("run_started", Json::ObjectWriter().str("run_id", startedId).str("run_dir", "runs/" + startedId).num("pid", (int64_t)startedPid).done());
                };
                if(!gRuns.start(run, sample, gConfig.workDir, onFinished, onStarted, runId, pid, code, message))
                {
                    respond(connection, request.idJson, failure(code.c_str(), message));
                    return KeepReading;
                }
                return KeepReading;
            }
            if(method == "run_cancel")
            {
                respond(connection, request.idJson, success(Json::ObjectWriter().boolean("cancelled", gRuns.cancel()).done()));
                return KeepReading;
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
            else if(method == "disassemble")
                handler = doDisassemble;
            else if(method == "ping")
                handler = doPing;
            else if(method == "references")
                handler = doReferences;
            else if(method == "put_file")
                handler = doPutFile;
            else if(method == "get_file")
                handler = doGetFile;
            else if(method == "list_files")
                handler = doListFiles;
            if(!handler)
            {
                respond(connection, request.idJson, failure("unknown_method", "unknown method: " + method));
                return KeepReading;
            }
            enqueue([connection, request, handler]()
            {
                respond(connection, request.idJson, handler(request));
            });
            return KeepReading;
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

        // Read and dispatch lines until end of input, a request that ends the
        // connection or the server, or stop() returning true.
        LineResult readLines(Session & session, const Enqueue & enqueue, const std::function<bool()> & stop)
        {
            std::vector<char> chunk(0x10000);
            std::string line;
            bool discarding = false; // inside a line longer than MaxRequestLine
            LineResult result = KeepReading;
            auto finishLine = [&]()
            {
                if(discarding)
                {
                    discarding = false;
                    writeLine(session.connection, Json::ErrorResponse("null", "request_too_large", "a request line is limited to 1048576 bytes"));
                }
                else if(!isBlank(line))
                    result = handleLine(session, line, enqueue);
                line.clear();
            };
            while(result == KeepReading && !stop())
            {
                if(session.needAuth && !session.authenticated)
                {
                    uint64_t now = GetTickCount64();
                    if(now >= session.authDeadline)
                        return EndConnection;
                    session.connection->setReadTimeoutMs((unsigned)(session.authDeadline - now));
                }
                size_t read = 0;
                if(!session.connection->read(chunk.data(), chunk.size(), read))
                {
                    // End of input (or a cancelled read): the last unterminated line still counts.
                    if(!line.empty() || discarding)
                        finishLine();
                    return result == EndServer ? EndServer : EndConnection;
                }
                for(size_t i = 0; i < read && result == KeepReading; i++)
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
            return result == KeepReading ? EndConnection : result;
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

        std::string readyEvent(bool serve, bool needAuth)
        {
            Json::ObjectWriter w;
            w.str("protocol", ProtocolName).str("arch", ARCH_NAME).num("pid", GetCurrentProcessId());
            if(serve)
                w.str("auth", needAuth ? "token" : "none").boolean("serve", true).boolean("workdir", !gConfig.workDir.empty());
            return Json::Event("ready", w.done());
        }

        void sessionThread(ConnectionPtr connection, Enqueue enqueue, std::function<void()> requestShutdown)
        {
            Session session;
            session.connection = connection;
            session.requestShutdown = requestShutdown;
            session.needAuth = !gConfig.token.empty();
            session.authDeadline = GetTickCount64() + AuthWindowMs;
            session.holdsSlot = !session.needAuth;
            if(!session.needAuth)
                makeEventTarget(connection);
            writeLine(connection, readyEvent(true, session.needAuth));
            OnNotice("client", ("connected: " + connection->peer()).c_str());
            LineResult result = readLines(session, enqueue, []()
            {
                return !gServing.load();
            });
            if(result == EndServer && session.shutdownDone)
            {
                for(int i = 0; i < 3000 && !session.shutdownDone->load(); i++)
                    Sleep(10);
            }
            {
                std::lock_guard<std::mutex> lock(gEventLock);
                if(gEvents == connection)
                    gEvents = nullptr;
            }
            {
                std::lock_guard<std::mutex> lock(gClientLock);
                if(gClient == connection)
                    gClient = nullptr;
                erasePending(connection);
            }
            connection->close();
            OnNotice("client", ("disconnected: " + connection->peer()).c_str());
            if(result == EndServer)
                requestShutdown();
            gSessions--;
        }

        void acceptThread(Transport::Listener* listener, Enqueue enqueue, std::function<void()> requestShutdown)
        {
            while(gServing)
            {
                std::string error;
                auto connection = listener->accept(error);
                if(!error.empty() && gServing)
                    OnNotice("error", (listener->describe() + ": " + error).c_str());
                if(!connection)
                {
                    if(gServing)
                        OnNotice("error", (listener->describe() + ": stopped accepting clients").c_str());
                    return;
                }
                bool requireAuth = !gConfig.token.empty();
                ConnectionPtr displaced;
                ConnectionPtr rejected;
                const char* rejectCode = nullptr;
                {
                    std::lock_guard<std::mutex> lock(gClientLock);
                    if(gClient || !gServing)
                    {
                        rejected = connection;
                        rejectCode = gClient ? "busy" : "unavailable";
                    }
                    else
                    {
                        if(requireAuth && (int)gPendingOrder.size() >= MaxPendingAuth)
                        {
                            displaced = gPendingOrder.front();
                            erasePending(displaced);
                        }
                        if(!requireAuth)
                            gClient = connection;
                        else
                        {
                            gPendingOrder.push_back(connection);
                            gPendingAuth++;
                        }
                        gSessions++;
                    }
                }
                if(rejected)
                {
                    const char* message = strcmp(rejectCode, "busy") == 0
                                          ? "another client is connected; one client at a time"
                                          : "the server is stopping";
                    writeLine(rejected, Json::ErrorResponse("null", rejectCode, message));
                    rejected->close();
                    continue;
                }
                if(displaced)
                {
                    writeLine(displaced, Json::ErrorResponse("null", "displaced", "a newer connection took this unauthenticated slot"));
                    displaced->close();
                }
                std::thread(sessionThread, connection, enqueue, requestShutdown).detach();
            }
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
        HANDLE protocolIn = INVALID_HANDLE_VALUE;
        HANDLE protocolOut = INVALID_HANDLE_VALUE;
        if(!DuplicateHandle(process, in, process, &protocolIn, 0, FALSE, DUPLICATE_SAME_ACCESS))
            return false;
        if(!DuplicateHandle(process, out, process, &protocolOut, 0, FALSE, DUPLICATE_SAME_ACCESS))
        {
            CloseHandle(protocolIn);
            return false;
        }
        gStdio = Transport::FromHandles(protocolIn, protocolOut, "stdio");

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

        gClosing.store(false);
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
        makeEventTarget(gStdio);
        writeLine(gStdio, readyEvent(false, false));
    }

    void ReadLoop(const Enqueue & enqueue, const std::function<void()> & requestShutdown, const std::atomic<bool> & shutdownRequested)
    {
        Session session;
        session.connection = gStdio;
        session.requestShutdown = requestShutdown;
        readLines(session, enqueue, [&shutdownRequested]()
        {
            return shutdownRequested.load();
        });
        requestShutdown();
    }

    bool OpenListeners(const ServeConfig & config, std::string & error)
    {
        gConfig = config;
        gServe = true;
        gActive = true;
        bool sockets = false;
        for(const auto & endpoint : config.listen)
        {
            if(endpoint.kind == Serve::Endpoint::Tcp && !sockets)
            {
                if(!Transport::StartSockets(error))
                    return false;
                sockets = true;
            }
            auto listener = Transport::Listen(endpoint, error);
            if(!listener)
                return false;
            gListeners.push_back(std::move(listener));
        }
        return true;
    }

    void StartServing(const Enqueue & enqueue, const std::function<void()> & requestShutdown)
    {
        registerDebugEvents();
        gClosing.store(false);
        gServing = true;
        std::lock_guard<std::mutex> lock(gThreadLock);
        for(auto & listener : gListeners)
            gThreads.emplace_back(acceptThread, listener.get(), enqueue, requestShutdown);
    }

    void StopServing()
    {
        if(!gServe)
            return;
        gServing = false;
        for(auto & listener : gListeners)
            listener->close();
        {
            std::lock_guard<std::mutex> lock(gClientLock);
            if(gClient)
                gClient->close();
            for(auto & pending : gPendingOrder)
                pending->close();
            gPendingOrder.clear();
            gPendingAuth = 0;
        }
        gRuns.shutdown();
        {
            std::lock_guard<std::mutex> lock(gThreadLock);
            for(auto & thread : gThreads)
            {
                if(thread.joinable())
                    thread.join();
            }
            gThreads.clear();
        }
        // Session threads end once their reads fail; give them a moment.
        for(int i = 0; i < 500 && gSessions.load() > 0; i++)
            Sleep(10);
    }

    Serve::ReferenceTable & References()
    {
        return gReferences;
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

    void SetNoticeSink(void (*sink)(const char* kind, const char* text))
    {
        gNoticeSink = sink;
    }

    void OnNotice(const char* kind, const char* text)
    {
        if(gNoticeSink)
            gNoticeSink(kind ? kind : "", text ? text : "");
        emit("notice", Json::ObjectWriter().str("kind", kind ? kind : "").str("text", text ? text : "").done());
    }

    void Stop(const char* reason)
    {
        gClosing.store(true);
        auto target = eventConnection();
        if(target)
        {
            writeLineFinal(target, Json::Event("shutdown", Json::ObjectWriter().str("reason", reason ? reason : "").done()));
        }
        {
            std::lock_guard<std::mutex> lock(gEventLock);
            gEvents = nullptr;
        }
        gStopped.store(true);
    }
}
