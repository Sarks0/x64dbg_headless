#include "../bridge/bridgemain.h"
#include "../bridge/startupargs.h"
#include "../dbg/_plugins.h"
#include "../dbg/concurrentqueue/blockingconcurrentqueue.h"

#include <atomic>
#include <cstdio>
#include <functional>
#include <initializer_list>
#include <iostream>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "stringutils.h"
#include "jsonprotocol.h"
#include "servecore.h"

#include <share.h>

#define Cmd(x) DbgCmdExecDirect(x)
#define Eval(x) DbgValFromString(x)
#define dprintf(x, ...) _plugin_logprintf("[" PLUGIN_NAME "] " x, __VA_ARGS__)
#define dputs(x) _plugin_logprintf("[" PLUGIN_NAME "] %s\n", x)

static std::vector<SCRIPTTYPEINFO> scriptInfo;
static int curScriptId = 0;
static bool dbgStopped = false;
static DWORD dwGuiThreadId = 0;
static bool jsonMode = false; // -json: JSON-lines protocol instead of text
static bool serveMode = false; // serve: protocol over TCP or pipes, plugins loaded
static HANDLE serveStopEvent = nullptr;
static std::mutex serveLogMutex;
static FILE* serveLogFile = nullptr;
static Serve::MenuIds menuIds;
static moodycamel::BlockingConcurrentQueue<std::function<bool()>> queue;
static constexpr DWORD NoShutdownCtrlType = MAXDWORD;
static std::atomic<bool> shutdownRequested{ false };
static std::atomic<bool> consoleCloseRequested{ false };
static std::atomic<DWORD> shutdownCtrlType{ NoShutdownCtrlType };
static std::atomic<HANDLE> commandThreadHandle{ nullptr };
static std::mutex redirectLogMutex;
static FILE* redirectLogFile = nullptr;

static void stopRedirectLog()
{
    std::lock_guard<std::mutex> lock(redirectLogMutex);
    if(redirectLogFile)
    {
        fclose(redirectLogFile);
        redirectLogFile = nullptr;
    }
}

static void startRedirectLog(const char* filename)
{
    stopRedirectLog();
    if(filename == nullptr || *filename == '\0')
        return;

    FILE* file = nullptr;
    if(_wfopen_s(&file, Utf8ToUtf16(filename).c_str(), L"ab") != 0 || file == nullptr)
    {
        printf("[headless] failed to redirect log to %s\n", filename);
        return;
    }

    std::lock_guard<std::mutex> lock(redirectLogMutex);
    redirectLogFile = file;
}

static void appendRedirectedLog(const char* text)
{
    if(text == nullptr || *text == '\0')
        return;

    std::lock_guard<std::mutex> lock(redirectLogMutex);
    if(redirectLogFile == nullptr)
        return;

    fwrite(text, 1, strlen(text), redirectLogFile);
    fflush(redirectLogFile);
}

static void serveLog(const char* text)
{
    if(text == nullptr || *text == '\0')
        return;
    std::lock_guard<std::mutex> lock(serveLogMutex);
    if(serveLogFile == nullptr)
        return;
    fwrite(text, 1, strlen(text), serveLogFile);
    fflush(serveLogFile);
}

static void serveNotice(const char* kind, const char* text)
{
    std::string line = std::string("[") + kind + "] " + text + "\n";
    printf("%s", line.c_str());
    serveLog(line.c_str());
}

static void requestShutdown()
{
    if(shutdownRequested.exchange(true))
        return;
    queue.enqueue([]()
    {
        return false;
    });
}

static const char* shutdownCtrlTypeToString(DWORD ctrlType)
{
    switch(ctrlType)
    {
    case CTRL_C_EVENT:
        return "Ctrl+C";
    case CTRL_BREAK_EVENT:
        return "Ctrl+Break";
    case CTRL_CLOSE_EVENT:
        return "console close";
    case CTRL_LOGOFF_EVENT:
        return "logoff";
    case CTRL_SHUTDOWN_EVENT:
        return "system shutdown";
    default:
        return nullptr;
    }
}

static BOOL WINAPI consoleCtrlHandler(DWORD ctrlType)
{
    switch(ctrlType)
    {
    case CTRL_C_EVENT:
    case CTRL_BREAK_EVENT:
    case CTRL_CLOSE_EVENT:
    case CTRL_LOGOFF_EVENT:
    case CTRL_SHUTDOWN_EVENT:
        shutdownCtrlType = ctrlType;
        consoleCloseRequested = true;
        requestShutdown();
        if(auto handle = commandThreadHandle.load())
            CancelSynchronousIo(handle);
        return TRUE;
    default:
        return FALSE;
    }
}

struct GuiState
{
    duint disasm = 0;
    duint cip = 0;
    duint dump = 0;
    duint stack = 0;
    duint csp = 0;
    duint graph = 0;
    duint memmap = 0;
    duint symmod = 0;
    std::string globalNotes;
    std::string debuggeeNotes;
} guistate;

extern "C" __declspec(dllexport) int _gui_guiinit(int argc, char* argv[])
{
    // Disable buffering for stdout and stderr to ensure immediate output
    setvbuf(stdout, nullptr, _IONBF, 0);
    setvbuf(stderr, nullptr, _IONBF, 0);

    if(jsonMode && !JsonProtocol::Start())
    {
        puts("[headless] -json: could not take over stdin and stdout");
        return 1;
    }

    shutdownRequested = false;
    consoleCloseRequested = false;
    shutdownCtrlType = NoShutdownCtrlType;
    commandThreadHandle = nullptr;

    // Init debugger
    const char* errormsg = DbgInitBlocking();
    if(errormsg)
    {
        if(jsonMode)
        {
            JsonProtocol::OnNotice("fatal", errormsg);
            JsonProtocol::Stop("init_failed");
        }
        else
        {
            puts(errormsg);
            serveLog(errormsg);
        }
        return 1;
    }
    SetConsoleCtrlHandler(consoleCtrlHandler, TRUE);

    auto enqueueJob = [](std::function<void()> job)
    {
        queue.enqueue([job]()
        {
            job();
            return true;
        });
    };
    if(jsonMode)
        JsonProtocol::Ready();
    else if(serveMode)
    {
        JsonProtocol::StartServing(enqueueJob, requestShutdown);
        serveNotice("serve", "ready; stop with \"headless serve --stop\" (and the same --name)");
    }
    else
        puts("[headless] entering command loop...");
    std::thread commandThread([enqueueJob]()
    {
        if(jsonMode)
        {
            JsonProtocol::ReadLoop(enqueueJob, requestShutdown, shutdownRequested);
            return;
        }
        if(serveMode)
        {
            // Clients are served on the protocol's own threads; this thread
            // waits for a stop request.
            while(!shutdownRequested.load())
            {
                if(WaitForSingleObject(serveStopEvent, 200) == WAIT_OBJECT_0)
                {
                    JsonProtocol::OnNotice("shutdown", "serve --stop");
                    requestShutdown();
                    break;
                }
            }
            JsonProtocol::StopServing();
            return;
        }
        while(!shutdownRequested.load())
        {
            std::string command;
            if(!std::getline(std::cin, command))
            {
                if(!DbgIsTesting())
                    requestShutdown();
                break;
            }
            if(command == "exit")
            {
                requestShutdown();
                break;
            }
            else if(command == "langs")
            {
                for(auto & info : scriptInfo)
                    printf("%d:%s\n", info.id, info.name);
            }
            else if(command == "state")
            {
                printf("disasm: 0x%p\n", (void*)guistate.disasm);
                printf("   cip: 0x%p\n", (void*)guistate.cip);
                printf("  dump: 0x%p\n", (void*)guistate.dump);
                printf(" stack: 0x%p\n", (void*)guistate.stack);
                printf("   csp: 0x%p\n", (void*)guistate.csp);
                if(guistate.graph)
                    printf("  graph: 0x%p\n", (void*)guistate.graph);
                if(guistate.memmap)
                    printf(" memmap: 0x%p\n", (void*)guistate.memmap);
                if(guistate.symmod)
                    printf("symmod: 0x%p\n", (void*)guistate.symmod);
            }
            else
            {
                int scriptId = 0;
                if(command.size() > 2 && isdigit(command[0]) && command[1] == '>')
                {
                    scriptId = command[0] - '0';
                    command = command.substr(2);
                }
                if(scriptId >= scriptInfo.size())
                {
                    printf("[FAIL] no script id registered %d\n", scriptId);
                    continue;
                }
                queue.enqueue([scriptId, command]()
                {
                    if(!scriptInfo[scriptId].execute(command.c_str()))
                    {
                        puts("[FAIL] command failed");
                    }
                    return true;
                });
            }
        }
    });
    commandThreadHandle = (HANDLE)commandThread.native_handle();
    while(true)
    {
        std::function<bool()> job;
        queue.wait_dequeue(job);
        if(!job())
        {
            if(const auto reason = shutdownCtrlTypeToString(shutdownCtrlType.load()))
            {
                if(jsonMode || serveMode)
                    JsonProtocol::OnNotice("shutdown", reason);
                else
                    printf("[headless] shutdown requested by %s\n", reason);
            }
            DbgExit();
            dbgStopped = true;
            if(consoleCloseRequested.load())
            {
                if(auto handle = commandThreadHandle.load())
                    CancelSynchronousIo(handle);
            }
            break;
        }
    }
    if(commandThread.joinable())
        commandThread.join();
    commandThreadHandle = nullptr;
    stopRedirectLog();
    SetConsoleCtrlHandler(consoleCtrlHandler, FALSE);
    if(jsonMode || serveMode)
        JsonProtocol::Stop("exit");
    if(serveMode)
    {
        serveNotice("serve", "stopped");
        std::lock_guard<std::mutex> lock(serveLogMutex);
        if(serveLogFile)
        {
            fclose(serveLogFile);
            serveLogFile = nullptr;
        }
    }
    return 0;
}

#include "tostring.h"

extern "C" __declspec(dllexport) void* _gui_sendmessage(GUIMSG type, void* param1, void* param2)
{
    if(dbgStopped) //there can be no more messages if the debugger stopped = IGNORE
    {
        if(!jsonMode)
            printf("[WARN] Ignored %s (%d)\n", guimsg2str(type), type);
        return nullptr;
    }

    switch(type)
    {
    case GUI_AUTOCOMPLETE_ADDCMD:
    case GUI_UPDATE_TIME_WASTED_COUNTER:
    case GUI_FLUSH_LOG:
    case GUI_INVALIDATE_SYMBOL_SOURCE:
    case GUI_UPDATE_ARGUMENT_VIEW:
    case GUI_UPDATE_BREAKPOINTS_VIEW:
    case GUI_UPDATE_CALLSTACK:
    case GUI_UPDATE_DISASSEMBLY_VIEW:
    case GUI_UPDATE_DUMP_VIEW:
    case GUI_UPDATE_GRAPH_VIEW:
    case GUI_UPDATE_MEMORY_VIEW:
    case GUI_UPDATE_PATCHES:
    case GUI_UPDATE_REGISTER_VIEW:
    case GUI_UPDATE_SEHCHAIN:
    case GUI_UPDATE_SIDEBAR:
    case GUI_UPDATE_THREAD_VIEW:
    case GUI_UPDATE_TRACE_BROWSER:
    case GUI_UPDATE_TYPE_WIDGET:
    case GUI_UPDATE_WATCH_VIEW:
    case GUI_SYMBOL_UPDATE_MODULE_LIST:
    case GUI_FOCUS_VIEW:
    case GUI_REPAINT_TABLE_VIEW:
    case GUI_ADD_RECENT_FILE:
    case GUI_SCRIPT_SETIP:
    case GUI_SHOW_CPU:
        break;

    case GUI_UPDATE_WINDOW_TITLE:
        SetConsoleTitleW(Utf8ToUtf16((const char*)param1).c_str());
        break;

    case GUI_GET_WINDOW_HANDLE:
        return GetConsoleWindow();

    case GUI_CLOSE_APPLICATION:
        requestShutdown();
        if(auto handle = commandThreadHandle.load())
            CancelSynchronousIo(handle);
        break;

    case GUI_SYMBOL_LOG_ADD:
        if(jsonMode || serveMode)
            JsonProtocol::OnNotice("symbol", (const char*)param1);
        else
            printf("[SYMBOL] %s", (const char*)param1);
        if(param1)
        {
            std::string line = std::string("[SYMBOL] ") + (const char*)param1;
            appendRedirectedLog(line.c_str());
        }
        break;

    case GUI_ADD_MSG_TO_LOG_HTML:
    case GUI_ADD_MSG_TO_LOG:
        if(jsonMode || serveMode)
            JsonProtocol::OnLog((const char*)param1);
        if(!jsonMode)
            printf("%s", (const char*)param1);
        serveLog((const char*)param1);
        appendRedirectedLog((const char*)param1);
        break;

    case GUI_REDIRECT_LOG:
        startRedirectLog((const char*)param1);
        break;

    case GUI_STOP_REDIRECT_LOG:
        stopRedirectLog();
        break;

    case GUI_SET_DEBUG_STATE:
    {
        auto s = DBGSTATE(duint(param1));
        if(jsonMode || serveMode)
            JsonProtocol::OnState(s);
        if(!jsonMode)
            printf("[STATE] %s\n", dbgstate2str(s));
    }
    break;

    case GUI_REGISTER_SCRIPT_LANG:
    {
        SCRIPTTYPEINFO* info = (SCRIPTTYPEINFO*)param1;
        info->id = (int)scriptInfo.size();
        scriptInfo.push_back(*info);
    }
    break;

    case GUI_UNREGISTER_SCRIPT_LANG:
    {
        int id = (int)(duint)param1;
        if(id != 0)
        {
            puts("[TODO] Not implemented GUI_UNREGISTER_SCRIPT_LANG");
        }
    }
    break;

    case GUI_DUMP_AT:
        guistate.dump = (duint)param1;
        break;

    case GUI_DISASSEMBLE_AT:
        guistate.disasm = (duint)param1;
        guistate.cip = (duint)param2;
        break;

    case GUI_STACK_DUMP_AT:
        guistate.stack = (duint)param1;
        guistate.csp = (duint)param2;
        break;

    case GUI_SET_GLOBAL_NOTES:
    {
        if(param1)
            guistate.globalNotes = (const char*)param1;
    }
    break;

    case GUI_SET_DEBUGGEE_NOTES:
    {
        if(param1)
            guistate.debuggeeNotes = (const char*)param1;
    }
    break;

    case GUI_GET_GLOBAL_NOTES:
    {
        char* result = nullptr;
        if(!guistate.globalNotes.empty())
        {
            result = (char*)BridgeAlloc(guistate.globalNotes.size() + 1);
            strcpy_s(result, guistate.globalNotes.size() + 1, guistate.globalNotes.c_str());
        }
        *(char**)param1 = result;
    }
    break;

    case GUI_GET_DEBUGGEE_NOTES:
    {
        char* result = nullptr;
        if(!guistate.debuggeeNotes.empty())
        {
            result = (char*)BridgeAlloc(guistate.debuggeeNotes.size() + 1);
            strcpy_s(result, guistate.debuggeeNotes.size() + 1, guistate.debuggeeNotes.c_str());
        }
        *(char**)param1 = result;
    }
    break;

    case GUI_SELECTION_GET:
    {
        int hWindow = (int)(duint)param1;
        SELECTIONDATA* selection = (SELECTIONDATA*)param2;
        if(!DbgIsDebugging())
            return (void*)false;
        duint p = 0;
        switch(hWindow)
        {
        case GUI_DISASSEMBLY:
            p = guistate.disasm;
            if(!p)
                p = DbgValFromString("cip");
            break;
        case GUI_DUMP:
            p = guistate.dump;
            break;
        case GUI_STACK:
            p = guistate.stack;
            break;
        case GUI_GRAPH:
            p = guistate.graph;
            break;
        case GUI_MEMMAP:
            p = guistate.memmap;
            break;
        case GUI_SYMMOD:
            p = guistate.symmod;
            break;
        default:
            return (void*)false;
        }
        selection->start = selection->end = p;
        return (void*)true;
    }
    break;

    case GUI_SELECTION_SET:
    {
        int hWindow = (int)(duint)param1;
        const SELECTIONDATA* selection = (const SELECTIONDATA*)param2;
        if(!DbgIsDebugging())
            return (void*)false;
        duint p = 0;
        switch(hWindow)
        {
        case GUI_DISASSEMBLY:
            guistate.disasm = selection->start;
            break;
        case GUI_DUMP:
            guistate.dump = selection->start;
            break;
        case GUI_STACK:
            guistate.stack = selection->start;
            break;
        case GUI_GRAPH:
            guistate.graph = selection->start;
            break;
        case GUI_MEMMAP:
            guistate.memmap = selection->start;
            break;
        case GUI_SYMMOD:
            guistate.symmod = selection->start;
            break;
        default:
            return (void*)false;
        }
        return (void*)true;
    }
    break;

    case GUI_EXECUTE_ON_GUI_THREAD:
    {
        if(GetCurrentThreadId() == dwGuiThreadId)
            ((GUICALLBACKEX)param1)(param2);
        else
        {
            queue.enqueue([param1, param2]()
            {
                ((GUICALLBACKEX)param1)(param2);
                return true;
            });
        }
    }
    break;

    // Plugins and commands that would use GUI features. Answers match what a
    // GUI user who does nothing would give: no input, "no" to questions.
    case GUI_MENU_ADD:
    case GUI_MENU_ADD_ENTRY:
        // A distinct id per menu and entry, as the GUI gives; never -1, which
        // the plugin loader treats as failure.
        return (void*)(duint)menuIds.next();

    case GUI_MENU_ADD_SEPARATOR:
    case GUI_MENU_CLEAR:
    case GUI_MENU_REMOVE:
    case GUI_MENU_SET_ICON:
    case GUI_MENU_SET_ENTRY_ICON:
    case GUI_MENU_SET_ENTRY_CHECKED:
    case GUI_MENU_SET_VISIBLE:
    case GUI_MENU_SET_ENTRY_VISIBLE:
    case GUI_MENU_SET_NAME:
    case GUI_MENU_SET_ENTRY_NAME:
    case GUI_MENU_SET_ENTRY_HOTKEY:
    case GUI_AUTOCOMPLETE_DELCMD:
    case GUI_AUTOCOMPLETE_CLEARALL:
    case GUI_ADD_FAVOURITE_TOOL:
    case GUI_ADD_FAVOURITE_COMMAND:
    case GUI_SET_FAVOURITE_TOOL_SHORTCUT:
    case GUI_ADD_QWIDGET_TAB:
    case GUI_SHOW_QWIDGET_TAB:
    case GUI_CLOSE_QWIDGET_TAB:
    case GUI_PROCESS_EVENTS:
    case GUI_SYMBOL_LOG_CLEAR:
    case GUI_SYMBOL_SET_PROGRESS:
    case GUI_SYMBOL_REFRESH_CURRENT:
    case GUI_CLEAR_LOG:
    case GUI_SET_LOG_ENABLED:
    case GUI_SHOW_REF:
    case GUI_SHOW_THREADS:
    case GUI_SHOW_TRACE:
    case GUI_SHOW_STRUCT:
    case GUI_SELECT_IN_MEMORY_MAP:
    case GUI_SELECT_IN_SYMBOLS_TAB:
    case GUI_GRAPH_AT:
    case GUI_LOAD_GRAPH:
    case GUI_TYPE_CLEAR:
    case GUI_TYPE_LIST_UPDATED:
    case GUI_TYPE_VISIT:
    case GUI_FOLD_DISASSEMBLY:
    case GUI_DUMP_AT_N:
    case GUI_LOAD_SOURCE_FILE:
    case GUI_OPEN_TRACE_FILE:
    case GUI_GOTO_TRACE:
    case GUI_SET_LAST_EXCEPTION:
    case GUI_SCRIPT_ADD:
    case GUI_SCRIPT_CLEAR:
    case GUI_SCRIPT_SETTITLE:
    case GUI_SCRIPT_SETINFOLINE:
    case GUI_SCRIPT_ENABLEHIGHLIGHTING:
    case GUI_REF_RELOADDATA:
    case GUI_REF_SETSINGLESELECTION:
    case GUI_REF_SETPROGRESS:
    case GUI_REF_SETCURRENTTASKPROGRESS:
    case GUI_REF_SETSEARCHSTARTCOL:
    case GUI_REF_ADDCOMMAND:
    case GUI_ADD_INFO_LINE:
        break;

    case GUI_IS_LOG_ENABLED:
        return (void*)true;

    case GUI_GET_MAIN_THREAD_ID:
        return (void*)(duint)dwGuiThreadId;

    case GUI_GET_ACTIVE_VIEW:
        if(param1)
            memset(param1, 0, sizeof(ACTIVEVIEW));
        break;

    case GUI_GET_CURRENT_GRAPH:
        if(param1)
            memset(param1, 0, sizeof(BridgeCFGraphList));
        break;

    case GUI_GET_DISASSEMBLY:
    case GUI_TYPE_ADDNODE:
        return nullptr;

    case GUI_GETLINE_WINDOW:
    case GUI_SCRIPT_MSGYN:
    case GUI_SCRIPT_MESSAGE:
    case GUI_SCRIPT_ERROR:
    case GUI_DISPLAY_WARNING:
    case GUI_ADD_MSG_TO_STATUSBAR:
    {
        // Nobody can answer: report what was asked and answer no.
        std::string text = guimsg2str(type);
        if(type == GUI_DISPLAY_WARNING && param1 && param2)
            text = std::string((const char*)param1) + ": " + (const char*)param2;
        else if(param1)
            text += std::string(": ") + (const char*)param1;
        if(jsonMode || serveMode)
            JsonProtocol::OnNotice(type == GUI_ADD_MSG_TO_STATUSBAR ? "status" : "prompt", text.c_str());
        else
            printf("[PROMPT] %s (answered no)\n", text.c_str());
        return nullptr;
    }

    case GUI_REF_INITIALIZE:
        JsonProtocol::References().initialize(param1 ? (const char*)param1 : "");
        break;

    case GUI_REF_ADDCOLUMN:
        JsonProtocol::References().addColumn(param2 ? (const char*)param2 : "");
        break;

    case GUI_REF_DELETEALLCOLUMNS:
        JsonProtocol::References().deleteAllColumns();
        break;

    case GUI_REF_SETROWCOUNT:
        JsonProtocol::References().setRowCount((int)(duint)param1);
        break;

    case GUI_REF_GETROWCOUNT:
    case GUI_REF_SEARCH_GETROWCOUNT:
        return (void*)(duint)JsonProtocol::References().rowCount();

    case GUI_REF_SETCELLCONTENT:
    {
        auto info = (const CELLINFO*)param1;
        if(info)
            JsonProtocol::References().setCell(info->row, info->col, info->str ? info->str : "");
    }
    break;

    case GUI_REF_GETCELLCONTENT:
    case GUI_REF_SEARCH_GETCELLCONTENT:
    {
        // The caller frees the text with BridgeFree, as with the GUI.
        std::string text;
        JsonProtocol::References().cell((int)(duint)param1, (int)(duint)param2, text);
        auto result = (char*)BridgeAlloc(text.size() + 1);
        memcpy(result, text.c_str(), text.size() + 1);
        return result;
    }

    default:
    {
        if(jsonMode || serveMode)
            JsonProtocol::OnNotice("unhandled_gui_message", guimsg2str(type));
        else
            printf("[TODO] Not implemented %s (%d)\n", guimsg2str(type), type);
        break;
    }
    }
    return nullptr;
}

extern "C" __declspec(dllexport) const char* _gui_translate_text(const char* source)
{
    return source;
}

static std::wstring stopEventName(const std::string & name, bool global)
{
    return std::wstring(global ? L"Global\\" : L"Local\\") + L"x64dbg-headless-serve-" + Utf8ToUtf16(name);
}

static bool readTokenFile(const std::string & path, std::string & token)
{
    FILE* file = nullptr;
    if(_wfopen_s(&file, Utf8ToUtf16(path).c_str(), L"rb") != 0 || file == nullptr)
        return false;
    std::string text(4096, '\0');
    size_t read = fread(&text[0], 1, text.size(), file);
    fclose(file);
    text.resize(read);
    token = Serve::TokenFromFileText(text);
    return true;
}

static std::wstring fullPath(const std::wstring & path)
{
    DWORD length = GetFullPathNameW(path.c_str(), 0, nullptr, nullptr);
    if(length == 0)
        return std::wstring();
    std::wstring result(length, L'\0');
    length = GetFullPathNameW(path.c_str(), length, &result[0], nullptr);
    result.resize(length);
    while(result.size() > 3 && (result.back() == L'\\' || result.back() == L'/'))
        result.pop_back();
    return result;
}

// "headless serve ...": checks options, handles --stop, takes the instance
// name and binds the listeners. Returns an exit code, or -1 to start serving.
static int prepareServe(int argc, wchar_t** argv, bool json)
{
    std::vector<std::string> args;
    for(int i = 2; i < argc; i++)
        args.push_back(Utf16ToUtf8(argv[i]));
    Serve::ServeOptions options;
    std::string error;
    if(!Serve::ParseServeArgs(args, options, error))
    {
        fprintf(stderr, "[headless] %s\n%s\n", error.c_str(), Serve::ServeUsage);
        return 2;
    }
    if(options.help)
    {
        puts(Serve::ServeUsage);
        return 0;
    }
    if(json)
    {
        fprintf(stderr, "[headless] serve and -json cannot be combined; serve speaks the same protocol over --listen\n");
        return 2;
    }
    if(options.stop)
    {
        for(bool global : { true, false })
        {
            HANDLE event = OpenEventW(EVENT_MODIFY_STATE, FALSE, stopEventName(options.name, global).c_str());
            if(event)
            {
                SetEvent(event);
                CloseHandle(event);
                printf("[headless] asked serve instance \"%s\" to stop\n", options.name.c_str());
                return 0;
            }
        }
        fprintf(stderr, "[headless] no serve instance named \"%s\" is running (or it belongs to another user)\n", options.name.c_str());
        return 3;
    }

    JsonProtocol::ServeConfig config;
    config.listen = options.listen;
    if(!options.tokenFile.empty())
    {
        if(!readTokenFile(options.tokenFile, config.token))
        {
            fprintf(stderr, "[headless] could not read the token file %s\n", options.tokenFile.c_str());
            return 2;
        }
    }
    else
    {
        wchar_t buffer[512] = L"";
        DWORD length = GetEnvironmentVariableW(L"X64DBG_HEADLESS_TOKEN", buffer, _countof(buffer));
        if(length > 0 && length < _countof(buffer))
            config.token = Utf16ToUtf8(buffer);
        SecureZeroMemory(buffer, sizeof(buffer));
    }
    // Not passed on to debuggees or runs, whether it supplied the token or a
    // token file did. A leftover value would be inherited by headless run.
    SetEnvironmentVariableW(L"X64DBG_HEADLESS_TOKEN", nullptr);
    if(!config.token.empty() && !Serve::ValidToken(config.token, error))
    {
        fprintf(stderr, "[headless] %s\n", error.c_str());
        return 2;
    }
    for(const auto & endpoint : options.listen)
    {
        if(!Serve::CheckListenPolicy(endpoint, !config.token.empty(), options.allowRemote, error))
        {
            fprintf(stderr, "[headless] %s\n", error.c_str());
            return 2;
        }
    }
    if(!options.workDir.empty())
    {
        config.workDir = fullPath(Utf8ToUtf16(options.workDir));
        CreateDirectoryW(config.workDir.c_str(), nullptr);
        DWORD attributes = GetFileAttributesW(config.workDir.c_str());
        if(config.workDir.empty() || attributes == INVALID_FILE_ATTRIBUTES || !(attributes & FILE_ATTRIBUTE_DIRECTORY))
        {
            fprintf(stderr, "[headless] could not create the work directory %s\n", options.workDir.c_str());
            return 2;
        }
    }
    if(!options.logFile.empty())
    {
        serveLogFile = _wfsopen(Utf8ToUtf16(options.logFile).c_str(), L"ab", _SH_DENYWR);
        if(!serveLogFile)
        {
            fprintf(stderr, "[headless] could not open the log file %s\n", options.logFile.c_str());
            return 2;
        }
    }

    // One instance per name. Global when allowed, so --stop works across
    // sessions (a service in session 0, a user's console); else this session.
    for(bool global : { true, false })
    {
        SetLastError(ERROR_SUCCESS);
        serveStopEvent = CreateEventW(nullptr, TRUE, FALSE, stopEventName(options.name, global).c_str());
        if(serveStopEvent)
            break;
    }
    if(!serveStopEvent)
    {
        fprintf(stderr, "[headless] could not create the stop event (error %lu)\n", GetLastError());
        return 1;
    }
    if(GetLastError() == ERROR_ALREADY_EXISTS)
    {
        fprintf(stderr, "[headless] a serve instance named \"%s\" is already running\n", options.name.c_str());
        return 3;
    }

    if(!JsonProtocol::OpenListeners(config, error))
    {
        fprintf(stderr, "[headless] %s\n", error.c_str());
        serveLog(("[error] " + error + "\n").c_str());
        return 1;
    }
    JsonProtocol::SetNoticeSink(serveNotice);
    serveMode = true;
    std::string summary = "instance \"" + options.name + "\"";
    for(const auto & endpoint : options.listen)
        summary += ", listening on " + endpoint.text;
    if(options.listen.empty())
        summary += ", no listeners (plugin host only)";
    summary += config.token.empty() ? ", no token" : ", token required";
    if(!config.workDir.empty())
        summary += ", work directory " + Utf16ToUtf8(config.workDir);
    serveNotice("serve", summary.c_str());
    return -1;
}

int main(int argc, char* argv[])
{
    // GitHub Actions and other Node-based parents can set
    // SEM_NOGPFAULTERRORBOX. Clear it so WER LocalDumps can capture an
    // unhandled headless crash without showing legacy hard-error dialogs.
    SetErrorMode(SEM_FAILCRITICALERRORS);

    dwGuiThreadId = GetCurrentThreadId();

    // Construct user directory from executable name
    auto hMainModule = GetModuleHandleW(nullptr);
    const auto startupOptions = ParseHostStartupOptions();
    jsonMode = startupOptions.json;

    {
        int wargc = 0;
        auto wargv = std::unique_ptr<wchar_t* [], decltype(&::LocalFree)>(CommandLineToArgvW(GetCommandLineW(), &wargc), ::LocalFree);
        if(wargv && wargc >= 2 && _wcsicmp(wargv[1], L"serve") == 0)
        {
            int code = prepareServe(wargc, wargv.get(), jsonMode);
            if(code >= 0)
                return code;
        }
    }

    std::wstring userDirectory;
    if(!startupOptions.userDirectory.empty())
    {
        userDirectory = startupOptions.userDirectory;
    }
    else
    {
        wchar_t szUserDirectory[MAX_PATH] = L"";
        GetModuleFileNameW(hMainModule, szUserDirectory, _countof(szUserDirectory));
        auto period = wcsrchr(szUserDirectory, L'.');
        if(period == nullptr)
        {
            puts("Error getting module directory!");
            return EXIT_FAILURE;
        }
        *period = L'\0';
        CreateDirectoryW(szUserDirectory, nullptr);
        userDirectory = szUserDirectory;
    }

    // Initialize the bridge
    BRIDGE_CONFIG config = {};
    config.hGuiModule = hMainModule;
    config.szUserDirectory = userDirectory.c_str();
    const wchar_t* errormsg = BridgeInit(&config);
    if(errormsg != nullptr)
    {
        wprintf(L"BridgeInit failed: %s\n", errormsg);
        return EXIT_FAILURE;
    }

    // Start the debugger
    errormsg = BridgeStart();
    if(errormsg != nullptr)
    {
        wprintf(L"BridgeStart failed: %s\n", errormsg);
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
