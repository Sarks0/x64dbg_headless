// Exercises what a typical plugin (such as an MCP bridge) needs from the
// headless host: plugin and menu handles, a registered command, debug-event
// callbacks, the reference view and prompts that nobody can answer.
// src/headless/tests/serve_smoke.py loads it with -plugin and runs
// "compat_check"; the command logs "[compat] PASS" or "[compat] FAIL ...".
#include <windows.h>

#include <atomic>
#include <cstring>
#include <string>

#include "_plugins.h"
#include "bridgemain.h"

namespace
{
    int gPluginHandle = 0;
    int gMenu = 0;
    int gMenuDisasm = 0;
    int gEntryA = -1;
    int gEntryB = -1;
    std::atomic<int> gCreateProcess{ 0 };
    std::atomic<int> gSystemBreakpoint{ 0 };

    void onCreateProcess(CBTYPE, void*)
    {
        gCreateProcess++;
    }

    void onSystemBreakpoint(CBTYPE, void*)
    {
        gSystemBreakpoint++;
    }

    bool check(bool condition, const char* what, std::string & failures)
    {
        if(!condition)
        {
            failures += " ";
            failures += what;
        }
        return condition;
    }

    bool cbCompatCheck(int, char**)
    {
        std::string failures;
        check(gMenu > 0 && gMenuDisasm > 0 && gMenu != gMenuDisasm, "menu-handles", failures);
        check(gEntryA != -1 && gEntryB != -1, "menu-entries", failures);

        // The reference view round trip used by findall, strref and plugins.
        GuiReferenceInitialize("compat");
        GuiReferenceAddColumn(2 * sizeof(duint), "Address");
        GuiReferenceAddColumn(10, "Text");
        GuiReferenceSetRowCount(2);
        GuiReferenceSetCellContent(1, 1, "second row");
        check(GuiReferenceGetRowCount() == 2, "ref-rowcount", failures);
        char* cell = GuiReferenceGetCellContent(1, 1);
        check(cell && strcmp(cell, "second row") == 0, "ref-cell", failures);
        if(cell)
            BridgeFree(cell);
        cell = GuiReferenceGetCellContent(0, 0);
        check(cell && cell[0] == '\0', "ref-empty-cell", failures);
        if(cell)
            BridgeFree(cell);

        // Nobody can answer: questions get "no", input requests get nothing.
        check(GuiScriptMsgyn("compat question") == 0, "msgyn", failures);
        char line[GUI_MAX_LINE_SIZE] = "";
        check(!GuiGetLineWindow("compat input", line), "getline", failures);
        check(GuiIsLogEnabled(), "log-enabled", failures);

        // Called while debugging the test target.
        if(DbgIsDebugging())
        {
            check(gCreateProcess.load() > 0, "cb-createprocess", failures);
            check(gSystemBreakpoint.load() > 0, "cb-systembreakpoint", failures);
        }

        if(failures.empty())
            _plugin_logputs("[compat] PASS");
        else
            _plugin_logprintf("[compat] FAIL%s\n", failures.c_str());
        return failures.empty();
    }
}

extern "C" __declspec(dllexport) bool pluginit(PLUG_INITSTRUCT* initStruct)
{
    initStruct->pluginVersion = 1;
    initStruct->sdkVersion = PLUG_SDKVERSION;
    strncpy_s(initStruct->pluginName, "plugin_compat", _TRUNCATE);
    gPluginHandle = initStruct->pluginHandle;
    _plugin_registercommand(gPluginHandle, "compat_check", cbCompatCheck, false);
    _plugin_registercallback(gPluginHandle, CB_CREATEPROCESS, onCreateProcess);
    _plugin_registercallback(gPluginHandle, CB_SYSTEMBREAKPOINT, onSystemBreakpoint);
    return true;
}

extern "C" __declspec(dllexport) void plugsetup(PLUG_SETUPSTRUCT* setupStruct)
{
    gMenu = setupStruct->hMenu;
    gMenuDisasm = setupStruct->hMenuDisasm;
    gEntryA = _plugin_menuaddentry(gMenu, 0, "&About") ? 0 : -1;
    gEntryB = _plugin_menuaddentry(gMenuDisasm, 1, "&Status") ? 1 : -1;
}

extern "C" __declspec(dllexport) bool plugstop()
{
    _plugin_unregistercommand(gPluginHandle, "compat_check");
    return true;
}
