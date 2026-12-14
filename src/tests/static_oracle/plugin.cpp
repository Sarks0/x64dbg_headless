#include <windows.h>

#include <cstring>

#include "_plugins.h"
#include "_scriptapi_function.h"
#include "_scriptapi_module.h"
#include "bridgemain.h"
#include "debugger.h"

namespace
{
    bool exportMatches(const char* exported, const char* plain)
    {
        if(_stricmp(exported, plain) == 0)
            return true;
        if(exported[0] == '_' && _strnicmp(exported + 1, plain, strlen(plain)) == 0)
        {
            char tail = exported[1 + strlen(plain)];
            return tail == '\0' || tail == '@';
        }
        return false;
    }

    bool findExport(const Script::Module::ModuleInfo & mod, const char* name, duint & rva)
    {
        ListInfo list = {};
        if(!Script::Module::GetExports(&mod, &list) || !list.data)
            return false;
        auto entries = (Script::Module::ModuleExport*)list.data;
        bool found = false;
        for(int i = 0; i < list.count; i++)
        {
            if(exportMatches(entries[i].name, name))
            {
                rva = entries[i].rva;
                found = true;
                break;
            }
        }
        BridgeFree(list.data);
        return found;
    }

    bool functionCovers(const char* module, duint rva)
    {
        ListInfo list = {};
        if(!Script::Function::GetList(&list) || !list.data)
            return false;
        auto entries = (Script::Function::FunctionInfo*)list.data;
        bool covered = false;
        for(int i = 0; i < list.count; i++)
        {
            if(_stricmp(entries[i].mod, module) != 0)
                continue;
            if(rva >= entries[i].rvaStart && rva <= entries[i].rvaEnd)
                covered = true;
        }
        BridgeFree(list.data);
        return covered;
    }

    bool cbStaticCheck(int, char**)
    {
        if(!_plugin_testassert(fdProcessInfo == nullptr || fdProcessInfo->hProcess == nullptr, "static session created a process"))
            return false;
        if(!_plugin_testassert(!DbgCmdExecDirect("sti"), "step into was accepted in static mode"))
            return false;

        Script::Module::ModuleInfo mod = {};
        if(!_plugin_testassert(Script::Module::GetMainModuleInfo(&mod) && mod.base && mod.size, "static module is not loaded"))
            return false;

        char command[MAX_MODULE_SIZE + 64] = "";
        sprintf_s(command, "cfanal %s, exception", mod.name);
        if(!_plugin_testassert(DbgCmdExecDirect(command), "static cfanal failed: %s", command))
            return false;
        sprintf_s(command, "analxrefs %s", mod.name);
        if(!_plugin_testassert(DbgCmdExecDirect(command), "static analxrefs failed: %s", command))
            return false;

        duint leafRva = 0;
        if(!_plugin_testassert(findExport(mod, "OracleLeaf", leafRva), "missing export OracleLeaf"))
            return false;
        if(!_plugin_testassert(functionCovers(mod.name, leafRva), "no function covers OracleLeaf"))
            return false;

        XREF_INFO info = {};
        bool xref = DbgXrefGet(mod.base + leafRva, &info);
        bool inside = false;
        if(xref)
        {
            for(duint i = 0; i < info.refcount; i++)
            {
                duint from = info.references[i].addr;
                if(from >= mod.base && from < mod.base + mod.size)
                    inside = true;
            }
            BridgeFree(info.references);
        }
        return _plugin_testassert(inside, "no in-module xref to OracleLeaf");
    }
}

extern "C" __declspec(dllexport) bool pluginit(PLUG_INITSTRUCT* initStruct)
{
    initStruct->pluginVersion = 1;
    initStruct->sdkVersion = PLUG_SDKVERSION;
    strncpy_s(initStruct->pluginName, sizeof(initStruct->pluginName), X64DBG_TEST_NAME, _TRUNCATE);
    _plugin_registercommand(initStruct->pluginHandle, "staticcheck", cbStaticCheck, true);
    return true;
}

extern "C" __declspec(dllexport) void plugstop()
{
}

extern "C" __declspec(dllexport) void plugsetup(PLUG_SETUPSTRUCT*)
{
}
