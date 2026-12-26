#include <windows.h>

#include <algorithm>
#include <string>
#include <vector>

#include "_plugins.h"
#include "_scriptapi_function.h"
#include "_scriptapi_module.h"
#include "bridgemain.h"

namespace
{
    struct ImportHit
    {
        std::string dll;
        std::string name;
        DWORD iatRva = 0;
    };

    bool isKernel32(const std::string & dll)
    {
        return _strnicmp(dll.c_str(), "kernel32", 8) == 0;
    }

    bool findImport(duint base, const char* symbol, ImportHit & hit)
    {
        Script::Module::ModuleInfo mod = {};
        if(!Script::Module::InfoFromAddr(base, &mod))
            return false;
        ListInfo list = {};
        if(!Script::Module::GetImports(&mod, &list) || !list.data)
            return false;
        auto entries = (Script::Module::ModuleImport*)list.data;
        bool found = false;
        for(int i = 0; i < list.count; i++)
        {
            if(_stricmp(entries[i].name, symbol) != 0)
                continue;
            if(!entries[i].iatVa)
                break;
            duint target = 0;
            char moduleName[MAX_MODULE_SIZE] = "";
            if(!DbgMemRead(entries[i].iatVa, &target, sizeof(target)) || !target)
                break;
            if(!Script::Module::NameFromAddr(target, moduleName))
                break;
            hit.dll = moduleName;
            hit.name = entries[i].name;
            hit.iatRva = entries[i].iatRva;
            found = true;
            break;
        }
        BridgeFree(list.data);
        return found;
    }

    bool findExport(const Script::Module::ModuleInfo & mod, const char* name, duint & rva)
    {
        ListInfo list = {};
        if(!Script::Module::GetExports(&mod, &list) || !list.data)
            return false;
        auto entries = (Script::Module::ModuleExport*)list.data;
        bool found = false;
        auto exportMatches = [](const char* exported, const char* plain)
        {
            if(_stricmp(exported, plain) == 0)
                return true;
            // 32-bit cdecl exports keep a leading underscore, and stdcall adds @N.
            if(exported[0] == '_' && _strnicmp(exported + 1, plain, strlen(plain)) == 0)
            {
                char tail = exported[1 + strlen(plain)];
                return tail == '\0' || tail == '@';
            }
            return false;
        };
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

    bool logFunctions(const Script::Module::ModuleInfo & mod, duint leafRva, duint entryRva, bool & leafCovered, bool & entryCovered)
    {
        ListInfo list = {};
        leafCovered = false;
        entryCovered = false;
        if(!Script::Function::GetList(&list))
            return false;
        std::vector<Script::Function::FunctionInfo> mine;
        if(list.data)
        {
            auto entries = (Script::Function::FunctionInfo*)list.data;
            mine.reserve(list.count);
            for(int i = 0; i < list.count; i++)
            {
                if(_stricmp(entries[i].mod, mod.name) != 0)
                    continue;
                mine.push_back(entries[i]);
                if(leafRva >= entries[i].rvaStart && leafRva <= entries[i].rvaEnd)
                    leafCovered = true;
                if(entryRva >= entries[i].rvaStart && entryRva <= entries[i].rvaEnd)
                    entryCovered = true;
            }
            BridgeFree(list.data);
        }
        std::sort(mine.begin(), mine.end(), [](const Script::Function::FunctionInfo & a, const Script::Function::FunctionInfo & b)
        {
            return a.rvaStart < b.rvaStart;
        });
        for(const auto & function : mine)
        {
            _plugin_logprintf("[analysis-oracle] function rva=0x%llX-0x%llX instructions=%llu\n",
                              (unsigned long long)function.rvaStart,
                              (unsigned long long)function.rvaEnd,
                              (unsigned long long)function.instructioncount);
        }
        _plugin_logprintf("[analysis-oracle] function_count=%llu\n", (unsigned long long)mine.size());
        return true;
    }

    bool logCodeXref(duint base, duint size, duint targetRva)
    {
        XREF_INFO info = {};
        if(!DbgXrefGet(base + targetRva, &info))
            return false;
        bool inside = false;
        for(duint i = 0; i < info.refcount; i++)
        {
            duint from = info.references[i].addr;
            if(from < base || from >= base + size)
                continue;
            inside = true;
            _plugin_logprintf("[analysis-oracle] xref to_rva=0x%llX from_rva=0x%llX type=%u\n",
                              (unsigned long long)targetRva,
                              (unsigned long long)(from - base),
                              (unsigned)info.references[i].type);
        }
        BridgeFree(info.references);
        return inside;
    }

    bool cbOracleCheck(int argc, char** argv)
    {
        (void)argc;
        (void)argv;

        Script::Module::ModuleInfo mod = {};
        if(!_plugin_testassert(Script::Module::GetMainModuleInfo(&mod) && mod.base && mod.size, "main module is not loaded"))
            return false;
        if(!_plugin_testassert(mod.entry >= mod.base, "entry point is below the module base"))
            return false;
        duint entryRva = mod.entry - mod.base;
        _plugin_logprintf("[analysis-oracle] module=%s base=0x%llX size=0x%llX entry_rva=0x%llX mode=suspended\n",
                          mod.name,
                          (unsigned long long)mod.base,
                          (unsigned long long)mod.size,
                          (unsigned long long)entryRva);

        if(!_plugin_testassert(!DbgCmdExecDirect("cfanal no_such_module_oracle"), "missing module was accepted"))
            return false;
        if(!_plugin_testassert(!DbgCmdExecDirect("analyse 0, 0"), "empty range was accepted"))
            return false;
        if(!_plugin_testassert(DbgCmdExecDirect("cfanal"), "selection cfanal failed"))
            return false;

        char command[MAX_MODULE_SIZE + 64] = "";
        sprintf_s(command, "cfanal %s, exception", mod.name);
        if(!_plugin_testassert(DbgCmdExecDirect(command), "module cfanal failed: %s", command))
            return false;
        sprintf_s(command, "analxrefs %s", mod.name);
        if(!_plugin_testassert(DbgCmdExecDirect(command), "module analxrefs failed: %s", command))
            return false;

        const char* imports[] = { "OutputDebugStringA", "GetCurrentProcessId", "ExitProcess" };
        for(auto symbol : imports)
        {
            ImportHit hit;
            if(!_plugin_testassert(findImport(mod.base, symbol, hit), "missing import %s", symbol))
                return false;
            if(!_plugin_testassert(isKernel32(hit.dll), "import %s is from %s, expected kernel32", symbol, hit.dll.c_str()))
                return false;
            _plugin_logprintf("[analysis-oracle] import dll=%s name=%s iat_rva=0x%X\n",
                              hit.dll.c_str(),
                              hit.name.c_str(),
                              hit.iatRva);
        }

        duint leafRva = 0;
        duint callerRva = 0;
        if(!_plugin_testassert(findExport(mod, "OracleLeaf", leafRva), "missing export OracleLeaf"))
            return false;
        if(!_plugin_testassert(findExport(mod, "OracleCaller", callerRva), "missing export OracleCaller"))
            return false;
        _plugin_logprintf("[analysis-oracle] export name=OracleLeaf rva=0x%llX\n", (unsigned long long)leafRva);
        _plugin_logprintf("[analysis-oracle] export name=OracleCaller rva=0x%llX\n", (unsigned long long)callerRva);

        bool leafCovered = false;
        bool entryCovered = false;
        if(!_plugin_testassert(logFunctions(mod, leafRva, entryRva, leafCovered, entryCovered), "function list failed"))
            return false;
        if(!_plugin_testassert(leafCovered, "no function range covers OracleLeaf rva 0x%llX", (unsigned long long)leafRva))
            return false;
        if(!_plugin_testassert(entryCovered, "no function range covers the entry point rva 0x%llX", (unsigned long long)entryRva))
            return false;
        if(!_plugin_testassert(logCodeXref(mod.base, mod.size, leafRva), "no in-module xref to OracleLeaf"))
            return false;
        return true;
    }
}

extern "C" __declspec(dllexport) bool pluginit(PLUG_INITSTRUCT* initStruct)
{
    initStruct->pluginVersion = 1;
    initStruct->sdkVersion = PLUG_SDKVERSION;
    strncpy_s(initStruct->pluginName, sizeof(initStruct->pluginName), X64DBG_TEST_NAME, _TRUNCATE);
    _plugin_registercommand(initStruct->pluginHandle, "oraclecheck", cbOracleCheck, true);
    return true;
}

extern "C" __declspec(dllexport) void plugstop()
{
}

extern "C" __declspec(dllexport) void plugsetup(PLUG_SETUPSTRUCT*)
{
}
