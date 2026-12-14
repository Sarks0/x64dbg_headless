#include "analysisexport.h"

#include "analysis/controlflowanalysis.h"
#include "console.h"
#include "debugger.h"
#include "function.h"
#include "jansson/jansson_x64dbg.h"
#include "module.h"
#include "sha256.h"
#include "stringutils.h"
#include "threading.h"
#include "xrefs.h"

#include <vector>

namespace
{
    String hexAddr(duint value)
    {
        char buffer[32] = "";
#ifdef _WIN64
        sprintf_s(buffer, "0x%llx", (unsigned long long)value);
#else
        sprintf_s(buffer, "0x%x", (unsigned)value);
#endif
        return buffer;
    }

    const char* xrefTypeName(XREFTYPE type)
    {
        switch(type)
        {
        case XREF_CALL:
            return "call";
        case XREF_JMP:
            return "jmp";
        case XREF_DATA:
            return "data";
        default:
            return "none";
        }
    }

    String sectionFlags(DWORD characteristics)
    {
        String flags;
        if(characteristics & IMAGE_SCN_MEM_READ)
            flags.push_back('r');
        if(characteristics & IMAGE_SCN_MEM_WRITE)
            flags.push_back('w');
        if(characteristics & IMAGE_SCN_MEM_EXECUTE)
            flags.push_back('x');
        return flags.empty() ? String("-") : flags;
    }

    bool writeJsonFile(const char* path, JSON root)
    {
        auto wpath = StringUtils::Utf8ToUtf16(path);
        HANDLE hFile = CreateFileW(wpath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
        bool ok = false;
        if(hFile != INVALID_HANDLE_VALUE)
        {
            ok = json_dump_callback(root, [](const char* buffer, size_t size, void* data) -> int
            {
                DWORD written = 0;
                HANDLE file = (HANDLE)data;
                return WriteFile(file, buffer, (DWORD)size, &written, nullptr) && written == size ? 0 : -1;
            }, hFile, JSON_INDENT(1)) == 0;
            CloseHandle(hFile);
        }
        if(!ok)
            dprintf(QT_TRANSLATE_NOOP("DBG", "Failed to write analysis export \"%s\".\n"), path);
        return ok;
    }
}

bool AnalysisExportWrite(const char* path, const char* mode)
{
    if(!path || !*path)
        return false;
    duint base = dbgdebuggedbase();
    SHARED_ACQUIRE(LockModules);
    auto info = ModInfoFromAddr(base);
    if(!info)
    {
        dputs(QT_TRANSLATE_NOOP("DBG", "No module is loaded to export."));
        return false;
    }

    JSON root = json_object();
    json_object_set_new(root, "schema", json_string("x64dbg-headless/1"));

    JSON module = json_object();
    json_object_set_new(module, "path", json_string(info->path));
    char sha[65] = "";
    if(Sha256OfFile(info->path, sha))
        json_object_set_new(module, "sha256", json_string(sha));
    json_object_set_new(module, "base", json_string(hexAddr(info->base).c_str()));
    json_object_set_new(module, "entry", json_string(hexAddr(info->entry).c_str()));
    json_object_set_new(module, "mode", json_string(mode && *mode ? mode : "static"));

    bool packedHint = false;
    JSON sections = json_array();
    if(info->headers)
    {
        auto section = IMAGE_FIRST_SECTION(info->headers);
        for(WORD i = 0; i < info->headers->FileHeader.NumberOfSections; i++, section++)
        {
            duint virtualSize = section->Misc.VirtualSize ? section->Misc.VirtualSize : section->SizeOfRawData;
            // A thin raw section, or an executable section with no file bytes at all
            // (UPX0-style). A non-executable zero-raw section is ordinary .bss.
            if(section->SizeOfRawData > 0 && virtualSize > (duint)section->SizeOfRawData * 4 && virtualSize - section->SizeOfRawData > 0x1000)
                packedHint = true;
            if(section->SizeOfRawData == 0 && (section->Characteristics & IMAGE_SCN_MEM_EXECUTE) && virtualSize > 0x1000)
                packedHint = true;
            JSON item = json_object();
            char name[IMAGE_SIZEOF_SHORT_NAME + 1] = "";
            strncpy_s(name, (const char*)section->Name, IMAGE_SIZEOF_SHORT_NAME);
            json_object_set_new(item, "name", json_string(name));
            json_object_set_new(item, "va", json_string(hexAddr(info->base + section->VirtualAddress).c_str()));
            json_object_set_new(item, "size", json_string(hexAddr(virtualSize).c_str()));
            json_object_set_new(item, "raw_size", json_string(hexAddr(section->SizeOfRawData).c_str()));
            json_object_set_new(item, "flags", json_string(sectionFlags(section->Characteristics).c_str()));
            json_array_append_new(sections, item);
        }
    }
    json_object_set_new(module, "packed_hint", json_boolean(packedHint));
    json_object_set_new(root, "module", module);
    json_object_set_new(root, "sections", sections);

    struct ImportName
    {
        duint rva;
        String dll;
        String name;
    };
    std::vector<ImportName> importNames;
    JSON imports = json_array();
    for(const auto & entry : info->imports)
    {
        JSON item = json_object();
        const char* dll = entry.moduleIndex < info->importModules.size() ? info->importModules[entry.moduleIndex].c_str() : "";
        importNames.push_back({ entry.iatRva, dll, entry.name });
        json_object_set_new(item, "dll", json_string(dll));
        json_object_set_new(item, "name", json_string(entry.name.c_str()));
        json_object_set_new(item, "iat_rva", json_string(hexAddr(entry.iatRva).c_str()));
        json_object_set_new(item, "iat_va", json_string(hexAddr(info->base + entry.iatRva).c_str()));
        json_array_append_new(imports, item);
    }
    json_object_set_new(root, "imports", imports);

    JSON exports = json_array();
    for(const auto & entry : info->exports)
    {
        JSON item = json_object();
        json_object_set_new(item, "name", json_string(entry.name.c_str()));
        json_object_set_new(item, "rva", json_string(hexAddr(entry.rva).c_str()));
        json_object_set_new(item, "va", json_string(hexAddr(info->base + entry.rva).c_str()));
        json_array_append_new(exports, item);
    }
    json_object_set_new(root, "exports", exports);
    char moduleName[MAX_MODULE_SIZE] = "";
    strcpy_s(moduleName, info->name);
    strcat_s(moduleName, info->extension);
    duint moduleBase = info->base;
    duint moduleEnd = info->base + info->size;
    SHARED_RELEASE();

    JSON functions = json_array();
    std::vector<FUNCTIONSINFO> functionList;
    FunctionGetList(functionList);
    for(const auto & function : functionList)
    {
        if(_stricmp(function.mod().c_str(), moduleName) != 0)
            continue;
        JSON item = json_object();
        json_object_set_new(item, "start", json_string(hexAddr(moduleBase + function.start).c_str()));
        json_object_set_new(item, "end", json_string(hexAddr(moduleBase + function.end).c_str()));
        json_object_set_new(item, "instructions", json_integer((json_int_t)function.instructioncount));
        json_object_set_new(item, "source", json_string(function.manual ? "manual" : "cfanal"));
        json_array_append_new(functions, item);
    }
    json_object_set_new(root, "functions", functions);

    JSON blocks = json_array();
    JSON edges = json_array();
    for(const auto & block : CfBlockCache())
    {
        if(block.start < moduleBase || block.start >= moduleEnd)
            continue;
        JSON item = json_object();
        json_object_set_new(item, "start", json_string(hexAddr(block.start).c_str()));
        json_object_set_new(item, "end", json_string(hexAddr(block.end).c_str()));
        json_object_set_new(item, "function", json_string(hexAddr(block.function).c_str()));
        json_array_append_new(blocks, item);
        auto addEdge = [&](duint target, const char* kind)
        {
            if(!target)
                return;
            JSON edge = json_object();
            json_object_set_new(edge, "from", json_string(hexAddr(block.start).c_str()));
            json_object_set_new(edge, "to", json_string(hexAddr(target).c_str()));
            json_object_set_new(edge, "kind", json_string(kind));
            json_array_append_new(edges, edge);
        };
        addEdge(block.left, "left");
        addEdge(block.right, "right");
    }
    if(json_array_size(blocks))
    {
        json_object_set_new(root, "blocks", blocks);
        json_object_set_new(root, "edges", edges);
    }
    else
    {
        json_decref(blocks);
        json_decref(edges);
    }

    JSON xrefs = json_array();
    std::vector<XrefEdgeView> xrefEdges;
    XrefEnumerate(xrefEdges);
    for(const auto & edge : xrefEdges)
    {
        if(edge.from < moduleBase || edge.from >= moduleEnd)
            continue;
        JSON item = json_object();
        json_object_set_new(item, "from", json_string(hexAddr(edge.from).c_str()));
        json_object_set_new(item, "to", json_string(hexAddr(edge.target).c_str()));
        json_object_set_new(item, "type", json_string(xrefTypeName(edge.type)));
        if(edge.target >= moduleBase && edge.target < moduleEnd)
        {
            duint rva = edge.target - moduleBase;
            const ImportName* imported = nullptr;
            for(const auto & candidate : importNames)
            {
                if(candidate.rva == rva)
                {
                    imported = &candidate;
                    break;
                }
            }
            if(imported)
            {
                json_object_set_new(item, "target_kind", json_string("import"));
                json_object_set_new(item, "dll", json_string(imported->dll.c_str()));
                json_object_set_new(item, "symbol", json_string(imported->name.c_str()));
            }
            else
                json_object_set_new(item, "target_kind", json_string("code"));
        }
        json_array_append_new(xrefs, item);
    }
    json_object_set_new(root, "xrefs", xrefs);
    bool ok = writeJsonFile(path, root);
    json_decref(root);
    return ok;
}

bool AnalysisExportWriteDatabase(const char* path, json_t* database)
{
    if(!path || !*path || !database)
        return false;

    JSON root = json_object();
    json_object_set_new(root, "schema", json_string("x64dbg-headless/1"));

    JSON module = json_object();
    const char* modulePath = json_string_value(json_object_get(database, "path"));
    const char* sha = json_string_value(json_object_get(database, "sha256"));
    json_object_set_new(module, "path", json_string(modulePath ? modulePath : ""));
    if(sha && *sha)
        json_object_set_new(module, "sha256", json_string(sha));
    json_object_set_new(module, "base", json_string("0x0"));
    json_object_set_new(module, "entry", json_string("0x0"));
    json_object_set_new(module, "mode", json_string("database"));
    json_object_set_new(module, "packed_hint", json_boolean(false));
    json_object_set_new(root, "module", module);
    json_object_set_new(root, "sections", json_array());
    json_object_set_new(root, "imports", json_array());
    json_object_set_new(root, "exports", json_array());

    // A .dd holds every module the session touched. Keep the saved image's
    // records only; addresses stay RVAs, which is why base is 0x0.
    String moduleName;
    if(modulePath)
    {
        moduleName = modulePath;
        auto slash = moduleName.find_last_of("\\/");
        if(slash != String::npos)
            moduleName = moduleName.substr(slash + 1);
    }
    auto inModule = [&](JSON record)
    {
        if(moduleName.empty())
            return true;
        const char* mod = json_string_value(json_object_get(record, "module"));
        return mod && _stricmp(mod, moduleName.c_str()) == 0;
    };

    JSON functions = json_array();
    JSON functionItems = json_object_get(database, "functions");
    size_t index = 0;
    JSON item = nullptr;
    if(json_is_array(functionItems))
    {
        json_array_foreach(functionItems, index, item)
        {
            const char* start = json_string_value(json_object_get(item, "start"));
            const char* end = json_string_value(json_object_get(item, "end"));
            if(!start || !end || !inModule(item))
                continue;
            JSON out = json_object();
            json_object_set_new(out, "start", json_string(start));
            json_object_set_new(out, "end", json_string(end));
            json_object_set_new(out, "instructions", json_integer((json_int_t)json_hex_value(json_object_get(item, "icount"))));
            json_object_set_new(out, "source", json_string(json_is_true(json_object_get(item, "manual")) ? "manual" : "cfanal"));
            json_array_append_new(functions, out);
        }
    }
    json_object_set_new(root, "functions", functions);

    JSON xrefs = json_array();
    JSON xrefItems = json_object_get(database, "xrefs");
    if(json_is_array(xrefItems))
    {
        json_array_foreach(xrefItems, index, item)
        {
            const char* target = json_string_value(json_object_get(item, "address"));
            JSON refs = json_object_get(item, "references");
            if(!target || !json_is_array(refs) || !inModule(item))
                continue;
            size_t refIndex = 0;
            JSON ref = nullptr;
            json_array_foreach(refs, refIndex, ref)
            {
                const char* from = json_string_value(json_object_get(ref, "addr"));
                if(!from)
                    continue;
                JSON edge = json_object();
                json_object_set_new(edge, "from", json_string(from));
                json_object_set_new(edge, "to", json_string(target));
                json_object_set_new(edge, "type", json_string(xrefTypeName((XREFTYPE)json_hex_value(json_object_get(ref, "type")))));
                json_array_append_new(xrefs, edge);
            }
        }
    }
    json_object_set_new(root, "xrefs", xrefs);

    bool ok = writeJsonFile(path, root);
    json_decref(root);
    return ok;
}
