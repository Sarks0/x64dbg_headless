#include "analyze.h"

#include "analysisexport.h"
#include "command.h"
#include "console.h"
#include "database.h"
#include "debugger.h"
#include "filehelper.h"
#include "filememory.h"
#include "GetPeArch.h"
#include "jansson/jansson_x64dbg.h"
#include "lz4/lz4file.h"
#include "module.h"
#include "stringutils.h"
#include "value.h"

namespace
{
    struct AnalyzeOptions
    {
        String file;
        String script;
        String out;
        String db;
        String mode = "static";
        duint base = 0;
        bool hasBase = false;
    };

    String escapeArg(String value)
    {
        StringUtils::ReplaceAll(value, "\\", "\\\\");
        StringUtils::ReplaceAll(value, "\"", "\\\"");
        return value;
    }

    bool takeOption(int & index, int argc, const char* const* argv, String & value)
    {
        if(index + 1 >= argc)
            return false;
        value = argv[++index];
        return true;
    }

    bool parseAnalyzeOptions(int argc, const char* const* argv, AnalyzeOptions & options, String & error)
    {
        for(int i = 0; i < argc; i++)
        {
            String arg = argv[i];
            if(arg == "--file")
            {
                if(!takeOption(i, argc, argv, options.file))
                {
                    error = "--file requires a path.";
                    return false;
                }
            }
            else if(arg == "--script")
            {
                if(!takeOption(i, argc, argv, options.script))
                {
                    error = "--script requires a path.";
                    return false;
                }
            }
            else if(arg == "--out")
            {
                if(!takeOption(i, argc, argv, options.out))
                {
                    error = "--out requires a path.";
                    return false;
                }
            }
            else if(arg == "--db")
            {
                if(!takeOption(i, argc, argv, options.db))
                {
                    error = "--db requires a path.";
                    return false;
                }
            }
            else if(arg == "--mode")
            {
                if(!takeOption(i, argc, argv, options.mode))
                {
                    error = "--mode requires static, suspended, or auto.";
                    return false;
                }
            }
            else if(arg == "--base")
            {
                String text;
                if(!takeOption(i, argc, argv, text) || !valfromstring(text.c_str(), &options.base, false))
                {
                    error = "--base requires an address.";
                    return false;
                }
                // The loader maps images on a 64 KiB allocation boundary.
                if(!options.base || (options.base & 0xFFFF) != 0)
                {
                    error = "--base must be a nonzero, 64 KiB aligned address.";
                    return false;
                }
                options.hasBase = true;
            }
            else if(arg == "--help" || arg == "-h")
            {
                error = "Usage: x64dbg-headless analyze --file <path> [--base 0x...] [--mode static|suspended|auto] [--script <file>] [--db <path>] [--out report.json]";
                return false;
            }
            else
            {
                error = String("Unknown analyze option: ") + arg;
                return false;
            }
        }
        if(options.file.empty())
        {
            error = "--file is required.";
            return false;
        }
        if(options.mode != "static" && options.mode != "suspended" && options.mode != "auto")
        {
            error = "--mode must be static, suspended, or auto.";
            return false;
        }
        return true;
    }

    bool waitUntilPaused()
    {
        DWORD started = GetTickCount();
        while(!bIsDebugging)
        {
            if(dbgprocesscontainfailed())
                return false;
            if(GetTickCount() - started > 10000)
                return false;
            Sleep(10);
        }
        if(dbgprocesscontainfailed())
            return false;
        while(dbgisrunning())
        {
            if(GetTickCount() - started > 30000)
                return false;
            Sleep(10);
        }
        return bIsDebugging;
    }

    bool openSuspended(const String & file, const String & arguments = String())
    {
        // Suspended means stopped at the system breakpoint, before TLS callbacks
        // and the entry point. A user setting that skips that breakpoint would run
        // the target, so force it for this launch and restore the stored value.
        duint previous = 1;
        bool hadSetting = BridgeSettingGetUint("Events", "SystemBreakpoint", &previous);
        BridgeSettingSetUint("Events", "SystemBreakpoint", 1);
        auto command = StringUtils::sprintf("init \"%s\"", escapeArg(file).c_str());
        if(!arguments.empty())
            command += StringUtils::sprintf(", \"%s\"", escapeArg(arguments).c_str());
        bool ok = cmddirectexec(command.c_str()) && waitUntilPaused() && !dbgprocesscontainfailed();
        if(hadSetting)
            BridgeSettingSetUint("Events", "SystemBreakpoint", previous);
        return ok;
    }

    // auto falls back to a process only for a PE this build can launch:
    // native images plus the .NET flavors cmd-debug-control accepts.
    // A file the static mapper rejected for its format or architecture is not
    // launched.
    bool canLaunchNative(const String & file)
    {
        auto arch = GetPeArch(StringUtils::Utf8ToUtf16(file).c_str());
#ifdef _WIN64
        switch(arch)
        {
        case PeArch::Native64:
        case PeArch::Dotnet64:
        case PeArch::DotnetAnyCpu:
            return true;
        default:
            return false;
        }
#else
        switch(arch)
        {
        case PeArch::Native86:
        case PeArch::Dotnet86:
        case PeArch::DotnetAnyCpuPrefer32:
            return true;
        case PeArch::DotnetAnyCpu:
            // On 64-bit Windows x32dbg maps AnyCPU to Dotnet64 and asks for x64dbg.
            return !IsWow64();
        default:
            return false;
        }
#endif
    }

    bool openSession(const AnalyzeOptions & options, String & modeUsed)
    {
        if(options.mode == "suspended")
        {
            modeUsed = "suspended";
            return openSuspended(options.file);
        }
        duint base = options.hasBase ? options.base : 0;
        if(DbgOpenStaticSession(options.file.c_str(), base))
        {
            modeUsed = "static";
            return true;
        }
        if(options.mode == "auto" && !options.hasBase && canLaunchNative(options.file))
        {
            modeUsed = "suspended";
            return openSuspended(options.file);
        }
        return false;
    }

    bool runScriptLines(const String & script, String & error)
    {
        String text;
        if(!FileHelper::ReadAllText(script, text))
        {
            error = String("Could not read script ") + script;
            return false;
        }
        String line;
        auto runLine = [&](String current) -> bool
        {
            current = StringUtils::Trim(current);
            if(current.empty() || current.rfind("//", 0) == 0)
                return true;
            return cmddirectexec(current.c_str());
        };
        for(char ch : text)
        {
            if(ch == '\n' || ch == '\r')
            {
                if(!runLine(line))
                {
                    error = "Script failed.";
                    return false;
                }
                line.clear();
            }
            else
                line.push_back(ch);
        }
        if(!line.empty() && !runLine(line))
        {
            error = "Script failed.";
            return false;
        }
        return true;
    }

    bool materializeDatabase(const String & dbPath, String & tempPath, JSON & root, String & error)
    {
        root = nullptr;
        wchar_t tempDir[MAX_PATH] = L"";
        wchar_t tempFile[MAX_PATH] = L"";
        if(!GetTempPathW(_countof(tempDir), tempDir) || !GetTempFileNameW(tempDir, L"xdb", 0, tempFile))
        {
            error = "Could not create a temporary database copy.";
            return false;
        }
        tempPath = StringUtils::Utf16ToUtf8(tempFile);
        if(!CopyFileW(StringUtils::Utf8ToUtf16(dbPath).c_str(), tempFile, FALSE))
        {
            DeleteFileW(tempFile);
            error = "Could not copy the database.";
            return false;
        }
        String probe;
        if(!FileHelper::ReadAllText(tempPath, probe))
        {
            DeleteFileW(tempFile);
            error = "Could not read the database.";
            return false;
        }
        size_t start = 0;
        while(start < probe.size() && (probe[start] == ' ' || probe[start] == '\t' || probe[start] == '\r' || probe[start] == '\n'))
            start++;
        if(start >= probe.size() || probe[start] != '{')
        {
            if(LZ4_decompress_fileW(tempFile, tempFile) != LZ4_SUCCESS || !FileHelper::ReadAllText(tempPath, probe))
            {
                DeleteFileW(tempFile);
                error = "Could not decompress the database.";
                return false;
            }
        }
        json_error_t jsonError = {};
        root = json_loads(probe.c_str(), 0, &jsonError);
        if(!root)
        {
            DeleteFileW(tempFile);
            error = "The database is not valid JSON.";
            return false;
        }
        return true;
    }

    String modulePathFromDatabase(JSON root, const String & fileOverride)
    {
        if(!fileOverride.empty())
            return fileOverride;
        const char* stored = json_string_value(json_object_get(root, "path"));
        return stored ? String(stored) : String();
    }

    duint moduleBaseFromDatabase(JSON root)
    {
        return (duint)json_hex_value(json_object_get(root, "base"));
    }

    bool reopenDatabase(const String & dbPath, const String & modulePath, duint base, String & error)
    {
        if(modulePath.empty() || !FileExists(modulePath.c_str()))
        {
            error = "The database has no mapped module. Pass --file.";
            return false;
        }
        if(!DbgOpenStaticSession(modulePath.c_str(), base))
        {
            error = "Failed to open the module for the database.";
            return false;
        }
        String tempPath;
        JSON saved = nullptr;
        if(!materializeDatabase(dbPath, tempPath, saved, error))
            return false;
        json_decref(saved);
        DbLoad(DbLoadSaveType::All, tempPath.c_str());
        DeleteFileW(StringUtils::Utf8ToUtf16(tempPath).c_str());
        return true;
    }

    bool refreshMappedAnalysis()
    {
        char moduleName[MAX_MODULE_SIZE] = "";
        if(!ModNameFromAddr(dbgdebuggedbase(), moduleName, true))
            return false;
        auto cfanal = StringUtils::sprintf("cfanal \"%s\", exception", moduleName);
        auto xrefs = StringUtils::sprintf("analxrefs \"%s\"", moduleName);
        return cmddirectexec(cfanal.c_str()) && cmddirectexec(xrefs.c_str());
    }
}

static String defaultExportPath(const String & db)
{
    String out = db;
    auto slash = out.find_last_of("\\/");
    auto dot = out.rfind('.');
    if(dot != String::npos && (slash == String::npos || dot > slash))
        out.resize(dot);
    return out + ".json";
}

static int runAnalyzeBody(int argc, const char* const* argv)
{
    AnalyzeOptions options;
    String error;
    if(!parseAnalyzeOptions(argc, argv, options, error))
    {
        puts(error.c_str());
        return error.rfind("Usage:", 0) == 0 ? 0 : 3;
    }
    if(!FileExists(options.file.c_str()))
    {
        printf("File does not exist: %s\n", options.file.c_str());
        return 3;
    }

    String modeUsed;
    if(!openSession(options, modeUsed))
    {
        puts("Failed to open the file for analysis.");
        return 3;
    }
    if(!refreshMappedAnalysis())
    {
        puts("Analysis failed.");
        return 1;
    }
    if(!options.script.empty() && !runScriptLines(options.script, error))
    {
        puts(error.c_str());
        return 2;
    }
    if(!options.db.empty() && !DbSave(DbLoadSaveType::All, options.db.c_str(), true))
    {
        puts("Failed to write the database.");
        return 1;
    }
    if(!options.out.empty() && !AnalysisExportWrite(options.out.c_str(), modeUsed.c_str()))
        return 1;

    printf("analyze complete (%s)\n", modeUsed.c_str());
    return 0;
}

static bool takeFlag(int & index, int argc, const char* const* argv, String & value)
{
    if(index + 1 >= argc)
        return false;
    value = argv[++index];
    return true;
}

static int runExportCommand(int argc, const char* const* argv)
{
    String db;
    String file;
    String out;
    String format = "json";
    for(int i = 0; i < argc; i++)
    {
        String arg = argv[i];
        if(arg == "--db")
        {
            if(!takeFlag(i, argc, argv, db))
            {
                puts("--db requires a path.");
                return 3;
            }
        }
        else if(arg == "--file")
        {
            if(!takeFlag(i, argc, argv, file))
            {
                puts("--file requires a path.");
                return 3;
            }
        }
        else if(arg == "--out")
        {
            if(!takeFlag(i, argc, argv, out))
            {
                puts("--out requires a path.");
                return 3;
            }
        }
        else if(arg == "--format")
        {
            if(!takeFlag(i, argc, argv, format))
            {
                puts("--format requires json.");
                return 3;
            }
        }
        else if(arg == "--help" || arg == "-h")
        {
            puts("Usage: x64dbg-headless export --db <path> [--file <path>] [--out report.json] [--format json]");
            return 0;
        }
        else
        {
            printf("Unknown export option: %s\n", arg.c_str());
            return 3;
        }
    }
    if(db.empty())
    {
        puts("--db is required.");
        return 3;
    }
    if(format != "json")
    {
        puts("--format must be json.");
        return 3;
    }
    if(!FileExists(db.c_str()))
    {
        printf("File does not exist: %s\n", db.c_str());
        return 3;
    }
    if(out.empty())
        out = defaultExportPath(db);

    String error;
    String tempPath;
    JSON root = nullptr;
    if(!materializeDatabase(db, tempPath, root, error))
    {
        puts(error.c_str());
        return 3;
    }
    String module = modulePathFromDatabase(root, file);
    duint base = moduleBaseFromDatabase(root);
    bool haveFile = !module.empty() && FileExists(module.c_str());
    if(!haveFile)
    {
        bool wrote = AnalysisExportWriteDatabase(out.c_str(), root);
        json_decref(root);
        DeleteFileW(StringUtils::Utf8ToUtf16(tempPath).c_str());
        if(!wrote)
            return 1;
        puts("export complete (database)");
        return 0;
    }

    json_decref(root);
    if(!DbgOpenStaticSession(module.c_str(), base))
    {
        DeleteFileW(StringUtils::Utf8ToUtf16(tempPath).c_str());
        puts("Failed to open the module for the database.");
        return 3;
    }
    DbLoad(DbLoadSaveType::All, tempPath.c_str());
    DeleteFileW(StringUtils::Utf8ToUtf16(tempPath).c_str());
    if(!refreshMappedAnalysis())
    {
        puts("Analysis failed.");
        return 1;
    }
    if(!AnalysisExportWrite(out.c_str(), "static"))
        return 1;
    puts("export complete (static)");
    return 0;
}

static int runScriptCommand(int argc, const char* const* argv)
{
    String db;
    String file;
    String script;
    String out;
    bool readOnly = false;
    for(int i = 0; i < argc; i++)
    {
        String arg = argv[i];
        if(arg == "--db")
        {
            if(!takeFlag(i, argc, argv, db))
            {
                puts("--db requires a path.");
                return 3;
            }
        }
        else if(arg == "--script")
        {
            if(!takeFlag(i, argc, argv, script))
            {
                puts("--script requires a path.");
                return 3;
            }
        }
        else if(arg == "--file")
        {
            if(!takeFlag(i, argc, argv, file))
            {
                puts("--file requires a path.");
                return 3;
            }
        }
        else if(arg == "--out")
        {
            if(!takeFlag(i, argc, argv, out))
            {
                puts("--out requires a path.");
                return 3;
            }
        }
        else if(arg == "--read-only")
            readOnly = true;
        else if(arg == "--help" || arg == "-h")
        {
            puts("Usage: x64dbg-headless script --db <path> --script <file> [--file <path>] [--out report.json] [--read-only]");
            return 0;
        }
        else
        {
            printf("Unknown script option: %s\n", arg.c_str());
            return 3;
        }
    }
    if(db.empty() || script.empty())
    {
        puts("--db and --script are required.");
        return 3;
    }
    if(!FileExists(db.c_str()))
    {
        printf("File does not exist: %s\n", db.c_str());
        return 3;
    }

    String error;
    String tempPath;
    JSON root = nullptr;
    if(!materializeDatabase(db, tempPath, root, error))
    {
        puts(error.c_str());
        return 3;
    }
    String module = modulePathFromDatabase(root, file);
    duint base = moduleBaseFromDatabase(root);
    json_decref(root);
    DeleteFileW(StringUtils::Utf8ToUtf16(tempPath).c_str());
    if(!reopenDatabase(db, module, base, error))
    {
        puts(error.c_str());
        return 3;
    }
    // Same state as export: blocks and edges exist only after cfanal runs.
    if(!refreshMappedAnalysis())
    {
        puts("Analysis failed.");
        return 1;
    }
    if(!runScriptLines(script, error))
    {
        puts(error.c_str());
        return 2;
    }
    // Like analyzeHeadless -process, changes are saved unless --read-only.
    if(!readOnly && !DbSave(DbLoadSaveType::All, db.c_str(), true))
    {
        puts("Failed to write the database.");
        return 1;
    }
    if(!out.empty() && !AnalysisExportWrite(out.c_str(), "static"))
        return 1;
    puts("script complete");
    return 0;
}

namespace HeadlessBatch
{
    bool OpenSuspended(const String & file, const String & arguments)
    {
        return openSuspended(file, arguments);
    }

    bool CanLaunchNative(const String & file)
    {
        return canLaunchNative(file);
    }

    bool RunScriptLines(const String & script, String & error)
    {
        return runScriptLines(script, error);
    }

    bool RefreshAnalysis()
    {
        return refreshMappedAnalysis();
    }
}

int RunAnalyzeCommand(int argc, const char* const* argv)
{
    // export and script reopen the image from the path and base saved here.
    DbSetSaveImageIdentity(true);
    if(argc < 1)
    {
        puts("Usage: x64dbg-headless analyze|export|script|run ...");
        return 3;
    }
    String verb = argv[0];
    if(verb == "export")
        return runExportCommand(argc - 1, argv + 1);
    if(verb == "script")
        return runScriptCommand(argc - 1, argv + 1);
    if(verb == "run")
        return RunDynamicCommand(argc - 1, argv + 1);
    if(verb != "analyze")
    {
        printf("Unknown command: %s\n", verb.c_str());
        return 3;
    }
    return runAnalyzeBody(argc - 1, argv + 1);
}
