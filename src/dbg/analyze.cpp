#include "analyze.h"

#include "analysisexport.h"
#include "command.h"
#include "console.h"
#include "database.h"
#include "debugger.h"
#include "filehelper.h"
#include "filememory.h"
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
            if(GetTickCount() - started > 10000)
                return false;
            Sleep(10);
        }
        while(dbgisrunning())
        {
            if(GetTickCount() - started > 30000)
                return false;
            Sleep(10);
        }
        return bIsDebugging;
    }

    bool openSuspended(const String & file)
    {
        auto command = StringUtils::sprintf("init \"%s\"", escapeArg(file).c_str());
        if(!cmddirectexec(command.c_str()))
            return false;
        return waitUntilPaused();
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
        if(options.mode == "auto")
        {
            modeUsed = "suspended";
            return openSuspended(options.file);
        }
        return false;
    }
}

int RunAnalyzeCommand(int argc, const char* const* argv)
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

    char moduleName[MAX_MODULE_SIZE] = "";
    if(!ModNameFromAddr(dbgdebuggedbase(), moduleName, true))
    {
        puts("The module did not register.");
        return 1;
    }

    auto cfanal = StringUtils::sprintf("cfanal \"%s\", exception", moduleName);
    auto xrefs = StringUtils::sprintf("analxrefs \"%s\"", moduleName);
    if(!cmddirectexec(cfanal.c_str()) || !cmddirectexec(xrefs.c_str()))
    {
        puts("Analysis failed.");
        return 1;
    }

    if(!options.script.empty())
    {
        // Run the file as debugger commands. The GUI script view is not available
        // in this batch path, and post-processing scripts are straight command lists.
        String text;
        if(!FileHelper::ReadAllText(options.script, text))
        {
            printf("Could not read script %s\n", options.script.c_str());
            return 2;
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
                    puts("Script failed.");
                    return 2;
                }
                line.clear();
            }
            else
                line.push_back(ch);
        }
        if(!line.empty() && !runLine(line))
        {
            puts("Script failed.");
            return 2;
        }
    }

    if(!options.db.empty())
        DbSave(DbLoadSaveType::All, options.db.c_str(), true);

    if(!options.out.empty() && !AnalysisExportWrite(options.out.c_str(), modeUsed.c_str()))
        return 1;

    printf("analyze complete (%s)\n", modeUsed.c_str());
    return 0;
}
