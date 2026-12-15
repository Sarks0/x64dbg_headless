#pragma once

// Portable pieces of "headless.exe serve": option parsing, listen policy,
// tokens, base64, work-directory paths, the run request and the host-side GUI
// state plugins use (menus and the reference view). No Windows dependency, so
// it builds and is unit-tested on any host. See docs/developers/headless-serve.md.

#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <vector>

namespace Serve
{
    struct Endpoint
    {
        enum Kind
        {
            Tcp,
            Pipe
        };

        Kind kind = Tcp;
        std::string host;     // Tcp: an IPv4 or IPv6 literal (no brackets)
        uint16_t port = 0;    // Tcp
        std::string pipeName; // Pipe: the name under \\.\pipe (no separators)
        std::string text;     // as given on the command line
    };

    // "tcp:HOST:PORT", "tcp:[IPV6]:PORT" or "pipe:NAME". "localhost" becomes
    // 127.0.0.1. Host names are not resolved: a listener binds an address.
    bool ParseEndpoint(const std::string & text, Endpoint & out, std::string & error);

    enum HostClass
    {
        Loopback,
        Wildcard,
        Remote
    };

    HostClass ClassifyHost(const std::string & host);

    // Pipes need nothing: their DACL limits clients. TCP, including loopback,
    // needs a token, because any local account can connect to 127.0.0.1.
    // A wildcard address is always refused. Any other address also needs allowRemote.
    bool CheckListenPolicy(const Endpoint & endpoint, bool haveToken, bool allowRemote, std::string & error);

    // 16 to 256 printable ASCII characters, no spaces.
    bool ValidToken(const std::string & token, std::string & error);
    bool TokenEquals(const std::string & expected, const std::string & given);
    // The first line of a token file, without surrounding white space.
    std::string TokenFromFileText(const std::string & text);

    std::string Base64Encode(const std::string & data);
    // Strict: padding required, no white space, no other characters.
    bool Base64Decode(const std::string & text, std::string & out);

    // A path inside the work directory: relative, '/' or '\' separated, no
    // empty, "." or ".." components, no drive, stream (':') or device names,
    // and no component ending in a dot or space. Returns it '\' separated.
    bool SafeRelativePath(const std::string & path, std::string & normalized, std::string & error);

    // One argument quoted so that CommandLineToArgvW returns it unchanged.
    std::string QuoteArgument(const std::string & arg);
    std::string JoinCommandLine(const std::vector<std::string> & args);

    struct ServeOptions
    {
        std::vector<Endpoint> listen;
        std::string tokenFile;
        bool allowRemote = false;
        std::string workDir;
        std::string logFile;
        std::string name = "default";
        bool stop = false;
        bool noPlugins = false;
        bool help = false;
    };

    extern const char* const ServeUsage;

    // args are the words after "serve".
    bool ParseServeArgs(const std::vector<std::string> & args, ServeOptions & out, std::string & error);
    // Letters, digits, '.', '_' and '-', 1 to 64 characters.
    bool ValidInstanceName(const std::string & name);

    // The protocol's "run" request, checked before a child is started.
    struct RunRequest
    {
        std::string file;             // relative to the work directory, or absolute
        std::string arguments;
        uint64_t timeoutSeconds = 0;  // 0: the run command's default
        bool hide = false;
        bool dump = false;
        uint64_t dumpLimitMiB = 0;    // 0: default
        bool analysis = false;
        std::vector<std::string> traceApi; // each a --trace-api value
        uint64_t traceMaxHits = 0;    // 0: default
        uint64_t watchdogSeconds = 0; // 0: default
    };

    // The words after "run" for one run, writing everything under runDir.
    std::vector<std::string> BuildRunArguments(const RunRequest & request, const std::string & samplePath, const std::string & runDir);

    // Menu handles handed to plugins. Every menu and entry gets its own id, as
    // the GUI does, so a plugin's handles never collide with another's.
    class MenuIds
    {
    public:
        int next();

    private:
        std::mutex mLock;
        int mNext = 0x1000;
    };

    // The reference view ("findall", "strref", plugins' GuiReference* calls)
    // kept as a table, so "ref.count()" and "ref.addr()" work and clients can
    // read the results.
    class ReferenceTable
    {
    public:
        void initialize(const std::string & name);
        void addColumn(const std::string & title);
        void deleteAllColumns();
        void setRowCount(int rows);
        void setCell(int row, int col, const std::string & text);
        int rowCount();
        // False when the cell does not exist.
        bool cell(int row, int col, std::string & text);

        struct Snapshot
        {
            std::string name;
            std::vector<std::string> columns;
            std::vector<std::vector<std::string>> rows;
            size_t totalRows = 0;
        };
        Snapshot snapshot(size_t offset, size_t limit);

    private:
        static const int MaxRows = 10000000;
        static const int MaxColumns = 64;
        std::mutex mLock;
        std::string mName;
        std::vector<std::string> mColumns;
        // Sparse: a search can declare millions of rows and fill a few.
        std::vector<std::map<int, std::string>> mCells;
        int mRows = 0;
    };
}
