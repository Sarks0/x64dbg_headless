#include "servecore.h"

#include <cctype>
#include <cstring>

namespace Serve
{
    namespace
    {
        bool parsePort(const std::string & text, uint16_t & out)
        {
            if(text.empty() || text.size() > 5)
                return false;
            unsigned value = 0;
            for(char ch : text)
            {
                if(ch < '0' || ch > '9')
                    return false;
                value = value * 10 + unsigned(ch - '0');
            }
            if(value == 0 || value > 65535)
                return false;
            out = (uint16_t)value;
            return true;
        }

        bool isIpv4(const std::string & host)
        {
            int parts = 0;
            size_t i = 0;
            while(true)
            {
                size_t start = i;
                unsigned value = 0;
                while(i < host.size() && host[i] >= '0' && host[i] <= '9')
                {
                    value = value * 10 + unsigned(host[i] - '0');
                    if(i - start >= 3 || value > 255)
                        return false;
                    i++;
                }
                if(i == start)
                    return false;
                if(i - start > 1 && host[start] == '0')
                    return false; // no octal-looking parts
                parts++;
                if(i == host.size())
                    break;
                if(host[i] != '.' || parts == 4)
                    return false;
                i++;
            }
            return parts == 4;
        }

        bool isIpv6(const std::string & host)
        {
            if(host.empty() || host.size() > 45)
                return false;
            int colons = 0;
            for(char ch : host)
            {
                if(ch == ':')
                    colons++;
                else if(!isxdigit((unsigned char)ch) && ch != '.')
                    return false;
            }
            return colons >= 2;
        }

        bool validPipeName(const std::string & name)
        {
            if(name.empty() || name.size() > 200)
                return false;
            for(char ch : name)
            {
                if(!isalnum((unsigned char)ch) && ch != '.' && ch != '_' && ch != '-')
                    return false;
            }
            return true;
        }

        std::string upper(std::string text)
        {
            for(auto & ch : text)
                ch = (char)toupper((unsigned char)ch);
            return text;
        }

        bool reservedDeviceName(const std::string & component)
        {
            // "NUL", "CON.txt" and "com1.log" all open the device.
            std::string base = upper(component.substr(0, component.find('.')));
            static const char* const names[] = { "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$" };
            for(auto name : names)
            {
                if(base == name)
                    return true;
            }
            if(base.size() == 4 && (base.compare(0, 3, "COM") == 0 || base.compare(0, 3, "LPT") == 0) && base[3] >= '0' && base[3] <= '9')
                return true;
            return false;
        }

        bool parseIpv4Tail(const std::string & text, uint16_t & hi, uint16_t & lo)
        {
            unsigned parts[4] = {};
            size_t i = 0;
            for(int part = 0; part < 4; part++)
            {
                if(i >= text.size() || text[i] < '0' || text[i] > '9')
                    return false;
                unsigned value = 0;
                int digits = 0;
                while(i < text.size() && text[i] >= '0' && text[i] <= '9')
                {
                    value = value * 10 + unsigned(text[i] - '0');
                    digits++;
                    i++;
                    if(value > 255 || digits > 3)
                        return false;
                }
                if(digits > 1 && text[i - digits] == '0')
                    return false;
                parts[part] = value;
                if(part < 3)
                {
                    if(i >= text.size() || text[i] != '.')
                        return false;
                    i++;
                }
            }
            if(i != text.size())
                return false;
            hi = (uint16_t)((parts[0] << 8) | parts[1]);
            lo = (uint16_t)((parts[2] << 8) | parts[3]);
            return true;
        }

        bool parseHextet(const std::string & text, uint16_t & out)
        {
            if(text.empty() || text.size() > 4)
                return false;
            unsigned value = 0;
            for(char ch : text)
            {
                int digit = -1;
                if(ch >= '0' && ch <= '9')
                    digit = ch - '0';
                else if(ch >= 'a' && ch <= 'f')
                    digit = ch - 'a' + 10;
                else if(ch >= 'A' && ch <= 'F')
                    digit = ch - 'A' + 10;
                if(digit < 0)
                    return false;
                value = (value << 4) | (unsigned)digit;
            }
            out = (uint16_t)value;
            return true;
        }

        bool parseIpv6Side(const std::string & text, uint16_t* groups, int & count)
        {
            count = 0;
            if(text.empty())
                return true;
            size_t i = 0;
            while(i <= text.size())
            {
                size_t colon = text.find(':', i);
                std::string token = text.substr(i, colon == std::string::npos ? std::string::npos : colon - i);
                if(token.find('.') != std::string::npos)
                {
                    if(colon != std::string::npos || count + 2 > 8)
                        return false;
                    return parseIpv4Tail(token, groups[count], groups[count + 1]) && (count += 2, true);
                }
                if(count >= 8 || !parseHextet(token, groups[count]))
                    return false;
                count++;
                if(colon == std::string::npos)
                    break;
                i = colon + 1;
            }
            return true;
        }

        // True when the text is an IPv6 literal whose 16 address bytes are zero
        // (::0, 0::, and the fully written form all bind every interface).
        bool ipv6Unspecified(const std::string & host)
        {
            if(host.find(':') == std::string::npos)
                return false;
            if(host.find("::") != host.rfind("::"))
                return false;
            std::string left = host;
            std::string right;
            bool compressed = false;
            size_t gap = host.find("::");
            if(gap != std::string::npos)
            {
                compressed = true;
                left = host.substr(0, gap);
                right = host.substr(gap + 2);
            }
            uint16_t head[8] = {};
            uint16_t tail[8] = {};
            int headCount = 0;
            int tailCount = 0;
            if(!parseIpv6Side(left, head, headCount) || (compressed && !parseIpv6Side(right, tail, tailCount)))
                return false;
            if(!compressed && headCount != 8)
                return false;
            if(compressed && headCount + tailCount > 8)
                return false;
            for(int i = 0; i < headCount; i++)
            {
                if(head[i])
                    return false;
            }
            for(int i = 0; i < tailCount; i++)
            {
                if(tail[i])
                    return false;
            }
            return true;
        }

        bool ipv6Loopback(const std::string & host)
        {
            if(host.find(':') == std::string::npos || ipv6Unspecified(host))
                return false;
            size_t gap = host.find("::");
            if(gap != host.rfind("::"))
                return false;
            std::string left = host;
            std::string right;
            bool compressed = false;
            if(gap != std::string::npos)
            {
                compressed = true;
                left = host.substr(0, gap);
                right = host.substr(gap + 2);
            }
            uint16_t head[8] = {};
            uint16_t tail[8] = {};
            int headCount = 0;
            int tailCount = 0;
            if(!parseIpv6Side(left, head, headCount) || (compressed && !parseIpv6Side(right, tail, tailCount)))
                return false;
            if(!compressed && headCount != 8)
                return false;
            if(compressed && headCount + tailCount > 8)
                return false;
            uint16_t groups[8] = {};
            int at = 0;
            for(int i = 0; i < headCount; i++)
                groups[at++] = head[i];
            if(compressed)
                at += 8 - headCount - tailCount;
            for(int i = 0; i < tailCount; i++)
                groups[at++] = tail[i];
            for(int i = 0; i < 7; i++)
            {
                if(groups[i])
                    return false;
            }
            return groups[7] == 1;
        }

        int base64Value(char ch)
        {
            if(ch >= 'A' && ch <= 'Z')
                return ch - 'A';
            if(ch >= 'a' && ch <= 'z')
                return ch - 'a' + 26;
            if(ch >= '0' && ch <= '9')
                return ch - '0' + 52;
            if(ch == '+')
                return 62;
            if(ch == '/')
                return 63;
            return -1;
        }
    }

    bool ParseEndpoint(const std::string & text, Endpoint & out, std::string & error)
    {
        out = Endpoint();
        out.text = text;
        if(text.compare(0, 5, "pipe:") == 0)
        {
            out.kind = Endpoint::Pipe;
            out.pipeName = text.substr(5);
            if(!validPipeName(out.pipeName))
            {
                error = "a pipe name is 1 to 200 letters, digits, '.', '_' or '-': " + text;
                return false;
            }
            return true;
        }
        if(text.compare(0, 4, "tcp:") != 0)
        {
            error = "a listen address starts with tcp: or pipe: " + text;
            return false;
        }
        out.kind = Endpoint::Tcp;
        std::string rest = text.substr(4);
        std::string host;
        std::string port;
        if(!rest.empty() && rest[0] == '[')
        {
            auto close = rest.find(']');
            if(close == std::string::npos || close + 1 >= rest.size() || rest[close + 1] != ':')
            {
                error = "expected tcp:[ADDRESS]:PORT: " + text;
                return false;
            }
            host = rest.substr(1, close - 1);
            port = rest.substr(close + 2);
            if(!isIpv6(host))
            {
                error = "not an IPv6 address: " + host;
                return false;
            }
        }
        else
        {
            auto colon = rest.rfind(':');
            if(colon == std::string::npos)
            {
                error = "expected tcp:ADDRESS:PORT: " + text;
                return false;
            }
            host = rest.substr(0, colon);
            port = rest.substr(colon + 1);
            if(host == "localhost")
                host = "127.0.0.1";
            if(host != "*" && !isIpv4(host))
            {
                error = "not an IPv4 address (put IPv6 in brackets; host names are not resolved): " + host;
                return false;
            }
        }
        if(!parsePort(port, out.port))
        {
            error = "a port is a number from 1 to 65535: " + text;
            return false;
        }
        out.host = host;
        return true;
    }

    HostClass ClassifyHost(const std::string & host)
    {
        if(host.empty() || host == "*")
            return Wildcard;
        if(host == "0.0.0.0" || ipv6Unspecified(host))
            return Wildcard;
        if(host == "::1" || ipv6Loopback(host) || (isIpv4(host) && host.compare(0, 4, "127.") == 0))
            return Loopback;
        return Remote;
    }

    bool CheckListenPolicy(const Endpoint & endpoint, bool haveToken, bool allowRemote, std::string & error)
    {
        if(endpoint.kind == Endpoint::Pipe)
            return true;
        switch(ClassifyHost(endpoint.host))
        {
        case Loopback:
            if(!haveToken)
            {
                error = endpoint.text + " accepts every local account: a token (--token-file or X64DBG_HEADLESS_TOKEN) is required. A named pipe does not need one.";
                return false;
            }
            return true;
        case Wildcard:
            error = "refusing to listen on every interface (" + endpoint.text + "): name the interface's address";
            return false;
        default:
            if(!allowRemote)
            {
                error = endpoint.text + " is not a loopback address: add --allow-remote to accept connections from other hosts";
                return false;
            }
            if(!haveToken)
            {
                error = endpoint.text + " is not a loopback address: a token (--token-file or X64DBG_HEADLESS_TOKEN) is required";
                return false;
            }
            return true;
        }
    }

    bool ValidToken(const std::string & token, std::string & error)
    {
        if(token.size() < 16 || token.size() > 256)
        {
            error = "a token is 16 to 256 characters";
            return false;
        }
        for(char ch : token)
        {
            if(ch <= ' ' || ch > '~')
            {
                error = "a token is printable ASCII without spaces";
                return false;
            }
        }
        return true;
    }

    bool TokenEquals(const std::string & expected, const std::string & given)
    {
        // Time depends only on the expected token's length.
        unsigned char diff = expected.size() == given.size() ? 0 : 1;
        for(size_t i = 0; i < expected.size(); i++)
        {
            unsigned char other = i < given.size() ? (unsigned char)given[i] : 0;
            diff |= (unsigned char)expected[i] ^ other;
        }
        return diff == 0;
    }

    std::string TokenFromFileText(const std::string & text)
    {
        size_t start = 0;
        if(text.size() >= 3 && (unsigned char)text[0] == 0xEF && (unsigned char)text[1] == 0xBB && (unsigned char)text[2] == 0xBF)
            start = 3;
        size_t end = text.find_first_of("\r\n", start);
        std::string line = text.substr(start, end == std::string::npos ? std::string::npos : end - start);
        size_t first = line.find_first_not_of(" \t");
        if(first == std::string::npos)
            return std::string();
        size_t last = line.find_last_not_of(" \t");
        return line.substr(first, last - first + 1);
    }

    std::string Base64Encode(const std::string & data)
    {
        static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        std::string out;
        out.reserve((data.size() + 2) / 3 * 4);
        size_t i = 0;
        for(; i + 3 <= data.size(); i += 3)
        {
            uint32_t v = ((unsigned char)data[i] << 16) | ((unsigned char)data[i + 1] << 8) | (unsigned char)data[i + 2];
            out.push_back(alphabet[(v >> 18) & 63]);
            out.push_back(alphabet[(v >> 12) & 63]);
            out.push_back(alphabet[(v >> 6) & 63]);
            out.push_back(alphabet[v & 63]);
        }
        size_t left = data.size() - i;
        if(left)
        {
            uint32_t v = (unsigned char)data[i] << 16;
            if(left == 2)
                v |= (unsigned char)data[i + 1] << 8;
            out.push_back(alphabet[(v >> 18) & 63]);
            out.push_back(alphabet[(v >> 12) & 63]);
            out.push_back(left == 2 ? alphabet[(v >> 6) & 63] : '=');
            out.push_back('=');
        }
        return out;
    }

    bool Base64Decode(const std::string & text, std::string & out)
    {
        out.clear();
        if(text.size() % 4)
            return false;
        out.reserve(text.size() / 4 * 3);
        for(size_t i = 0; i < text.size(); i += 4)
        {
            bool last = i + 4 == text.size();
            int a = base64Value(text[i]);
            int b = base64Value(text[i + 1]);
            if(a < 0 || b < 0)
                return false;
            if(last && text[i + 2] == '=')
            {
                if(text[i + 3] != '=' || (b & 15))
                    return false;
                out.push_back((char)((a << 2) | (b >> 4)));
                return true;
            }
            int c = base64Value(text[i + 2]);
            if(c < 0)
                return false;
            if(last && text[i + 3] == '=')
            {
                if(c & 3)
                    return false;
                out.push_back((char)((a << 2) | (b >> 4)));
                out.push_back((char)(((b & 15) << 4) | (c >> 2)));
                return true;
            }
            int d = base64Value(text[i + 3]);
            if(d < 0)
                return false;
            out.push_back((char)((a << 2) | (b >> 4)));
            out.push_back((char)(((b & 15) << 4) | (c >> 2)));
            out.push_back((char)(((c & 3) << 6) | d));
        }
        return true;
    }

    bool SafeRelativePath(const std::string & path, std::string & normalized, std::string & error)
    {
        normalized.clear();
        if(path.empty() || path.size() > 512)
        {
            error = "a path is 1 to 512 characters";
            return false;
        }
        if(path[0] == '/' || path[0] == '\\')
        {
            error = "the path must be relative to the work directory";
            return false;
        }
        std::string component;
        auto finish = [&]() -> bool
        {
            if(component.empty() || component == "." || component == "..")
            {
                error = "empty, '.' and '..' path components are not allowed";
                return false;
            }
            char tail = component.back();
            if(tail == '.' || tail == ' ')
            {
                error = "a path component cannot end in '.' or a space";
                return false;
            }
            if(reservedDeviceName(component))
            {
                error = "device names such as NUL or COM1 are not allowed";
                return false;
            }
            if(!normalized.empty())
                normalized.push_back('\\');
            normalized += component;
            component.clear();
            return true;
        };
        for(char ch : path)
        {
            if(ch == '/' || ch == '\\')
            {
                if(!finish())
                    return false;
                continue;
            }
            if((unsigned char)ch < 0x20 || strchr(":*?\"<>|", ch))
            {
                error = "the path contains a character Windows does not allow (or ':' for a drive or stream)";
                return false;
            }
            component.push_back(ch);
        }
        return finish();
    }

    std::string QuoteArgument(const std::string & arg)
    {
        if(!arg.empty() && arg.find_first_of(" \t\n\v\"") == std::string::npos)
            return arg;
        std::string out = "\"";
        size_t backslashes = 0;
        for(char ch : arg)
        {
            if(ch == '\\')
            {
                backslashes++;
                continue;
            }
            if(ch == '"')
            {
                out.append(backslashes * 2 + 1, '\\');
                out.push_back('"');
            }
            else
            {
                out.append(backslashes, '\\');
                out.push_back(ch);
            }
            backslashes = 0;
        }
        out.append(backslashes * 2, '\\');
        out.push_back('"');
        return out;
    }

    std::string JoinCommandLine(const std::vector<std::string> & args)
    {
        std::string out;
        for(const auto & arg : args)
        {
            if(!out.empty())
                out.push_back(' ');
            out += QuoteArgument(arg);
        }
        return out;
    }

    const char* const ServeUsage =
        "Usage: headless serve [--listen tcp:ADDRESS:PORT|pipe:NAME]... [--token-file <file>]\n"
        "                      [--allow-remote] [--workdir <dir>] [--log <file>] [--name <instance>]\n"
        "                      [--no-plugins]\n"
        "       headless serve --stop [--name <instance>]\n"
        "Keeps the debugger running in the background with plugins loaded. Each --listen\n"
        "accepts one JSON-lines client at a time (docs/developers/headless-serve.md).\n"
        "The token may also come from the X64DBG_HEADLESS_TOKEN environment variable.";

    bool ValidInstanceName(const std::string & name)
    {
        if(name.empty() || name.size() > 64)
            return false;
        for(char ch : name)
        {
            if(!isalnum((unsigned char)ch) && ch != '.' && ch != '_' && ch != '-')
                return false;
        }
        return true;
    }

    bool ParseServeArgs(const std::vector<std::string> & args, ServeOptions & out, std::string & error)
    {
        out = ServeOptions();
        for(size_t i = 0; i < args.size(); i++)
        {
            const std::string & arg = args[i];
            auto take = [&](std::string & value) -> bool
            {
                if(i + 1 >= args.size() || args[i + 1].empty())
                {
                    error = arg + " requires a value.";
                    return false;
                }
                value = args[++i];
                return true;
            };
            if(arg == "--listen")
            {
                std::string text;
                if(!take(text))
                    return false;
                Endpoint endpoint;
                if(!ParseEndpoint(text, endpoint, error))
                    return false;
                for(const auto & existing : out.listen)
                {
                    if(existing.kind == endpoint.kind && existing.host == endpoint.host && existing.port == endpoint.port && existing.pipeName == endpoint.pipeName)
                    {
                        error = "listed twice: " + text;
                        return false;
                    }
                }
                out.listen.push_back(endpoint);
            }
            else if(arg == "--token-file")
            {
                if(!take(out.tokenFile))
                    return false;
            }
            else if(arg == "--workdir")
            {
                if(!take(out.workDir))
                    return false;
            }
            else if(arg == "--log")
            {
                if(!take(out.logFile))
                    return false;
            }
            else if(arg == "--name")
            {
                if(!take(out.name))
                    return false;
                if(!ValidInstanceName(out.name))
                {
                    error = "--name is 1 to 64 letters, digits, '.', '_' or '-'.";
                    return false;
                }
            }
            else if(arg == "--allow-remote")
                out.allowRemote = true;
            else if(arg == "--stop")
                out.stop = true;
            else if(arg == "--no-plugins")
                out.noPlugins = true;
            else if(arg == "-userdir")
            {
                // A host option handled before start-up.
                std::string ignored;
                if(!take(ignored))
                    return false;
            }
            else if(arg.compare(0, 9, "-userdir=") == 0)
                continue;
            else if(arg == "--help" || arg == "-h")
            {
                out.help = true;
                return true;
            }
            else
            {
                error = "Unknown serve option: " + arg;
                return false;
            }
        }
        if(out.stop && (!out.listen.empty() || !out.tokenFile.empty() || !out.workDir.empty() || !out.logFile.empty() || out.allowRemote || out.noPlugins))
        {
            error = "--stop takes only --name.";
            return false;
        }
        return true;
    }

    std::vector<std::string> BuildRunArguments(const RunRequest & request, const std::string & samplePath, const std::string & runDir)
    {
        std::vector<std::string> args;
        auto add = [&](const char* option, const std::string & value)
        {
            args.push_back(option);
            args.push_back(value);
        };
        add("--file", samplePath);
        if(!request.arguments.empty())
            add("--args", request.arguments);
        add("--out", runDir + "\\report.json");
        add("--db", runDir + "\\session.dd");
        if(request.timeoutSeconds)
            add("--timeout", std::to_string(request.timeoutSeconds));
        if(request.dump)
            add("--dump-dir", runDir + "\\dumps");
        if(request.dumpLimitMiB)
            add("--dump-limit", std::to_string(request.dumpLimitMiB));
        if(request.analysis)
            add("--analysis-out", runDir + "\\analysis.json");
        for(const auto & spec : request.traceApi)
            add("--trace-api", spec);
        if(request.traceMaxHits)
            add("--trace-max-hits", std::to_string(request.traceMaxHits));
        if(request.hide)
            args.push_back("--hide");
        if(request.watchdogSeconds)
            add("--watchdog", std::to_string(request.watchdogSeconds));
        return args;
    }

    int MenuIds::next()
    {
        std::lock_guard<std::mutex> lock(mLock);
        if(mNext >= 0x7FFFFFF0)
            mNext = 0x1000;
        return mNext++;
    }

    void ReferenceTable::initialize(const std::string & name)
    {
        std::lock_guard<std::mutex> lock(mLock);
        mName = name;
        mColumns.clear();
        mCells.clear();
        mRows = 0;
    }

    void ReferenceTable::addColumn(const std::string & title)
    {
        std::lock_guard<std::mutex> lock(mLock);
        if((int)mColumns.size() >= MaxColumns)
            return;
        mColumns.push_back(title);
        mCells.resize(mColumns.size());
    }

    void ReferenceTable::deleteAllColumns()
    {
        std::lock_guard<std::mutex> lock(mLock);
        mColumns.clear();
        mCells.clear();
        mRows = 0;
    }

    void ReferenceTable::setRowCount(int rows)
    {
        std::lock_guard<std::mutex> lock(mLock);
        if(rows < 0)
            rows = 0;
        if(rows > MaxRows)
            rows = MaxRows;
        mRows = rows;
        for(auto & column : mCells)
            column.erase(column.lower_bound(rows), column.end());
    }

    void ReferenceTable::setCell(int row, int col, const std::string & text)
    {
        std::lock_guard<std::mutex> lock(mLock);
        if(row < 0 || row >= mRows || col < 0 || col >= (int)mCells.size())
            return;
        if(text.empty())
            mCells[col].erase(row);
        else
            mCells[col][row] = text;
    }

    int ReferenceTable::rowCount()
    {
        std::lock_guard<std::mutex> lock(mLock);
        return mRows;
    }

    bool ReferenceTable::cell(int row, int col, std::string & text)
    {
        std::lock_guard<std::mutex> lock(mLock);
        text.clear();
        if(row < 0 || row >= mRows || col < 0 || col >= (int)mCells.size())
            return false;
        auto found = mCells[col].find(row);
        if(found != mCells[col].end())
            text = found->second;
        return true;
    }

    ReferenceTable::Snapshot ReferenceTable::snapshot(size_t offset, size_t limit)
    {
        std::lock_guard<std::mutex> lock(mLock);
        Snapshot result;
        result.name = mName;
        result.columns = mColumns;
        result.totalRows = (size_t)mRows;
        for(size_t row = offset; row < (size_t)mRows && result.rows.size() < limit; row++)
        {
            std::vector<std::string> values;
            values.reserve(mCells.size());
            for(auto & column : mCells)
            {
                auto found = column.find((int)row);
                values.push_back(found == column.end() ? std::string() : found->second);
            }
            result.rows.push_back(std::move(values));
        }
        return result;
    }
}
