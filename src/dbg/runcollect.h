#pragma once

// Portable parts of `headless run` collection (D3): API trace specs, string
// and structure decoding for trace arguments, dump selection and budgeting.
// No Windows headers, so src/dbg/tests/runcollect_test.cpp builds anywhere.

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace RunCollect
{
    // Values from winnt.h, repeated so this header stays portable.
    const uint32_t MemCommit = 0x1000;
    const uint32_t MemPrivate = 0x20000;
    const uint32_t MemMapped = 0x40000;
    const uint32_t MemImage = 0x1000000;
    const uint32_t PageNoAccess = 0x01;
    const uint32_t PageGuard = 0x100;
    const uint32_t PageExecuteMask = 0xF0; // EXECUTE, EXECUTE_READ, EXECUTE_READWRITE, EXECUTE_WRITECOPY

    inline std::string Lower(std::string text)
    {
        for(auto & ch : text)
            if(ch >= 'A' && ch <= 'Z')
                ch = char(ch - 'A' + 'a');
        return text;
    }

    inline std::string Trim(const std::string & text)
    {
        size_t begin = text.find_first_not_of(" \t\r\n");
        if(begin == std::string::npos)
            return std::string();
        size_t end = text.find_last_not_of(" \t\r\n");
        return text.substr(begin, end - begin + 1);
    }

    inline std::string BaseName(const std::string & path)
    {
        size_t slash = path.find_last_of("\\/");
        return slash == std::string::npos ? path : path.substr(slash + 1);
    }

    inline std::string Hex(uint64_t value)
    {
        char buffer[32];
        snprintf(buffer, sizeof(buffer), "0x%llx", (unsigned long long)value);
        return buffer;
    }

    struct ApiSpec
    {
        std::string module;   // as written: "kernel32" or "kernel32.dll"
        std::string function; // export name, or #ordinal
        std::string text() const
        {
            return module + "!" + function;
        }
    };

    // "module!function" or "module:function".
    inline bool ParseApiSpec(const std::string & raw, ApiSpec & out)
    {
        std::string text = Trim(raw);
        size_t split = text.find('!');
        if(split == std::string::npos)
            split = text.find(':');
        if(split == std::string::npos || split == 0 || split + 1 >= text.size())
            return false;
        ApiSpec spec;
        spec.module = Trim(text.substr(0, split));
        spec.function = Trim(text.substr(split + 1));
        if(spec.module.empty() || spec.function.empty())
            return false;
        if(spec.module.find_first_of("\\/:!\"") != std::string::npos)
            return false;
        if(spec.function.find_first_of(" \t,!:\"") != std::string::npos)
            return false;
        out = spec;
        return true;
    }

    // `@common`: calls that show what a sample does, chosen at the ntdll and
    // network layers so wrappers in kernel32/kernelbase all funnel into them.
    inline const std::vector<std::string> & CommonApis()
    {
        static const std::vector<std::string> apis =
        {
            "ntdll!LdrLoadDll",
            "ntdll!NtCreateUserProcess",
            "ntdll!NtCreateThreadEx",
            "ntdll!NtQueueApcThread",
            "ntdll!NtSetContextThread",
            "ntdll!NtWriteVirtualMemory",
            "ntdll!NtProtectVirtualMemory",
            "ntdll!NtCreateFile",
            "ntdll!NtCreateKey",
            "ntdll!NtSetValueKey",
            "ntdll!NtCreateMutant",
            "kernelbase!GetProcAddress",
            "kernelbase!IsDebuggerPresent",
            "ws2_32!connect",
            "ws2_32!getaddrinfo",
            "ws2_32!GetAddrInfoW",
            "dnsapi!DnsQuery_W",
            "wininet!InternetOpenUrlW",
            "wininet!InternetOpenUrlA",
            "wininet!InternetConnectW",
            "wininet!InternetConnectA",
            "wininet!HttpOpenRequestW",
            "wininet!HttpOpenRequestA",
            "winhttp!WinHttpConnect",
            "winhttp!WinHttpOpenRequest",
            "urlmon!URLDownloadToFileW",
            "urlmon!URLDownloadToFileA",
        };
        return apis;
    }

    // Append the comma-separated specs in `list` to `out`, expanding @common
    // and skipping duplicates (case-insensitive).
    inline bool AddApiList(const std::string & list, std::vector<ApiSpec> & out, std::string & error)
    {
        size_t start = 0;
        while(start <= list.size())
        {
            size_t comma = list.find(',', start);
            if(comma == std::string::npos)
                comma = list.size();
            std::string item = Trim(list.substr(start, comma - start));
            start = comma + 1;
            if(item.empty())
                continue;
            std::vector<std::string> items;
            if(item[0] == '@')
            {
                if(Lower(item) != "@common")
                {
                    error = "Unknown API preset: " + item;
                    return false;
                }
                items = CommonApis();
            }
            else
                items.push_back(item);
            for(const auto & entry : items)
            {
                ApiSpec spec;
                if(!ParseApiSpec(entry, spec))
                {
                    error = "Invalid API (expected module!function): " + entry;
                    return false;
                }
                bool duplicate = false;
                for(const auto & existing : out)
                    duplicate = duplicate || (Lower(existing.module) == Lower(spec.module) && existing.function == spec.function);
                if(!duplicate)
                    out.push_back(spec);
            }
        }
        return true;
    }

    // Does `specModule` ("kernel32" or "kernel32.dll") name the module whose
    // file name is `loadedName` ("KERNEL32.DLL")?
    inline bool ModuleMatches(const std::string & specModule, const std::string & loadedName)
    {
        std::string spec = Lower(specModule);
        std::string loaded = Lower(BaseName(loadedName));
        if(spec == loaded)
            return true;
        if(spec.find('.') != std::string::npos)
            return false;
        size_t dot = loaded.rfind('.');
        return dot != std::string::npos && loaded.substr(0, dot) == spec;
    }

    inline bool PlausibleChar(uint32_t ch)
    {
        if(ch == '\t' || ch == '\r' || ch == '\n')
            return true;
        if(ch < 0x20 || (ch >= 0x7F && ch < 0xA0))
            return false;
        return ch != 0xFFFE && ch != 0xFFFF;
    }

    inline void AppendUtf8(std::string & out, uint32_t ch)
    {
        if(ch < 0x80)
            out += char(ch);
        else if(ch < 0x800)
        {
            out += char(0xC0 | (ch >> 6));
            out += char(0x80 | (ch & 0x3F));
        }
        else if(ch < 0x10000)
        {
            out += char(0xE0 | (ch >> 12));
            out += char(0x80 | ((ch >> 6) & 0x3F));
            out += char(0x80 | (ch & 0x3F));
        }
        else
        {
            out += char(0xF0 | (ch >> 18));
            out += char(0x80 | ((ch >> 12) & 0x3F));
            out += char(0x80 | ((ch >> 6) & 0x3F));
            out += char(0x80 | (ch & 0x3F));
        }
    }

    // Convert `count` UTF-16LE code units to UTF-8. Fails on an unpaired
    // surrogate or an implausible character (control codes, noncharacters).
    inline bool Utf16ToUtf8(const uint8_t* data, size_t count, std::string & out)
    {
        std::string text;
        for(size_t i = 0; i < count; i++)
        {
            uint32_t unit = uint32_t(data[i * 2]) | (uint32_t(data[i * 2 + 1]) << 8);
            if(unit >= 0xD800 && unit <= 0xDBFF)
            {
                if(i + 1 >= count)
                    return false;
                uint32_t low = uint32_t(data[(i + 1) * 2]) | (uint32_t(data[(i + 1) * 2 + 1]) << 8);
                if(low < 0xDC00 || low > 0xDFFF)
                    return false;
                AppendUtf8(text, 0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00));
                i++;
                continue;
            }
            if(unit >= 0xDC00 && unit <= 0xDFFF)
                return false;
            if(!PlausibleChar(unit))
                return false;
            AppendUtf8(text, unit);
        }
        out = text;
        return true;
    }

    // A NUL-terminated UTF-16LE string of at least minChars characters, most
    // of them Latin-1 (so that ANSI bytes are not misread as CJK text). If no
    // terminator is found, the whole buffer counts only when `full` is set.
    inline bool DecodeWide(const uint8_t* data, size_t size, std::string & out, size_t minChars = 4, bool full = false)
    {
        size_t units = size / 2;
        size_t length = 0;
        while(length < units && (data[length * 2] || data[length * 2 + 1]))
            length++;
        if(length == units && !full)
            return false;
        if(length < minChars)
            return false;
        size_t latin = 0;
        for(size_t i = 0; i < length; i++)
            latin += data[i * 2 + 1] == 0;
        if(latin * 2 < length)
            return false;
        return Utf16ToUtf8(data, length, out);
    }

    // A NUL-terminated printable ASCII string of at least minChars characters.
    inline bool DecodeAnsi(const uint8_t* data, size_t size, std::string & out, size_t minChars = 4)
    {
        size_t length = 0;
        while(length < size && data[length])
        {
            if(data[length] >= 0x80 || !PlausibleChar(data[length]))
                return false;
            length++;
        }
        if(length == size || length < minChars)
            return false;
        out.assign((const char*)data, length);
        return true;
    }

    inline uint64_t ReadPointer(const uint8_t* data, size_t pointerSize)
    {
        uint64_t value = 0;
        for(size_t i = 0; i < pointerSize; i++)
            value |= uint64_t(data[i]) << (8 * i);
        return value;
    }

    // UNICODE_STRING { USHORT Length; USHORT MaximumLength; PWSTR Buffer; }
    // Buffer sits at 4 (x86) or 8 (x64). Returns the byte length and buffer.
    inline size_t UnicodeStringSize(size_t pointerSize)
    {
        return pointerSize == 8 ? 16 : 8;
    }

    inline bool ParseUnicodeString(const uint8_t* data, size_t size, size_t pointerSize, uint32_t & length, uint64_t & buffer)
    {
        if(size < UnicodeStringSize(pointerSize))
            return false;
        uint32_t len = uint32_t(data[0]) | (uint32_t(data[1]) << 8);
        uint32_t max = uint32_t(data[2]) | (uint32_t(data[3]) << 8);
        uint64_t ptr = ReadPointer(data + pointerSize, pointerSize);
        if(len == 0 || len % 2 || len > max || len > 0x2000 || ptr < 0x10000)
            return false;
        length = len;
        buffer = ptr;
        return true;
    }

    // OBJECT_ATTRIBUTES { ULONG Length; HANDLE RootDirectory; PUNICODE_STRING ObjectName; ... }
    // Length is 24 on x86 and 48 on x64, which makes the structure easy to recognise.
    inline size_t ObjectAttributesSize(size_t pointerSize)
    {
        return pointerSize == 8 ? 48 : 24;
    }

    inline bool ParseObjectAttributes(const uint8_t* data, size_t size, size_t pointerSize, uint64_t & objectName)
    {
        size_t expected = ObjectAttributesSize(pointerSize);
        if(size < expected)
            return false;
        uint32_t length = uint32_t(data[0]) | (uint32_t(data[1]) << 8) | (uint32_t(data[2]) << 16) | (uint32_t(data[3]) << 24);
        if(length != expected)
            return false;
        uint64_t name = ReadPointer(data + 2 * pointerSize, pointerSize);
        if(name < 0x10000)
            return false;
        objectName = name;
        return true;
    }

    // sockaddr_in { short family = AF_INET; u_short port (big endian); in_addr; char zero[8]; }
    inline bool FormatSockaddrIn(const uint8_t* data, size_t size, std::string & out)
    {
        if(size < 16 || data[0] != 2 || data[1] != 0)
            return false;
        for(int i = 8; i < 16; i++)
            if(data[i])
                return false;
        char buffer[32];
        snprintf(buffer, sizeof(buffer), "%u.%u.%u.%u:%u", data[4], data[5], data[6], data[7], (unsigned(data[2]) << 8) | data[3]);
        out = buffer;
        return true;
    }

    // An MZ header whose e_lfanew points at a PE signature inside the buffer.
    inline bool LooksLikePe(const uint8_t* data, size_t size)
    {
        if(size < 0x40 || data[0] != 'M' || data[1] != 'Z')
            return false;
        uint32_t lfanew = uint32_t(data[0x3C]) | (uint32_t(data[0x3D]) << 8) | (uint32_t(data[0x3E]) << 16) | (uint32_t(data[0x3F]) << 24);
        if(lfanew < 0x40 || lfanew > 0x1000 || size < 4 || lfanew > size - 4)
            return false;
        return memcmp(data + lfanew, "PE\0\0", 4) == 0;
    }

    inline bool IsExecutable(uint32_t protect)
    {
        return (protect & PageExecuteMask) != 0 && (protect & PageGuard) == 0;
    }

    inline bool IsReadable(uint32_t protect)
    {
        return protect != 0 && (protect & PageNoAccess) == 0 && (protect & PageGuard) == 0;
    }

    // Regions worth dumping: committed memory outside image sections that is
    // executable (unpacked or injected code) or starts with a PE header (a
    // payload waiting to be mapped).
    inline bool ShouldDumpRegion(uint32_t state, uint32_t type, uint32_t protect, bool startsWithPe)
    {
        if(state != MemCommit || type == MemImage || !IsReadable(protect))
            return false;
        return IsExecutable(protect) || startsWithPe;
    }

    inline const char* RegionTypeName(uint32_t type)
    {
        switch(type)
        {
        case MemPrivate:
            return "private";
        case MemMapped:
            return "mapped";
        case MemImage:
            return "image";
        default:
            return "unknown";
        }
    }

    // Letters, digits, '.', '_' and '-'; anything else becomes '_'.
    inline std::string SafeFileComponent(const std::string & text, size_t maxLength = 64)
    {
        std::string out;
        for(char ch : text)
        {
            bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-';
            out += ok ? ch : '_';
            if(out.size() >= maxLength)
                break;
        }
        size_t lead = out.find_first_not_of('.');
        out = lead == std::string::npos ? std::string() : out.substr(lead);
        return out.empty() ? "_" : out;
    }

    // Is `path` inside `directory` (case-insensitive, either slash)?
    inline bool IsUnderDirectory(const std::string & path, const std::string & directory)
    {
        auto normal = [](const std::string & text)
        {
            std::string out = Lower(text);
            for(auto & ch : out)
                if(ch == '/')
                    ch = '\\';
            while(!out.empty() && out.back() == '\\')
                out.pop_back();
            return out;
        };
        std::string p = normal(path);
        std::string d = normal(directory);
        return !d.empty() && p.size() > d.size() && p.compare(0, d.size(), d) == 0 && p[d.size()] == '\\';
    }

    // Caps total and per-item dump sizes.
    class DumpBudget
    {
    public:
        DumpBudget(uint64_t totalBytes, uint64_t perItemBytes)
            : mTotal(totalBytes), mPerItem(perItemBytes) {}

        // Reserve `size` bytes; false (and nothing reserved) if over a limit.
        bool take(uint64_t size, const char** reason = nullptr)
        {
            const char* why = nullptr;
            if(size > mPerItem)
                why = "item_limit";
            else if(size > mTotal - mUsed)
                why = "total_limit";
            if(reason)
                *reason = why;
            if(why)
                return false;
            mUsed += size;
            return true;
        }

        uint64_t used() const
        {
            return mUsed;
        }

    private:
        uint64_t mTotal;
        uint64_t mPerItem;
        uint64_t mUsed = 0;
    };
}
