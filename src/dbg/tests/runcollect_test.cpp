// Host-independent tests for src/dbg/runcollect.h.
//   c++ -std=c++14 -I src/dbg src/dbg/tests/runcollect_test.cpp -o runcollect_test && ./runcollect_test

#include "runcollect.h"

#include <cstdio>

using namespace RunCollect;

static int failures = 0;

#define CHECK(cond) \
    do \
    { \
        if(!(cond)) \
        { \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            failures++; \
        } \
    } while(0)

static std::vector<uint8_t> wide(const char* text, bool terminate = true)
{
    std::vector<uint8_t> out;
    for(const char* p = text; *p; p++)
    {
        out.push_back(uint8_t(*p));
        out.push_back(0);
    }
    if(terminate)
    {
        out.push_back(0);
        out.push_back(0);
    }
    return out;
}

static void testApiSpecs()
{
    ApiSpec spec;
    CHECK(ParseApiSpec("kernel32.dll!CreateFileW", spec));
    CHECK(spec.module == "kernel32.dll" && spec.function == "CreateFileW");
    CHECK(ParseApiSpec("  ntdll:NtCreateFile ", spec));
    CHECK(spec.module == "ntdll" && spec.function == "NtCreateFile");
    CHECK(spec.text() == "ntdll!NtCreateFile");
    CHECK(ParseApiSpec("ws2_32!#4", spec) && spec.function == "#4");
    CHECK(!ParseApiSpec("CreateFileW", spec));
    CHECK(!ParseApiSpec("!CreateFileW", spec));
    CHECK(!ParseApiSpec("kernel32!", spec));
    CHECK(!ParseApiSpec("c:\\x\\a.dll!f", spec));
    CHECK(!ParseApiSpec("a!b c", spec));
}

static void testApiLists()
{
    std::vector<ApiSpec> specs;
    std::string error;
    CHECK(AddApiList("kernel32!A, kernel32!B,,", specs, error));
    CHECK(specs.size() == 2);
    // Duplicates are dropped; the module comparison ignores case.
    CHECK(AddApiList("KERNEL32!A", specs, error));
    CHECK(specs.size() == 2);
    // Function names are case-sensitive, like exports.
    CHECK(AddApiList("kernel32!a", specs, error));
    CHECK(specs.size() == 3);
    CHECK(AddApiList("@common", specs, error));
    CHECK(specs.size() == 3 + CommonApis().size());
    CHECK(AddApiList("@COMMON", specs, error));
    CHECK(specs.size() == 3 + CommonApis().size());
    CHECK(!AddApiList("@nope", specs, error));
    CHECK(error.find("@nope") != std::string::npos);
    CHECK(!AddApiList("kernel32!A,broken", specs, error));
    for(const auto & entry : CommonApis())
    {
        ApiSpec spec;
        CHECK(ParseApiSpec(entry, spec));
    }
}

static void testModuleMatches()
{
    CHECK(ModuleMatches("kernel32", "KERNEL32.DLL"));
    CHECK(ModuleMatches("kernel32.dll", "kernel32.dll"));
    CHECK(ModuleMatches("Kernel32.DLL", "C:\\Windows\\System32\\KERNEL32.DLL"));
    CHECK(!ModuleMatches("kernel32.dll", "kernel32.exe"));
    CHECK(!ModuleMatches("kernel", "kernel32.dll"));
    CHECK(ModuleMatches("kernel32", "kernel32"));
}

static void testStrings()
{
    std::string out;
    auto w = wide("C:\\temp\\a.txt");
    CHECK(DecodeWide(w.data(), w.size(), out) && out == "C:\\temp\\a.txt");
    // ANSI bytes are not taken for UTF-16 (they would read as CJK).
    const char ansi[] = "abcdefgh";
    CHECK(!DecodeWide((const uint8_t*)ansi, sizeof(ansi), out));
    CHECK(DecodeAnsi((const uint8_t*)ansi, sizeof(ansi), out) && out == "abcdefgh");
    // Too short, unterminated, or control characters.
    auto shortWide = wide("abc");
    CHECK(!DecodeWide(shortWide.data(), shortWide.size(), out));
    auto open = wide("abcdef", false);
    CHECK(!DecodeWide(open.data(), open.size(), out));
    CHECK(DecodeWide(open.data(), open.size(), out, 4, true) && out == "abcdef");
    const uint8_t control[] = { 'a', 'b', 1, 'c', 'd', 0 };
    CHECK(!DecodeAnsi(control, sizeof(control), out));
    const uint8_t unterminated[] = { 'a', 'b', 'c', 'd' };
    CHECK(!DecodeAnsi(unterminated, sizeof(unterminated), out));
    const uint8_t high[] = { 'a', 'b', 0xE9, 'c', 0 };
    CHECK(!DecodeAnsi(high, sizeof(high), out));
    // Non-ASCII UTF-16 within the Latin-1 majority rule, and a surrogate pair.
    const uint8_t mixed[] = { 'a', 0, 0xE9, 0, 'b', 0, 0x3D, 0xD8, 0x00, 0xDE, 'c', 0, 'd', 0, 0, 0 };
    CHECK(DecodeWide(mixed, sizeof(mixed), out) && out == "a\xC3\xA9" "b\xF0\x9F\x98\x80" "cd");
    const uint8_t lone[] = { 'a', 0, 'b', 0, 0x3D, 0xD8, 'c', 0, 'd', 0, 0, 0 };
    CHECK(!DecodeWide(lone, sizeof(lone), out));
    const uint8_t lowFirst[] = { 'a', 0, 'b', 0, 0x00, 0xDE, 'c', 0, 'd', 0, 0, 0 };
    CHECK(!DecodeWide(lowFirst, sizeof(lowFirst), out));
}

static void testStructures()
{
    uint32_t length = 0;
    uint64_t buffer = 0;
    // x64 UNICODE_STRING: Length 8, Max 10, pad, Buffer 0x7ff600001000.
    const uint8_t us64[] = { 8, 0, 10, 0, 0, 0, 0, 0, 0x00, 0x10, 0x00, 0x00, 0xF6, 0x7F, 0, 0 };
    CHECK(ParseUnicodeString(us64, sizeof(us64), 8, length, buffer));
    CHECK(length == 8 && buffer == 0x7ff600001000ull);
    CHECK(!ParseUnicodeString(us64, 8, 8, length, buffer));
    // x86: Buffer at 4.
    const uint8_t us32[] = { 6, 0, 6, 0, 0x00, 0x20, 0x40, 0x00 };
    CHECK(ParseUnicodeString(us32, sizeof(us32), 4, length, buffer) && buffer == 0x402000);
    const uint8_t odd[] = { 7, 0, 8, 0, 0x00, 0x20, 0x40, 0x00 };
    CHECK(!ParseUnicodeString(odd, sizeof(odd), 4, length, buffer));
    const uint8_t overMax[] = { 8, 0, 6, 0, 0x00, 0x20, 0x40, 0x00 };
    CHECK(!ParseUnicodeString(overMax, sizeof(overMax), 4, length, buffer));
    const uint8_t nullBuffer[] = { 8, 0, 8, 0, 0, 0, 0, 0 };
    CHECK(!ParseUnicodeString(nullBuffer, sizeof(nullBuffer), 4, length, buffer));

    uint64_t name = 0;
    uint8_t oa64[48] = {};
    oa64[0] = 48;
    oa64[16] = 0x00;
    oa64[17] = 0x30;
    oa64[18] = 0x01; // ObjectName = 0x13000
    CHECK(ParseObjectAttributes(oa64, sizeof(oa64), 8, name) && name == 0x13000);
    CHECK(!ParseObjectAttributes(oa64, sizeof(oa64), 4, name));
    uint8_t oa32[24] = {};
    oa32[0] = 24;
    oa32[9] = 0x30;
    oa32[10] = 0x01;
    CHECK(ParseObjectAttributes(oa32, sizeof(oa32), 4, name) && name == 0x13000);
    oa32[9] = 0;
    oa32[10] = 0;
    CHECK(!ParseObjectAttributes(oa32, sizeof(oa32), 4, name));

    std::string text;
    const uint8_t sin[] = { 2, 0, 0x01, 0xBB, 93, 184, 216, 34, 0, 0, 0, 0, 0, 0, 0, 0 };
    CHECK(FormatSockaddrIn(sin, sizeof(sin), text) && text == "93.184.216.34:443");
    uint8_t notSin[16];
    memcpy(notSin, sin, sizeof(notSin));
    notSin[12] = 1;
    CHECK(!FormatSockaddrIn(notSin, sizeof(notSin), text));
    CHECK(!FormatSockaddrIn(sin, 8, text));
}

static void testPe()
{
    std::vector<uint8_t> image(0x200, 0);
    image[0] = 'M';
    image[1] = 'Z';
    image[0x3C] = 0x80;
    memcpy(image.data() + 0x80, "PE\0\0", 4);
    CHECK(LooksLikePe(image.data(), image.size()));
    CHECK(!LooksLikePe(image.data(), 0x82)); // signature cut off
    image[0x3C] = 0xFE;
    image[0x3D] = 0x01; // 0x1FE: past the end once 4 bytes are needed
    CHECK(!LooksLikePe(image.data(), image.size()));
    image[0x3C] = 0x80;
    image[0x3D] = 0;
    image[0x81] = 'X';
    CHECK(!LooksLikePe(image.data(), image.size()));
    image[0x81] = 'E';
    image[1] = 'X';
    CHECK(!LooksLikePe(image.data(), image.size()));
}

static void testRegions()
{
    const uint32_t rx = 0x20, rwx = 0x40, rw = 0x04, guardRx = 0x120, noAccess = 0x01;
    CHECK(ShouldDumpRegion(MemCommit, MemPrivate, rx, false));
    CHECK(ShouldDumpRegion(MemCommit, MemMapped, rwx, false));
    CHECK(!ShouldDumpRegion(MemCommit, MemPrivate, rw, false));
    CHECK(ShouldDumpRegion(MemCommit, MemPrivate, rw, true));
    CHECK(!ShouldDumpRegion(MemCommit, MemImage, rx, true));
    CHECK(!ShouldDumpRegion(0x2000, MemPrivate, rx, false)); // reserved
    CHECK(!ShouldDumpRegion(MemCommit, MemPrivate, guardRx, false));
    CHECK(!ShouldDumpRegion(MemCommit, MemPrivate, noAccess, true));
    CHECK(std::string(RegionTypeName(MemPrivate)) == "private");
    CHECK(std::string(RegionTypeName(7)) == "unknown");
}

static void testFilesAndBudget()
{
    CHECK(SafeFileComponent("evil.dll") == "evil.dll");
    CHECK(SafeFileComponent("..\\..\\x y") == "_.._x_y");
    CHECK(SafeFileComponent("...") == "_");
    CHECK(SafeFileComponent("") == "_");
    CHECK(SafeFileComponent(std::string(100, 'a')).size() == 64);
    CHECK(IsUnderDirectory("C:\\Windows\\System32\\ntdll.dll", "c:/windows/"));
    CHECK(!IsUnderDirectory("C:\\WindowsApps\\x.dll", "C:\\Windows"));
    CHECK(!IsUnderDirectory("C:\\Windows", "C:\\Windows"));
    CHECK(!IsUnderDirectory("C:\\x.dll", ""));
    CHECK(Hex(0x7ff6) == "0x7ff6");
    CHECK(BaseName("C:\\a\\b.dll") == "b.dll" && BaseName("b.dll") == "b.dll");

    DumpBudget budget(100, 60);
    const char* reason = nullptr;
    CHECK(budget.take(60, &reason) && reason == nullptr);
    CHECK(!budget.take(61, &reason) && std::string(reason) == "item_limit");
    CHECK(!budget.take(41, &reason) && std::string(reason) == "total_limit");
    CHECK(budget.take(40));
    CHECK(budget.used() == 100);
    CHECK(!budget.take(1));
    CHECK(budget.take(0));
}

int main()
{
    testApiSpecs();
    testApiLists();
    testModuleMatches();
    testStrings();
    testStructures();
    testPe();
    testRegions();
    testFilesAndBudget();
    if(failures)
    {
        printf("runcollect_test: %d failure(s)\n", failures);
        return 1;
    }
    puts("runcollect_test: all passed");
    return 0;
}
