// Host-independent tests for src/headless/servecore.cpp.
//   c++ -std=c++14 -I src/headless src/headless/servecore.cpp src/headless/tests/servecore_test.cpp -o servecore_test && ./servecore_test

#include "servecore.h"

#include <cstdio>
#include <string>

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

using namespace Serve;

static void testEndpoints()
{
    Endpoint e;
    std::string error;
    CHECK(ParseEndpoint("tcp:127.0.0.1:7700", e, error) && e.kind == Endpoint::Tcp && e.host == "127.0.0.1" && e.port == 7700);
    CHECK(ParseEndpoint("tcp:localhost:1", e, error) && e.host == "127.0.0.1" && e.port == 1);
    CHECK(ParseEndpoint("tcp:[::1]:65535", e, error) && e.host == "::1" && e.port == 65535);
    CHECK(ParseEndpoint("tcp:10.0.0.5:7700", e, error) && e.host == "10.0.0.5");
    CHECK(ParseEndpoint("pipe:x64dbg-headless", e, error) && e.kind == Endpoint::Pipe && e.pipeName == "x64dbg-headless");
    CHECK(ParseEndpoint("tcp:*:7700", e, error) && e.host == "*");
    CHECK(!ParseEndpoint("tcp:127.0.0.1:0", e, error));
    CHECK(!ParseEndpoint("tcp:127.0.0.1:65536", e, error));
    CHECK(!ParseEndpoint("tcp:127.0.0.1:", e, error));
    CHECK(!ParseEndpoint("tcp:127.0.0.1", e, error));
    CHECK(!ParseEndpoint("tcp:example.com:80", e, error));
    CHECK(!ParseEndpoint("tcp:127.0.0.01:80", e, error));
    CHECK(!ParseEndpoint("tcp:256.0.0.1:80", e, error));
    CHECK(!ParseEndpoint("tcp:1.2.3:80", e, error));
    CHECK(!ParseEndpoint("tcp:1.2.3.4.5:80", e, error));
    CHECK(!ParseEndpoint("tcp:[::1:80", e, error));
    CHECK(!ParseEndpoint("tcp:[nothex]:80", e, error));
    CHECK(!ParseEndpoint("pipe:", e, error));
    CHECK(!ParseEndpoint("pipe:a\\b", e, error));
    CHECK(!ParseEndpoint("pipe:a/b", e, error));
    CHECK(!ParseEndpoint("udp:1.2.3.4:5", e, error));
}

static void testPolicy()
{
    Endpoint e;
    std::string error;
    CHECK(ClassifyHost("127.0.0.1") == Loopback);
    CHECK(ClassifyHost("127.5.0.1") == Loopback);
    CHECK(ClassifyHost("::1") == Loopback);
    CHECK(ClassifyHost("0.0.0.0") == Wildcard);
    CHECK(ClassifyHost("::") == Wildcard);
    CHECK(ClassifyHost("::0") == Wildcard);
    CHECK(ClassifyHost("0::") == Wildcard);
    CHECK(ClassifyHost("0:0:0:0:0:0:0:0") == Wildcard);
    CHECK(ClassifyHost("*") == Wildcard);
    CHECK(ClassifyHost("::1") == Loopback);
    CHECK(ClassifyHost("0:0:0:0:0:0:0:1") == Loopback);
    CHECK(ClassifyHost("10.1.2.3") == Remote);

    ParseEndpoint("tcp:127.0.0.1:7700", e, error);
    CHECK(!CheckListenPolicy(e, false, false, error));
    CHECK(CheckListenPolicy(e, true, false, error));
    ParseEndpoint("pipe:x", e, error);
    CHECK(CheckListenPolicy(e, false, false, error));
    ParseEndpoint("tcp:0.0.0.0:7700", e, error);
    CHECK(!CheckListenPolicy(e, true, true, error));
    ParseEndpoint("tcp:*:7700", e, error);
    CHECK(!CheckListenPolicy(e, true, true, error));
    ParseEndpoint("tcp:[::0]:7700", e, error);
    CHECK(!CheckListenPolicy(e, true, true, error));
    ParseEndpoint("tcp:[0::]:7700", e, error);
    CHECK(!CheckListenPolicy(e, true, true, error));
    ParseEndpoint("tcp:10.0.0.5:7700", e, error);
    CHECK(!CheckListenPolicy(e, true, false, error));
    CHECK(!CheckListenPolicy(e, false, true, error));
    CHECK(CheckListenPolicy(e, true, true, error));
}

static void testTokens()
{
    std::string error;
    CHECK(ValidToken("0123456789abcdef", error));
    CHECK(!ValidToken("short", error));
    CHECK(!ValidToken("0123456789abcdef with space", error));
    CHECK(!ValidToken(std::string(257, 'a'), error));
    CHECK(TokenEquals("0123456789abcdef", "0123456789abcdef"));
    CHECK(!TokenEquals("0123456789abcdef", "0123456789abcdeF"));
    CHECK(!TokenEquals("0123456789abcdef", "0123456789abcde"));
    CHECK(!TokenEquals("0123456789abcdef", "0123456789abcdef0"));
    CHECK(!TokenEquals("0123456789abcdef", ""));
    CHECK(TokenFromFileText("\xEF\xBB\xBF  secret-token \r\nnext") == "secret-token");
    CHECK(TokenFromFileText("tok\n") == "tok");
    CHECK(TokenFromFileText("   \n") == "");
}

static void testBase64()
{
    const char* plain[] = { "", "f", "fo", "foo", "foob", "fooba", "foobar" };
    const char* encoded[] = { "", "Zg==", "Zm8=", "Zm9v", "Zm9vYg==", "Zm9vYmE=", "Zm9vYmFy" };
    for(int i = 0; i < 7; i++)
    {
        CHECK(Base64Encode(plain[i]) == encoded[i]);
        std::string out;
        CHECK(Base64Decode(encoded[i], out) && out == plain[i]);
    }
    std::string binary;
    for(int i = 0; i < 256; i++)
        binary.push_back((char)i);
    std::string out;
    CHECK(Base64Decode(Base64Encode(binary), out) && out == binary);
    CHECK(!Base64Decode("Zg=", out));
    CHECK(!Base64Decode("Zg", out));
    CHECK(!Base64Decode("Z===", out));
    CHECK(!Base64Decode("Zh==", out)); // non-zero padding bits
    CHECK(!Base64Decode("Zm9=", out));
    CHECK(!Base64Decode("Zg==Zg==", out)); // padding in the middle
    CHECK(!Base64Decode("Zm 9", out));
    CHECK(!Base64Decode("Zm9v\n", out));
}

static void testPaths()
{
    std::string n;
    std::string error;
    CHECK(SafeRelativePath("sample.exe", n, error) && n == "sample.exe");
    CHECK(SafeRelativePath("in/sub\\x.bin", n, error) && n == "in\\sub\\x.bin");
    CHECK(SafeRelativePath("runs/1/dumps/a.bin", n, error) && n == "runs\\1\\dumps\\a.bin");
    CHECK(!SafeRelativePath("", n, error));
    CHECK(!SafeRelativePath("/etc", n, error));
    CHECK(!SafeRelativePath("\\\\server\\share", n, error));
    CHECK(!SafeRelativePath("C:\\x", n, error));
    CHECK(!SafeRelativePath("C:x", n, error));
    CHECK(!SafeRelativePath("../x", n, error));
    CHECK(!SafeRelativePath("a/../../x", n, error));
    CHECK(!SafeRelativePath("a/./x", n, error));
    CHECK(!SafeRelativePath("a//x", n, error));
    CHECK(!SafeRelativePath("a/", n, error));
    CHECK(!SafeRelativePath("x.exe:stream", n, error));
    CHECK(!SafeRelativePath("nul", n, error));
    CHECK(!SafeRelativePath("dir/CON.txt", n, error));
    CHECK(!SafeRelativePath("com1.log", n, error));
    CHECK(SafeRelativePath("com10.log", n, error));
    CHECK(SafeRelativePath("console.log", n, error));
    CHECK(!SafeRelativePath("trailing.", n, error));
    CHECK(!SafeRelativePath("trailing ", n, error));
    CHECK(!SafeRelativePath("a*b", n, error));
    CHECK(!SafeRelativePath(std::string("a\x01" "b"), n, error));
    CHECK(!SafeRelativePath(std::string(513, 'a'), n, error));
}

static void testQuoting()
{
    CHECK(QuoteArgument("plain") == "plain");
    CHECK(QuoteArgument("") == "\"\"");
    CHECK(QuoteArgument("two words") == "\"two words\"");
    CHECK(QuoteArgument("C:\\Program Files\\x\\") == "\"C:\\Program Files\\x\\\\\"");
    CHECK(QuoteArgument("say \"hi\"") == "\"say \\\"hi\\\"\"");
    CHECK(QuoteArgument("a\\\"b") == "\"a\\\\\\\"b\"");
    CHECK(QuoteArgument("C:\\dir\\file") == "C:\\dir\\file");
    CHECK(JoinCommandLine({ "run", "--file", "C:\\a b\\s.exe" }) == "run --file \"C:\\a b\\s.exe\"");
}

static void testServeArgs()
{
    ServeOptions o;
    std::string error;
    CHECK(ParseServeArgs({}, o, error) && o.listen.empty() && o.name == "default" && !o.stop);
    CHECK(ParseServeArgs({ "--listen", "tcp:127.0.0.1:7700", "--listen", "pipe:p", "--token-file", "t.txt", "--workdir", "C:\\w", "--log", "l.txt", "--name", "vm1", "--no-plugins" }, o, error));
    CHECK(o.listen.size() == 2 && o.tokenFile == "t.txt" && o.workDir == "C:\\w" && o.logFile == "l.txt" && o.name == "vm1" && o.noPlugins);
    CHECK(!ParseServeArgs({ "--listen", "tcp:127.0.0.1:7700", "--listen", "tcp:127.0.0.1:7700" }, o, error));
    CHECK(!ParseServeArgs({ "--listen" }, o, error));
    CHECK(!ParseServeArgs({ "--listen", "bogus" }, o, error));
    CHECK(!ParseServeArgs({ "--bogus" }, o, error));
    CHECK(!ParseServeArgs({ "--name", "bad name" }, o, error));
    CHECK(ParseServeArgs({ "--stop", "--name", "vm1" }, o, error) && o.stop && o.name == "vm1");
    CHECK(!ParseServeArgs({ "--stop", "--listen", "pipe:p" }, o, error));
    CHECK(ParseServeArgs({ "-userdir", "C:\\u", "--allow-remote" }, o, error) && o.allowRemote);
    CHECK(ParseServeArgs({ "--help" }, o, error) && o.help);
}

static void testRunArguments()
{
    RunRequest r;
    auto args = BuildRunArguments(r, "C:\\w\\s.exe", "C:\\w\\runs\\1");
    CHECK((args == std::vector<std::string> { "--file", "C:\\w\\s.exe", "--out", "C:\\w\\runs\\1\\report.json", "--db", "C:\\w\\runs\\1\\session.dd" }));
    r.arguments = "-x y";
    r.timeoutSeconds = 60;
    r.dump = true;
    r.dumpLimitMiB = 64;
    r.analysis = true;
    r.traceApi = { "@common", "ws2_32!connect" };
    r.traceMaxHits = 10;
    r.hide = true;
    r.watchdogSeconds = 120;
    args = BuildRunArguments(r, "s.exe", "R");
    std::vector<std::string> expected = { "--file", "s.exe", "--args", "-x y", "--out", "R\\report.json", "--db", "R\\session.dd", "--timeout", "60",
                                          "--dump-dir", "R\\dumps", "--dump-limit", "64", "--analysis-out", "R\\analysis.json", "--trace-api", "@common",
                                          "--trace-api", "ws2_32!connect", "--trace-max-hits", "10", "--hide", "--watchdog", "120"
                                        };
    CHECK(args == expected);
}

static void testMenusAndReferences()
{
    MenuIds ids;
    int a = ids.next();
    int b = ids.next();
    CHECK(a > 0 && b > a && a != -1);

    ReferenceTable t;
    t.initialize("Find");
    t.addColumn("Address");
    t.addColumn("Text");
    t.setRowCount(3);
    t.setCell(0, 0, "0x401000");
    t.setCell(2, 1, "call eax");
    t.setCell(3, 0, "ignored");
    t.setCell(0, 5, "ignored");
    std::string text;
    CHECK(t.rowCount() == 3);
    CHECK(t.cell(0, 0, text) && text == "0x401000");
    CHECK(t.cell(1, 0, text) && text.empty());
    CHECK(!t.cell(3, 0, text));
    CHECK(!t.cell(0, 2, text));
    auto snap = t.snapshot(1, 10);
    CHECK(snap.name == "Find" && snap.columns.size() == 2 && snap.totalRows == 3 && snap.rows.size() == 2);
    CHECK(snap.rows[1][1] == "call eax");
    t.setRowCount(1);
    CHECK(!t.cell(2, 1, text));
    t.setRowCount(3);
    CHECK(t.cell(2, 1, text) && text.empty()); // shrinking dropped the cell
    t.setRowCount(-5);
    CHECK(t.rowCount() == 0);
    t.setRowCount(2000000000);
    CHECK(t.rowCount() == 10000000);
    CHECK(t.snapshot(0, 2).rows.size() == 2);
    t.initialize("Other");
    CHECK(t.rowCount() == 0 && t.snapshot(0, 10).columns.empty());
}

int main()
{
    testEndpoints();
    testPolicy();
    testTokens();
    testBase64();
    testPaths();
    testQuoting();
    testServeArgs();
    testRunArguments();
    testMenusAndReferences();
    if(failures)
    {
        printf("%d failure(s)\n", failures);
        return 1;
    }
    puts("servecore_test: all passed");
    return 0;
}
