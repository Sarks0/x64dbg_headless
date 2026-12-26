// Host-independent tests for src/headless/json.cpp.
//   c++ -std=c++14 -I src/headless src/headless/json.cpp src/headless/tests/json_test.cpp -o json_test && ./json_test

#include "json.h"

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

static void testParseScalars()
{
    Json::Value v;
    std::string error;
    CHECK(Json::Parse(" true ", v, error) && v.type == Json::Value::Bool && v.boolean);
    CHECK(Json::Parse("null", v, error) && v.type == Json::Value::Null);
    CHECK(Json::Parse("-12.5e+3", v, error) && v.type == Json::Value::Number && v.text == "-12.5e+3");
    CHECK(Json::Parse("18446744073709551615", v, error) && v.text == "18446744073709551615");
    CHECK(!Json::Parse("01", v, error));
    CHECK(!Json::Parse("1.", v, error));
    CHECK(!Json::Parse("tru", v, error));
    CHECK(!Json::Parse("", v, error));
    CHECK(!Json::Parse("1 2", v, error));
}

static void testParseStrings()
{
    Json::Value v;
    std::string error;
    CHECK(Json::Parse("\"a\\\"b\\\\c\\/\\n\"", v, error) && v.text == "a\"b\\c/\n");
    CHECK(Json::Parse("\"\\u00e9\"", v, error) && v.text == "\xC3\xA9");
    CHECK(Json::Parse("\"\\ud83d\\ude00\"", v, error) && v.text == "\xF0\x9F\x98\x80");
    CHECK(!Json::Parse("\"\\ud83d\"", v, error));
    CHECK(!Json::Parse("\"\\ude00\"", v, error));
    CHECK(!Json::Parse("\"a\nb\"", v, error));
    CHECK(!Json::Parse("\"abc", v, error));
    CHECK(!Json::Parse("\"\\x\"", v, error));
}

static void testParseNested()
{
    Json::Value v;
    std::string error;
    CHECK(Json::Parse("{\"a\":[1,{\"b\":null}],\"c\":\"d\"}", v, error));
    CHECK(v.isObject() && v.get("c") && v.get("c")->text == "d");
    CHECK(v.get("a") && v.get("a")->items.size() == 2);
    CHECK(v.get("missing") == nullptr);
    CHECK(!Json::Parse("{\"a\" 1}", v, error));
    CHECK(!Json::Parse("[1,]", v, error));
    CHECK(!Json::Parse("{\"a\":1,}", v, error));

    std::string deep(65, '[');
    deep += std::string(65, ']');
    CHECK(!Json::Parse(deep, v, error));
    std::string ok(64, '[');
    ok += std::string(64, ']');
    CHECK(Json::Parse(ok, v, error));
}

static void testQuote()
{
    CHECK(Json::Quote("a\"b") == "\"a\\\"b\"");
    CHECK(Json::Quote(std::string("\x01", 1)) == "\"\\u0001\"");
    CHECK(Json::Quote("tab\there") == "\"tab\\there\"");
    CHECK(Json::Quote("\xC3\xA9") == "\"\xC3\xA9\"");
    // Invalid UTF-8: a lone continuation byte, a truncated sequence, an overlong form.
    CHECK(Json::Quote("\x80") == "\"\xEF\xBF\xBD\"");
    CHECK(Json::Quote("a\xC3") == "\"a\xEF\xBF\xBD\"");
    CHECK(Json::Quote("\xC0\xAF") == "\"\xEF\xBF\xBD\xEF\xBF\xBD\"");
    // Output always parses back.
    Json::Value v;
    std::string error;
    std::string raw;
    for(int i = 0; i < 256; i++)
        raw.push_back(char(i));
    CHECK(Json::Parse(Json::Quote(raw), v, error));
}

static void testRoundTrip()
{
    const char* input = "{\"a\":[1,true,null,\"x\"],\"b\":{\"c\":-0.5}}";
    Json::Value v;
    std::string error;
    CHECK(Json::Parse(input, v, error));
    CHECK(Json::Encode(v) == input);
}

static void testUint64()
{
    Json::Value v;
    std::string error;
    uint64_t out = 0;
    CHECK(Json::Parse("18446744073709551615", v, error) && Json::ToUint64(v, out) && out == UINT64_MAX);
    CHECK(Json::Parse("18446744073709551616", v, error) && !Json::ToUint64(v, out));
    CHECK(Json::Parse("-1", v, error) && !Json::ToUint64(v, out));
    CHECK(Json::Parse("1.0", v, error) && !Json::ToUint64(v, out));
    CHECK(Json::Parse("\"1\"", v, error) && !Json::ToUint64(v, out));
    CHECK(Json::Hex(0x7ff8a1b2c3d0ULL) == "0x7ff8a1b2c3d0");
}

static void testRequests()
{
    Json::Request r;
    std::string code;
    std::string message;
    CHECK(Json::ParseRequest("{\"id\":7,\"method\":\"cmd\",\"params\":{\"text\":\"run\"}}", r, code, message));
    CHECK(r.idJson == "7" && r.method == "cmd" && r.params.get("text") && r.params.get("text")->text == "run");

    CHECK(Json::ParseRequest("{\"id\":\"a\",\"method\":\"state\"}", r, code, message));
    CHECK(r.idJson == "\"a\"" && r.params.isObject() && r.params.members.empty());

    CHECK(Json::ParseRequest("{\"method\":\"state\",\"params\":null}", r, code, message));
    CHECK(r.idJson == "null");

    CHECK(!Json::ParseRequest("not json", r, code, message) && code == "parse_error");
    CHECK(!Json::ParseRequest("[1]", r, code, message) && code == "invalid_request");
    CHECK(!Json::ParseRequest("{\"id\":1}", r, code, message) && code == "invalid_request" && r.idJson == "1");
    CHECK(!Json::ParseRequest("{\"id\":{},\"method\":\"x\"}", r, code, message) && code == "invalid_request");
    CHECK(!Json::ParseRequest("{\"id\":1,\"method\":\"x\",\"params\":[]}", r, code, message) && code == "invalid_request");
}

static void testMessages()
{
    CHECK(Json::Response("7", "{}") == "{\"id\":7,\"ok\":true,\"result\":{}}");
    CHECK(Json::ErrorResponse("null", "parse_error", "bad") == "{\"id\":null,\"ok\":false,\"error\":{\"code\":\"parse_error\",\"message\":\"bad\"}}");
    CHECK(Json::ErrorResponse("1", "command_failed", "x", "\"log\":\"y\"") == "{\"id\":1,\"ok\":false,\"error\":{\"code\":\"command_failed\",\"message\":\"x\",\"log\":\"y\"}}");
    CHECK(Json::Event("ready") == "{\"event\":\"ready\"}");
    std::string members = Json::ObjectWriter().str("state", "paused").hex("cip", 0x401000).num("tid", 4120).boolean("first", true).done();
    CHECK(Json::Event("state", members) == "{\"event\":\"state\",\"state\":\"paused\",\"cip\":\"0x401000\",\"tid\":4120,\"first\":true}");
    CHECK(Json::ArrayWriter().str("a").raw("1").done() == "[\"a\",1]");

    Json::Value v;
    std::string error;
    CHECK(Json::Parse(Json::Event("state", members), v, error));
}

int main()
{
    testParseScalars();
    testParseStrings();
    testParseNested();
    testQuote();
    testRoundTrip();
    testUint64();
    testRequests();
    testMessages();
    if(failures)
    {
        printf("%d failure(s)\n", failures);
        return 1;
    }
    puts("json_test: all passed");
    return 0;
}
