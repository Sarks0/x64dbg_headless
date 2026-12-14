#pragma once

// Minimal JSON for the headless line protocol. Portable C++14 with no Windows
// dependency, so it builds and is unit-tested on any host.

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace Json
{
    struct Value
    {
        enum Type
        {
            Null,
            Bool,
            Number,
            String,
            Array,
            Object
        };

        Type type = Null;
        bool boolean = false;
        // String: the decoded UTF-8 text. Number: the literal as written, so a
        // 64-bit value is not rounded through a double.
        std::string text;
        std::vector<Value> items;
        std::vector<std::pair<std::string, Value>> members;

        const Value* get(const std::string & key) const;
        bool isString() const
        {
            return type == String;
        }
        bool isObject() const
        {
            return type == Object;
        }
    };

    // Parse one complete JSON document. Nesting is limited to 64 levels.
    bool Parse(const std::string & input, Value & out, std::string & error);

    // Serialize a value. Strings are written as valid UTF-8; invalid input bytes
    // become U+FFFD.
    std::string Encode(const Value & value);

    // A JSON string literal, quotes included.
    std::string Quote(const std::string & text);

    // "0x" followed by lowercase hex digits.
    std::string Hex(uint64_t value);

    // Parse a non-negative integer literal (decimal, no fraction or exponent).
    bool ToUint64(const Value & value, uint64_t & out);

    // Builds an object one member at a time. Values passed to raw() must
    // already be JSON.
    class ObjectWriter
    {
    public:
        ObjectWriter & raw(const char* key, const std::string & json);
        ObjectWriter & str(const char* key, const std::string & text);
        ObjectWriter & num(const char* key, int64_t value);
        ObjectWriter & hex(const char* key, uint64_t value);
        ObjectWriter & boolean(const char* key, bool value);
        std::string done() const;

    private:
        std::string mBody;
    };

    class ArrayWriter
    {
    public:
        ArrayWriter & raw(const std::string & json);
        ArrayWriter & str(const std::string & text);
        std::string done() const;

    private:
        std::string mBody;
    };

    // One protocol request: {"id": <any>, "method": "<name>", "params": {...}}.
    struct Request
    {
        std::string idJson = "null"; // the id exactly as the client sent it
        std::string method;
        Value params;                // an object; empty when omitted
    };

    // On failure, errorCode is "parse_error" or "invalid_request", and
    // request.idJson holds the id when one could be read.
    bool ParseRequest(const std::string & line, Request & request, std::string & errorCode, std::string & errorMessage);

    // {"id":..,"ok":true,"result":<resultJson>}
    std::string Response(const std::string & idJson, const std::string & resultJson);

    // {"id":..,"ok":false,"error":{"code":..,"message":..}} plus any extra
    // members (already-encoded "key":value pairs, comma separated) in error.
    std::string ErrorResponse(const std::string & idJson, const std::string & code, const std::string & message, const std::string & extraMembers = std::string());

    // {"event":"<name>", ...members}. members is an ObjectWriter's output.
    std::string Event(const std::string & name, const std::string & membersObject = "{}");
}
