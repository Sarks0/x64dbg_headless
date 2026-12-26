#include "json.h"

#include <cstdio>

namespace Json
{
    namespace
    {
        const int MaxDepth = 64;

        class Parser
        {
        public:
            explicit Parser(const std::string & input)
                : mInput(input)
            {
            }

            bool document(Value & out, std::string & error)
            {
                skipSpace();
                if(!value(out, 0))
                {
                    error = mError.empty() ? "invalid JSON" : mError;
                    return false;
                }
                skipSpace();
                if(mPos != mInput.size())
                {
                    error = "trailing characters after JSON value";
                    return false;
                }
                return true;
            }

        private:
            const std::string & mInput;
            size_t mPos = 0;
            std::string mError;

            bool fail(const char* message)
            {
                if(mError.empty())
                    mError = message;
                return false;
            }

            bool atEnd() const
            {
                return mPos >= mInput.size();
            }

            char peek() const
            {
                return atEnd() ? '\0' : mInput[mPos];
            }

            void skipSpace()
            {
                while(!atEnd())
                {
                    char ch = mInput[mPos];
                    if(ch != ' ' && ch != '\t' && ch != '\r' && ch != '\n')
                        break;
                    mPos++;
                }
            }

            bool literal(const char* word)
            {
                size_t i = 0;
                for(; word[i]; i++)
                {
                    if(mPos + i >= mInput.size() || mInput[mPos + i] != word[i])
                        return fail("invalid literal");
                }
                mPos += i;
                return true;
            }

            bool value(Value & out, int depth)
            {
                if(depth >= MaxDepth)
                    return fail("nesting too deep");
                switch(peek())
                {
                case '{':
                    return object(out, depth);
                case '[':
                    return array(out, depth);
                case '"':
                    out.type = Value::String;
                    return string(out.text);
                case 't':
                    out.type = Value::Bool;
                    out.boolean = true;
                    return literal("true");
                case 'f':
                    out.type = Value::Bool;
                    out.boolean = false;
                    return literal("false");
                case 'n':
                    out.type = Value::Null;
                    return literal("null");
                default:
                    return number(out);
                }
            }

            bool object(Value & out, int depth)
            {
                out.type = Value::Object;
                mPos++; // {
                skipSpace();
                if(peek() == '}')
                {
                    mPos++;
                    return true;
                }
                while(true)
                {
                    skipSpace();
                    if(peek() != '"')
                        return fail("expected a member name");
                    std::string key;
                    if(!string(key))
                        return false;
                    skipSpace();
                    if(peek() != ':')
                        return fail("expected ':'");
                    mPos++;
                    skipSpace();
                    Value member;
                    if(!value(member, depth + 1))
                        return false;
                    out.members.emplace_back(std::move(key), std::move(member));
                    skipSpace();
                    if(peek() == ',')
                    {
                        mPos++;
                        continue;
                    }
                    if(peek() == '}')
                    {
                        mPos++;
                        return true;
                    }
                    return fail("expected ',' or '}'");
                }
            }

            bool array(Value & out, int depth)
            {
                out.type = Value::Array;
                mPos++; // [
                skipSpace();
                if(peek() == ']')
                {
                    mPos++;
                    return true;
                }
                while(true)
                {
                    skipSpace();
                    Value item;
                    if(!value(item, depth + 1))
                        return false;
                    out.items.push_back(std::move(item));
                    skipSpace();
                    if(peek() == ',')
                    {
                        mPos++;
                        continue;
                    }
                    if(peek() == ']')
                    {
                        mPos++;
                        return true;
                    }
                    return fail("expected ',' or ']'");
                }
            }

            static bool isDigit(char ch)
            {
                return ch >= '0' && ch <= '9';
            }

            bool number(Value & out)
            {
                size_t start = mPos;
                if(peek() == '-')
                    mPos++;
                if(peek() == '0')
                    mPos++;
                else if(isDigit(peek()))
                {
                    while(isDigit(peek()))
                        mPos++;
                }
                else
                    return fail("invalid value");
                if(peek() == '.')
                {
                    mPos++;
                    if(!isDigit(peek()))
                        return fail("invalid number");
                    while(isDigit(peek()))
                        mPos++;
                }
                if(peek() == 'e' || peek() == 'E')
                {
                    mPos++;
                    if(peek() == '+' || peek() == '-')
                        mPos++;
                    if(!isDigit(peek()))
                        return fail("invalid number");
                    while(isDigit(peek()))
                        mPos++;
                }
                out.type = Value::Number;
                out.text = mInput.substr(start, mPos - start);
                return true;
            }

            bool hex4(uint32_t & out)
            {
                if(mPos + 4 > mInput.size())
                    return fail("truncated \\u escape");
                out = 0;
                for(int i = 0; i < 4; i++)
                {
                    char ch = mInput[mPos++];
                    out <<= 4;
                    if(ch >= '0' && ch <= '9')
                        out |= ch - '0';
                    else if(ch >= 'a' && ch <= 'f')
                        out |= ch - 'a' + 10;
                    else if(ch >= 'A' && ch <= 'F')
                        out |= ch - 'A' + 10;
                    else
                        return fail("invalid \\u escape");
                }
                return true;
            }

            static void appendUtf8(std::string & out, uint32_t cp)
            {
                if(cp < 0x80)
                    out.push_back(char(cp));
                else if(cp < 0x800)
                {
                    out.push_back(char(0xC0 | (cp >> 6)));
                    out.push_back(char(0x80 | (cp & 0x3F)));
                }
                else if(cp < 0x10000)
                {
                    out.push_back(char(0xE0 | (cp >> 12)));
                    out.push_back(char(0x80 | ((cp >> 6) & 0x3F)));
                    out.push_back(char(0x80 | (cp & 0x3F)));
                }
                else
                {
                    out.push_back(char(0xF0 | (cp >> 18)));
                    out.push_back(char(0x80 | ((cp >> 12) & 0x3F)));
                    out.push_back(char(0x80 | ((cp >> 6) & 0x3F)));
                    out.push_back(char(0x80 | (cp & 0x3F)));
                }
            }

            bool string(std::string & out)
            {
                mPos++; // opening quote
                out.clear();
                while(true)
                {
                    if(atEnd())
                        return fail("unterminated string");
                    char ch = mInput[mPos++];
                    if(ch == '"')
                        return true;
                    if((unsigned char)ch < 0x20)
                        return fail("control character in string");
                    if(ch != '\\')
                    {
                        out.push_back(ch);
                        continue;
                    }
                    if(atEnd())
                        return fail("unterminated string");
                    char esc = mInput[mPos++];
                    switch(esc)
                    {
                    case '"':
                    case '\\':
                    case '/':
                        out.push_back(esc);
                        break;
                    case 'b':
                        out.push_back('\b');
                        break;
                    case 'f':
                        out.push_back('\f');
                        break;
                    case 'n':
                        out.push_back('\n');
                        break;
                    case 'r':
                        out.push_back('\r');
                        break;
                    case 't':
                        out.push_back('\t');
                        break;
                    case 'u':
                    {
                        uint32_t cp = 0;
                        if(!hex4(cp))
                            return false;
                        if(cp >= 0xD800 && cp <= 0xDBFF)
                        {
                            uint32_t low = 0;
                            if(mPos + 2 > mInput.size() || mInput[mPos] != '\\' || mInput[mPos + 1] != 'u')
                                return fail("unpaired surrogate");
                            mPos += 2;
                            if(!hex4(low))
                                return false;
                            if(low < 0xDC00 || low > 0xDFFF)
                                return fail("unpaired surrogate");
                            cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                        }
                        else if(cp >= 0xDC00 && cp <= 0xDFFF)
                            return fail("unpaired surrogate");
                        appendUtf8(out, cp);
                        break;
                    }
                    default:
                        return fail("invalid escape");
                    }
                }
            }
        };

        // Length of the valid UTF-8 sequence at text[i], or 0 if it is invalid.
        size_t utf8Length(const std::string & text, size_t i)
        {
            auto byte = [&](size_t k) -> unsigned
            {
                return (unsigned char)text[k];
            };
            unsigned b0 = byte(i);
            size_t length;
            uint32_t min;
            uint32_t cp;
            if(b0 < 0x80)
                return 1;
            else if((b0 & 0xE0) == 0xC0)
            {
                length = 2;
                min = 0x80;
                cp = b0 & 0x1F;
            }
            else if((b0 & 0xF0) == 0xE0)
            {
                length = 3;
                min = 0x800;
                cp = b0 & 0x0F;
            }
            else if((b0 & 0xF8) == 0xF0)
            {
                length = 4;
                min = 0x10000;
                cp = b0 & 0x07;
            }
            else
                return 0;
            if(i + length > text.size())
                return 0;
            for(size_t k = 1; k < length; k++)
            {
                unsigned b = byte(i + k);
                if((b & 0xC0) != 0x80)
                    return 0;
                cp = (cp << 6) | (b & 0x3F);
            }
            if(cp < min || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))
                return 0;
            return length;
        }

        void encodeTo(const Value & value, std::string & out)
        {
            switch(value.type)
            {
            case Value::Null:
                out += "null";
                break;
            case Value::Bool:
                out += value.boolean ? "true" : "false";
                break;
            case Value::Number:
                out += value.text;
                break;
            case Value::String:
                out += Quote(value.text);
                break;
            case Value::Array:
            {
                out.push_back('[');
                for(size_t i = 0; i < value.items.size(); i++)
                {
                    if(i)
                        out.push_back(',');
                    encodeTo(value.items[i], out);
                }
                out.push_back(']');
                break;
            }
            case Value::Object:
            {
                out.push_back('{');
                for(size_t i = 0; i < value.members.size(); i++)
                {
                    if(i)
                        out.push_back(',');
                    out += Quote(value.members[i].first);
                    out.push_back(':');
                    encodeTo(value.members[i].second, out);
                }
                out.push_back('}');
                break;
            }
            }
        }

        void appendMember(std::string & body, const char* key, const std::string & json)
        {
            if(!body.empty())
                body.push_back(',');
            body += Quote(key);
            body.push_back(':');
            body += json;
        }
    }

    const Value* Value::get(const std::string & key) const
    {
        if(type != Object)
            return nullptr;
        for(const auto & member : members)
        {
            if(member.first == key)
                return &member.second;
        }
        return nullptr;
    }

    bool Parse(const std::string & input, Value & out, std::string & error)
    {
        out = Value();
        Parser parser(input);
        return parser.document(out, error);
    }

    std::string Encode(const Value & value)
    {
        std::string out;
        encodeTo(value, out);
        return out;
    }

    std::string Quote(const std::string & text)
    {
        std::string out;
        out.reserve(text.size() + 2);
        out.push_back('"');
        for(size_t i = 0; i < text.size();)
        {
            unsigned char ch = (unsigned char)text[i];
            if(ch >= 0x80)
            {
                size_t length = utf8Length(text, i);
                if(length == 0)
                {
                    out += "\xEF\xBF\xBD"; // U+FFFD for a byte that is not UTF-8
                    i++;
                }
                else
                {
                    out.append(text, i, length);
                    i += length;
                }
                continue;
            }
            switch(ch)
            {
            case '"':
                out += "\\\"";
                break;
            case '\\':
                out += "\\\\";
                break;
            case '\b':
                out += "\\b";
                break;
            case '\f':
                out += "\\f";
                break;
            case '\n':
                out += "\\n";
                break;
            case '\r':
                out += "\\r";
                break;
            case '\t':
                out += "\\t";
                break;
            default:
                if(ch < 0x20 || ch == 0x7F)
                {
                    char buffer[8];
                    snprintf(buffer, sizeof(buffer), "\\u%04x", ch);
                    out += buffer;
                }
                else
                    out.push_back(char(ch));
                break;
            }
            i++;
        }
        out.push_back('"');
        return out;
    }

    std::string Hex(uint64_t value)
    {
        char buffer[32];
        snprintf(buffer, sizeof(buffer), "0x%llx", (unsigned long long)value);
        return buffer;
    }

    bool ToUint64(const Value & value, uint64_t & out)
    {
        if(value.type != Value::Number || value.text.empty())
            return false;
        uint64_t result = 0;
        for(char ch : value.text)
        {
            if(ch < '0' || ch > '9')
                return false; // negative, fraction, or exponent
            uint64_t digit = uint64_t(ch - '0');
            if(result > (UINT64_MAX - digit) / 10)
                return false;
            result = result * 10 + digit;
        }
        out = result;
        return true;
    }

    ObjectWriter & ObjectWriter::raw(const char* key, const std::string & json)
    {
        appendMember(mBody, key, json);
        return *this;
    }

    ObjectWriter & ObjectWriter::str(const char* key, const std::string & text)
    {
        appendMember(mBody, key, Quote(text));
        return *this;
    }

    ObjectWriter & ObjectWriter::num(const char* key, int64_t value)
    {
        appendMember(mBody, key, std::to_string((long long)value));
        return *this;
    }

    ObjectWriter & ObjectWriter::hex(const char* key, uint64_t value)
    {
        appendMember(mBody, key, Quote(Hex(value)));
        return *this;
    }

    ObjectWriter & ObjectWriter::boolean(const char* key, bool value)
    {
        appendMember(mBody, key, value ? "true" : "false");
        return *this;
    }

    std::string ObjectWriter::done() const
    {
        return "{" + mBody + "}";
    }

    ArrayWriter & ArrayWriter::raw(const std::string & json)
    {
        if(!mBody.empty())
            mBody.push_back(',');
        mBody += json;
        return *this;
    }

    ArrayWriter & ArrayWriter::str(const std::string & text)
    {
        return raw(Quote(text));
    }

    std::string ArrayWriter::done() const
    {
        return "[" + mBody + "]";
    }

    bool ParseRequest(const std::string & line, Request & request, std::string & errorCode, std::string & errorMessage)
    {
        request = Request();
        Value root;
        std::string error;
        if(!Parse(line, root, error))
        {
            errorCode = "parse_error";
            errorMessage = error;
            return false;
        }
        if(!root.isObject())
        {
            errorCode = "invalid_request";
            errorMessage = "a request is a JSON object";
            return false;
        }
        if(auto id = root.get("id"))
        {
            // An id is echoed back verbatim. Only scalars are accepted so a
            // response cannot carry an arbitrarily large structure.
            if(id->type != Value::Number && id->type != Value::String && id->type != Value::Null)
            {
                errorCode = "invalid_request";
                errorMessage = "id must be a number, a string, or null";
                return false;
            }
            request.idJson = Encode(*id);
        }
        auto method = root.get("method");
        if(!method || !method->isString() || method->text.empty())
        {
            errorCode = "invalid_request";
            errorMessage = "method must be a non-empty string";
            return false;
        }
        request.method = method->text;
        if(auto params = root.get("params"))
        {
            if(params->type == Value::Null)
                request.params.type = Value::Object;
            else if(!params->isObject())
            {
                errorCode = "invalid_request";
                errorMessage = "params must be an object";
                return false;
            }
            else
                request.params = *params;
        }
        else
            request.params.type = Value::Object;
        return true;
    }

    std::string Response(const std::string & idJson, const std::string & resultJson)
    {
        return "{\"id\":" + idJson + ",\"ok\":true,\"result\":" + resultJson + "}";
    }

    std::string ErrorResponse(const std::string & idJson, const std::string & code, const std::string & message, const std::string & extraMembers)
    {
        std::string error = "{\"code\":" + Quote(code) + ",\"message\":" + Quote(message);
        if(!extraMembers.empty())
            error += "," + extraMembers;
        error += "}";
        return "{\"id\":" + idJson + ",\"ok\":false,\"error\":" + error + "}";
    }

    std::string Event(const std::string & name, const std::string & membersObject)
    {
        std::string head = "{\"event\":" + Quote(name);
        // membersObject is "{...}"; splice its members after the event name.
        if(membersObject.size() > 2)
            return head + "," + membersObject.substr(1);
        return head + "}";
    }
}
