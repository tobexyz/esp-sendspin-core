#include "json.h"

#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstdlib>

namespace sp {

const Json* Json::get(const char* key) const {
    if (type_ != Object) return nullptr;
    for (size_t i = members_.size(); i-- > 0;) {
        if (members_[i].first == key) return &members_[i].second;
    }
    return nullptr;
}

Json& Json::set(const std::string& key, const Json& v) {
    type_ = Object;
    for (auto& m : members_) {
        if (m.first == key) {
            m.second = v;
            return *this;
        }
    }
    members_.emplace_back(key, v);
    return *this;
}

Json& Json::push(const Json& v) {
    type_ = Array;
    items_.push_back(v);
    return *this;
}

std::string jsonQuote(const std::string& text) {
    std::string out = "\"";
    for (unsigned char c : text) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out += (char)c;
                }
        }
    }
    out += '"';
    return out;
}

void Json::dumpTo(std::string& out) const {
    switch (type_) {
        case Null: out += "null"; break;
        case Bool: out += b_ ? "true" : "false"; break;
        case Int: out += std::to_string(i_); break;
        case Double: {
            if (!std::isfinite(d_)) {
                out += "null";
            } else {
                char buf[40];
                snprintf(buf, sizeof(buf), "%.9g", d_);
                out += buf;
            }
            break;
        }
        case String: out += jsonQuote(s_); break;
        case Array: {
            out += '[';
            for (size_t i = 0; i < items_.size(); i++) {
                if (i) out += ',';
                items_[i].dumpTo(out);
            }
            out += ']';
            break;
        }
        case Object: {
            out += '{';
            for (size_t i = 0; i < members_.size(); i++) {
                if (i) out += ',';
                out += jsonQuote(members_[i].first);
                out += ':';
                members_[i].second.dumpTo(out);
            }
            out += '}';
            break;
        }
    }
}

std::string Json::dump() const {
    std::string out;
    dumpTo(out);
    return out;
}

// ------------------------------------------------------------------ the reader

namespace {

struct Parser {
    const char* p;
    const char* end;
    int maxDepth;
    std::string err;

    bool fail(const char* why) {
        if (err.empty()) err = why;
        return false;
    }

    void ws() {
        while (p < end && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')) p++;
    }

    bool literal(const char* word, size_t n) {
        if ((size_t)(end - p) < n) return false;
        for (size_t i = 0; i < n; i++)
            if (p[i] != word[i]) return false;
        p += n;
        return true;
    }

    static void utf8(std::string& s, uint32_t cp) {
        if (cp < 0x80) {
            s += (char)cp;
        } else if (cp < 0x800) {
            s += (char)(0xC0 | (cp >> 6));
            s += (char)(0x80 | (cp & 0x3F));
        } else if (cp < 0x10000) {
            s += (char)(0xE0 | (cp >> 12));
            s += (char)(0x80 | ((cp >> 6) & 0x3F));
            s += (char)(0x80 | (cp & 0x3F));
        } else {
            s += (char)(0xF0 | (cp >> 18));
            s += (char)(0x80 | ((cp >> 12) & 0x3F));
            s += (char)(0x80 | ((cp >> 6) & 0x3F));
            s += (char)(0x80 | (cp & 0x3F));
        }
    }

    bool hex4(uint32_t& v) {
        if (end - p < 4) return false;
        v = 0;
        for (int i = 0; i < 4; i++) {
            char c = p[i];
            v <<= 4;
            if (c >= '0' && c <= '9') v |= c - '0';
            else if (c >= 'a' && c <= 'f') v |= c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') v |= c - 'A' + 10;
            else return false;
        }
        p += 4;
        return true;
    }

    // Checks that a sequence of bytes is well formed UTF-8 (the protocol requires it).
    static bool validUtf8(const std::string& s) {
        size_t i = 0;
        while (i < s.size()) {
            unsigned char c = (unsigned char)s[i];
            size_t n;
            uint32_t cp;
            if (c < 0x80) {
                i++;
                continue;
            } else if (c >= 0xC2 && c <= 0xDF) {
                n = 1;
                cp = c & 0x1F;
            } else if (c >= 0xE0 && c <= 0xEF) {
                n = 2;
                cp = c & 0x0F;
            } else if (c >= 0xF0 && c <= 0xF4) {
                n = 3;
                cp = c & 0x07;
            } else {
                return false;
            }
            for (size_t k = 1; k <= n; k++) {
                if (i + k >= s.size()) return false;
                unsigned char cc = (unsigned char)s[i + k];
                if ((cc & 0xC0) != 0x80) return false;
                cp = (cp << 6) | (cc & 0x3F);
            }
            if (n == 2 && (cp < 0x800 || (cp >= 0xD800 && cp <= 0xDFFF))) return false;
            if (n == 3 && (cp < 0x10000 || cp > 0x10FFFF)) return false;
            i += n + 1;
        }
        return true;
    }

    bool str(std::string& out) {
        // *p == '"'
        p++;
        while (true) {
            if (p >= end) return fail("unterminated string");
            unsigned char c = (unsigned char)*p++;
            if (c == '"') break;
            if (c < 0x20) return fail("control character in string");
            if (c != '\\') {
                out += (char)c;
                continue;
            }
            if (p >= end) return fail("unterminated escape");
            char e = *p++;
            switch (e) {
                case '"': out += '"'; break;
                case '\\': out += '\\'; break;
                case '/': out += '/'; break;
                case 'b': out += '\b'; break;
                case 'f': out += '\f'; break;
                case 'n': out += '\n'; break;
                case 'r': out += '\r'; break;
                case 't': out += '\t'; break;
                case 'u': {
                    uint32_t cp;
                    if (!hex4(cp)) return fail("bad \\u escape");
                    if (cp >= 0xD800 && cp <= 0xDBFF) {
                        uint32_t lo;
                        if (end - p < 6 || p[0] != '\\' || p[1] != 'u') return fail("lone surrogate");
                        p += 2;
                        if (!hex4(lo) || lo < 0xDC00 || lo > 0xDFFF) return fail("lone surrogate");
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                    } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                        return fail("lone surrogate");
                    }
                    utf8(out, cp);
                    break;
                }
                default: return fail("bad escape");
            }
        }
        return validUtf8(out) ? true : fail("string is not UTF-8");
    }

    bool number(Json& out) {
        const char* start = p;
        if (p < end && *p == '-') p++;
        if (p >= end) return fail("bad number");
        if (*p == '0') {
            p++;
        } else if (*p >= '1' && *p <= '9') {
            while (p < end && *p >= '0' && *p <= '9') p++;
        } else {
            return fail("bad number");
        }
        bool integral = true;
        if (p < end && *p == '.') {
            integral = false;
            p++;
            if (p >= end || *p < '0' || *p > '9') return fail("bad number");
            while (p < end && *p >= '0' && *p <= '9') p++;
        }
        if (p < end && (*p == 'e' || *p == 'E')) {
            integral = false;
            p++;
            if (p < end && (*p == '+' || *p == '-')) p++;
            if (p >= end || *p < '0' || *p > '9') return fail("bad number");
            while (p < end && *p >= '0' && *p <= '9') p++;
        }
        std::string text(start, p - start);
        if (integral && text.size() <= 19) {
            char* e = nullptr;
            errno = 0;
            long long v = strtoll(text.c_str(), &e, 10);
            if (errno == 0 && e && *e == 0) {
                out = Json::integer(v);
                return true;
            }
        }
        out = Json::number(strtod(text.c_str(), nullptr));
        return true;
    }

    bool value(Json& out, int depth) {
        ws();
        if (p >= end) return fail("unexpected end");
        char c = *p;
        if (c == '{' || c == '[') {
            if (depth + 1 > maxDepth) return fail("nested too deep");
            return c == '{' ? object(out, depth + 1) : array(out, depth + 1);
        }
        if (c == '"') {
            std::string s;
            if (!str(s)) return false;
            out = Json::string(s);
            return true;
        }
        if (c == 't') return literal("true", 4) ? (out = Json::boolean(true), true) : fail("bad literal");
        if (c == 'f') return literal("false", 5) ? (out = Json::boolean(false), true) : fail("bad literal");
        if (c == 'n') return literal("null", 4) ? (out = Json(), true) : fail("bad literal");
        return number(out);
    }

    bool array(Json& out, int depth) {
        p++;
        out = Json::array();
        ws();
        if (p < end && *p == ']') {
            p++;
            return true;
        }
        while (true) {
            Json v;
            if (!value(v, depth)) return false;
            out.push(v);
            ws();
            if (p >= end) return fail("unterminated array");
            if (*p == ',') {
                p++;
                continue;
            }
            if (*p == ']') {
                p++;
                return true;
            }
            return fail("bad array");
        }
    }

    bool object(Json& out, int depth) {
        p++;
        out = Json::object();
        ws();
        if (p < end && *p == '}') {
            p++;
            return true;
        }
        while (true) {
            ws();
            if (p >= end || *p != '"') return fail("bad member name");
            std::string key;
            if (!str(key)) return false;
            ws();
            if (p >= end || *p != ':') return fail("missing colon");
            p++;
            Json v;
            if (!value(v, depth)) return false;
            out.set(key, v);
            ws();
            if (p >= end) return fail("unterminated object");
            if (*p == ',') {
                p++;
                continue;
            }
            if (*p == '}') {
                p++;
                return true;
            }
            return fail("bad object");
        }
    }
};

}  // namespace

bool Json::parse(const char* data, size_t len, Json& out, std::string* err, int maxDepth) {
    Parser parser{data, data + len, maxDepth, ""};
    Json v;
    bool ok = parser.value(v, 0);
    if (ok) {
        parser.ws();
        if (parser.p != parser.end) ok = parser.fail("trailing characters");
    }
    if (!ok) {
        if (err) *err = parser.err;
        return false;
    }
    out = v;
    return true;
}

}  // namespace sp
