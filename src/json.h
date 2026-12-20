// A small strict JSON reader and writer for the protocol messages: bounded size and depth, integers kept exact (64 bit).
#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace sp {

class Json {
public:
    enum Type { Null, Bool, Int, Double, String, Array, Object };

    Json() : type_(Null), b_(false), i_(0), d_(0) {}
    static Json boolean(bool v) {
        Json j;
        j.type_ = Bool;
        j.b_ = v;
        return j;
    }
    static Json integer(int64_t v) {
        Json j;
        j.type_ = Int;
        j.i_ = v;
        j.d_ = (double)v;
        return j;
    }
    static Json number(double v) {
        Json j;
        j.type_ = Double;
        j.d_ = v;
        return j;
    }
    static Json string(const std::string& v) {
        Json j;
        j.type_ = String;
        j.s_ = v;
        return j;
    }
    static Json array() {
        Json j;
        j.type_ = Array;
        return j;
    }
    static Json object() {
        Json j;
        j.type_ = Object;
        return j;
    }

    Type type() const { return type_; }
    bool isNull() const { return type_ == Null; }
    bool isBool() const { return type_ == Bool; }
    bool isInt() const { return type_ == Int; }
    bool isNumber() const { return type_ == Int || type_ == Double; }
    bool isString() const { return type_ == String; }
    bool isArray() const { return type_ == Array; }
    bool isObject() const { return type_ == Object; }

    bool asBool() const { return b_; }
    int64_t asInt() const { return type_ == Int ? i_ : (int64_t)d_; }
    double asDouble() const { return type_ == Int ? (double)i_ : d_; }
    const std::string& asString() const { return s_; }

    size_t size() const { return type_ == Array ? items_.size() : members_.size(); }
    const Json& at(size_t i) const { return items_[i]; }
    /// The members of an object in the order they were set or read (a name that was set twice is there twice; {@link #get} gives the last).
    const std::string& keyAt(size_t i) const { return members_[i].first; }
    const Json& valueAt(size_t i) const { return members_[i].second; }
    /// The member of an object, null if there is none (the last of equal names wins).
    const Json* get(const char* key) const;
    bool has(const char* key) const { return get(key) != nullptr; }

    Json& set(const std::string& key, const Json& v);
    Json& push(const Json& v);

    std::string dump() const;

    /// Parses one document. @param maxDepth the deepest nesting allowed (the root is level 1) @return false with a reason in err
    static bool parse(const char* data, size_t len, Json& out, std::string* err = nullptr, int maxDepth = 10);
    static bool parse(const std::string& text, Json& out, std::string* err = nullptr, int maxDepth = 10) {
        return parse(text.data(), text.size(), out, err, maxDepth);
    }

private:
    void dumpTo(std::string& out) const;

    Type type_;
    bool b_;
    int64_t i_;
    double d_;
    std::string s_;
    std::vector<Json> items_;
    std::vector<std::pair<std::string, Json>> members_;
};

/// Quotes and escapes a string as a JSON string.
std::string jsonQuote(const std::string& text);

}  // namespace sp
