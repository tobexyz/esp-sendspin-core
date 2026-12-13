// A very small test harness: CHECK / CHECK_EQ, and tests registered with TEST(name) { ... }.
#pragma once
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <functional>
#include <string>
#include <vector>

namespace tst {

struct Case {
    const char* name;
    std::function<void()> fn;
};

inline std::vector<Case>& cases() {
    static std::vector<Case> c;
    return c;
}

inline int& failures() {
    static int f = 0;
    return f;
}

struct Reg {
    Reg(const char* n, std::function<void()> f) { cases().push_back({n, f}); }
};

inline std::string hex(const uint8_t* d, size_t n) {
    static const char* digits = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n; i++) {
        s += digits[d[i] >> 4];
        s += digits[d[i] & 15];
    }
    return s;
}

inline std::string hex(const std::vector<uint8_t>& v) { return hex(v.data(), v.size()); }

inline std::vector<uint8_t> unhex(const std::string& s) {
    std::vector<uint8_t> out;
    for (size_t i = 0; i + 1 < s.size(); i += 2) out.push_back((uint8_t)std::stoi(s.substr(i, 2), nullptr, 16));
    return out;
}

}  // namespace tst

#define TEST(name)                                          \
    static void test_##name();                              \
    static tst::Reg reg_##name(#name, test_##name);         \
    static void test_##name()

#define CHECK(cond)                                                                       \
    do {                                                                                  \
        if (!(cond)) {                                                                    \
            printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                      \
            tst::failures()++;                                                            \
        }                                                                                 \
    } while (0)

#define CHECK_EQ(a, b)                                                                                           \
    do {                                                                                                         \
        auto va = (a);                                                                                           \
        auto vb = (b);                                                                                           \
        if (!(va == vb)) {                                                                                       \
            printf("  FAIL %s:%d: %s == %s\n", __FILE__, __LINE__, #a, #b);                                      \
            tst::failures()++;                                                                                   \
        }                                                                                                        \
    } while (0)

#define CHECK_STR(a, b)                                                                                          \
    do {                                                                                                         \
        std::string va = (a);                                                                                    \
        std::string vb = (b);                                                                                    \
        if (va != vb) {                                                                                          \
            printf("  FAIL %s:%d: %s\n    got  %s\n    want %s\n", __FILE__, __LINE__, #a, va.c_str(), vb.c_str()); \
            tst::failures()++;                                                                                   \
        }                                                                                                        \
    } while (0)
