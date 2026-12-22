// Helpers for the fuzz tests: a seeded generator (every failure is reproducible from its seed, which the tests print), random JSON texts built from the keys and values that the
// protocol cares about (so that the interesting branches are reached, not only the first parse error), and mutation of valid messages. The number of rounds of every test is
// scaled by the environment variable FUZZ_ROUNDS (a factor, default 1): FUZZ_ROUNDS=50 ./unit_tests fuzz_ for a long run, best in a build with SANITIZE=ON.
#pragma once
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

namespace fz {

struct Rng {
    uint64_t s;
    explicit Rng(uint64_t seed) : s(seed * 0x9E3779B97F4A7C15ull + 0x1234567ull) {}
    uint64_t next() {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        return s;
    }
    uint32_t below(uint32_t n) { return n == 0 ? 0 : (uint32_t)(next() % n); }
    int range(int lo, int hi) { return lo + (int)below((uint32_t)(hi - lo + 1)); }
    bool chance(int percent) { return (int)below(100) < percent; }
    template <class T>
    const T& pick(const std::vector<T>& v) {
        return v[below((uint32_t)v.size())];
    }
};

/// How many times the number of rounds of a test is multiplied (FUZZ_ROUNDS, at least 1).
inline int factor() {
    static int f = [] {
        const char* e = getenv("FUZZ_ROUNDS");
        int v = e != nullptr ? atoi(e) : 1;
        return v < 1 ? 1 : v;
    }();
    return f;
}
inline int rounds(int base) { return base * factor(); }

inline std::string randomString(Rng& r) {
    static const std::vector<std::string> fixed = {"",       "mel",    "log",     "lin",      "loudness", "spectrum", "peak",   "f_peak",  "beat",   "volume",
                                                    "mute",   "play",   "add_player", "remove_player", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "pcm", "flac",  "visualizer@v1",
                                                    "player", "x",      "\\u0000", "\\ud800", "caf\\u00e9", "\\\\", "\\\""};
    if (r.chance(70)) return fixed[r.below((uint32_t)fixed.size())];
    int n = r.chance(10) ? r.range(200, 400) : r.range(0, 12);
    std::string s;
    for (int i = 0; i < n; i++) s += (char)('a' + r.below(26));
    return s;
}

inline std::string randomNumber(Rng& r) {
    static const std::vector<std::string> fixed = {"0",           "1",          "-1",           "2",         "8",          "16",         "30",         "50",       "255",
                                                    "256",         "257",        "1000",         "16000",     "65535",      "65536",      "1000000",    "1000001",  "2147483647",
                                                    "2147483648",  "4294967296", "9223372036854775807", "-9223372036854775808", "1.5", "-0.5", "1e300", "1e-300", "0.0",    "-0"};
    if (r.chance(75)) return fixed[r.below((uint32_t)fixed.size())];
    return std::to_string(r.range(-100000, 100000));
}

/// A random JSON text of at most {@code depth} levels: objects whose keys are mostly the ones of the protocol, arrays, numbers (also huge and fractional), strings, booleans, null.
inline std::string randomJson(Rng& r, int depth = 4) {
    static const std::vector<std::string> keys = {"types",      "rate_max", "spectrum", "n_disp_bins", "scale",     "f_min",     "f_max",     "available", "visualizer", "player",
                                                   "volume",     "muted",    "command",  "metadata",    "controller", "group",    "group_id",  "host",      "port",       "path",
                                                   "name",       "player_id", "to_group_id", "supported_commands", "max_groups", "max_players", "groups", "pending_players", "state", "error",
                                                   "_yaacc_group", "output_delay_ms", "required_lead_time_ms", "min_buffer_ms", "roles", "from_timestamp", "server_transmitted"};
    int kind = depth <= 0 ? r.range(2, 6) : r.range(0, 8);
    switch (kind) {
        case 0:
        case 1: {
            std::string s = "{";
            int n = r.range(0, 6);
            for (int i = 0; i < n; i++) {
                if (i) s += ",";
                std::string key = r.chance(85) ? keys[r.below((uint32_t)keys.size())] : randomString(r);
                s += "\"" + key + "\":" + randomJson(r, depth - 1);
            }
            return s + "}";
        }
        case 7:
        case 8: {
            std::string s = "[";
            int n = r.chance(5) ? r.range(30, 70) : r.range(0, 5);
            for (int i = 0; i < n; i++) {
                if (i) s += ",";
                s += randomJson(r, depth - 1);
            }
            return s + "]";
        }
        case 2:
        case 3: return randomNumber(r);
        case 4: return "\"" + randomString(r) + "\"";
        case 5: return r.chance(50) ? "true" : "false";
        default: return "null";
    }
}

/// A random JSON object (the payload of a message).
inline std::string randomObject(Rng& r, int depth = 3) {
    for (int i = 0; i < 20; i++) {
        std::string j = randomJson(r, depth);
        if (!j.empty() && j[0] == '{') return j;
    }
    return "{}";
}

/// A copy of {@code in} with a few random changes: flipped bits, bytes replaced, a cut, bytes inserted or repeated.
inline std::vector<uint8_t> mutate(Rng& r, std::vector<uint8_t> in) {
    int edits = r.range(1, 4);
    for (int e = 0; e < edits; e++) {
        switch (r.below(6)) {
            case 0:
                if (!in.empty()) in[r.below((uint32_t)in.size())] ^= (uint8_t)(1u << r.below(8));
                break;
            case 1:
                if (!in.empty()) in[r.below((uint32_t)in.size())] = (uint8_t)r.below(256);
                break;
            case 2:
                if (!in.empty()) in.resize(r.below((uint32_t)in.size()));
                break;
            case 3:
                in.insert(in.begin() + (in.empty() ? 0 : r.below((uint32_t)in.size())), (uint8_t)r.below(256));
                break;
            case 4:
                if (in.size() > 2) {
                    size_t from = r.below((uint32_t)in.size()), len = 1 + r.below((uint32_t)std::min<size_t>(16, in.size() - from));
                    std::vector<uint8_t> part(in.begin() + from, in.begin() + from + len);
                    in.insert(in.begin() + from, part.begin(), part.end());
                }
                break;
            default:
                if (!in.empty()) in[r.below((uint32_t)in.size())] = (r.chance(50) ? 0x00 : 0xFF);
                break;
        }
    }
    return in;
}

inline std::vector<uint8_t> randomBytes(Rng& r, size_t n) {
    std::vector<uint8_t> v(n);
    for (auto& b : v) b = (uint8_t)r.below(256);
    return v;
}

}  // namespace fz
