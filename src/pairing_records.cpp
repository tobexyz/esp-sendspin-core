#include "pairing_records.h"

#include <cstdlib>
#include <cstring>

#include "noise.h"
#include "sp_base64.h"

namespace sp {

const PairingRecord* PairingRecords::find(const std::string& peerId) const {
    for (const PairingRecord& r : records_) {
        if (r.peerId == peerId) return &r;
    }
    return nullptr;
}

PairingRecord* PairingRecords::findMutable(const std::string& peerId) {
    for (PairingRecord& r : records_) {
        if (r.peerId == peerId) return &r;
    }
    return nullptr;
}

const PairingRecord* PairingRecords::findByPskId(const std::string& id) const {
    for (const PairingRecord& r : records_) {
        if (pskId(r.psk) == id) return &r;
    }
    return nullptr;
}

void PairingRecords::put(const std::string& peerId, const uint8_t psk[32], const std::vector<std::string>& pinned, const std::string& name) {
    PairingRecord* existing = findMutable(peerId);
    if (existing != nullptr) {
        memcpy(existing->psk, psk, 32);
        existing->lastUse = ++tick_;
        existing->name = name.substr(0, 32);
        return;
    }
    while (records_.size() >= capacity_) {
        size_t victim = records_.size();
        for (size_t i = 0; i < records_.size(); i++) {
            bool isPinned = false;
            for (const std::string& p : pinned) isPinned = isPinned || p == records_[i].peerId;
            if (isPinned) continue;
            if (victim == records_.size() || records_[i].lastUse < records_[victim].lastUse) victim = i;
        }
        if (victim == records_.size()) break;  // all are pinned
        records_.erase(records_.begin() + (long)victim);
    }
    PairingRecord r;
    r.peerId = peerId;
    memcpy(r.psk, psk, 32);
    r.lastUse = ++tick_;
    r.name = name.substr(0, 32);
    records_.push_back(r);
}

bool PairingRecords::remove(const std::string& peerId) {
    for (size_t i = 0; i < records_.size(); i++) {
        if (records_[i].peerId == peerId) {
            memset(records_[i].psk, 0, 32);
            records_.erase(records_.begin() + (long)i);
            return true;
        }
    }
    return false;
}

void PairingRecords::touch(const std::string& peerId) {
    PairingRecord* r = findMutable(peerId);
    if (r != nullptr) r->lastUse = ++tick_;
}

void PairingRecords::clear() {
    for (PairingRecord& r : records_) memset(r.psk, 0, 32);
    records_.clear();
}

std::string PairingRecords::serialise() const {
    std::string out;
    for (const PairingRecord& r : records_) {
        out += r.peerId;
        out += ' ';
        out += base64UrlEncode(r.psk, 32);
        out += ' ';
        out += std::to_string(r.lastUse);
        if (!r.name.empty()) {
            out += ' ';
            out += base64UrlEncode((const uint8_t*)r.name.data(), r.name.size());
        }
        out += '\n';
    }
    return out;
}

bool PairingRecords::parse(const std::string& text) {
    std::vector<PairingRecord> parsed;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t end = text.find('\n', pos);
        if (end == std::string::npos) end = text.size();
        std::string line = text.substr(pos, end - pos);
        pos = end + 1;
        if (line.empty()) continue;
        size_t a = line.find(' ');
        size_t b = a == std::string::npos ? a : line.find(' ', a + 1);
        if (a != 43 || b != 87) return false;
        std::vector<uint8_t> key, psk;
        if (!base64UrlDecode(line.substr(0, 43), key) || key.size() != 32) return false;
        if (!base64UrlDecode(line.substr(a + 1, 43), psk) || psk.size() != 32) return false;
        std::string use = line.substr(b + 1);
        std::string name;
        size_t c = use.find(' ');
        if (c != std::string::npos) {
            std::vector<uint8_t> raw;
            if (!base64UrlDecode(use.substr(c + 1), raw) || raw.size() > 32) return false;
            name.assign((const char*)raw.data(), raw.size());
            use = use.substr(0, c);
        }
        if (use.empty() || use.size() > 10 || use.find_first_not_of("0123456789") != std::string::npos) return false;
        PairingRecord r;
        r.peerId = line.substr(0, 43);
        memcpy(r.psk, psk.data(), 32);
        r.lastUse = (uint32_t)strtoul(use.c_str(), nullptr, 10);
        r.name = name;
        bool dup = false;
        for (const PairingRecord& p : parsed) dup = dup || p.peerId == r.peerId;
        if (!dup) parsed.push_back(r);
    }
    while (parsed.size() > capacity_) {
        size_t victim = 0;
        for (size_t i = 1; i < parsed.size(); i++) {
            if (parsed[i].lastUse < parsed[victim].lastUse) victim = i;
        }
        parsed.erase(parsed.begin() + (long)victim);
    }
    clear();
    records_ = parsed;
    tick_ = 0;
    for (const PairingRecord& r : records_) {
        if (r.lastUse > tick_) tick_ = r.lastUse;
    }
    return true;
}

}  // namespace sp
