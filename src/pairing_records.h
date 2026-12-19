// Pairing records: a long-term PSK per peer. On a client the peer is a server (its server_id), on a server it is a client (its client_id).
// A client keeps at least 5 (the specification), evicts the least recently used one when a new pairing finds it full and never evicts one that backs an open connection.
#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace sp {

struct PairingRecord {
    std::string peerId;  // 43 characters, base64url of the public key of the peer
    uint8_t psk[32];     // the long-term PSK
    uint32_t lastUse;    // a counter: higher is more recent
    std::string name;    // what the peer called itself when it paired (at most 32 bytes), for the operator's list
};

class PairingRecords {
public:
    explicit PairingRecords(size_t capacity = 8) : capacity_(capacity < 1 ? 1 : capacity), tick_(0) {}

    size_t size() const { return records_.size(); }
    size_t capacity() const { return capacity_; }
    const std::vector<PairingRecord>& all() const { return records_; }
    const PairingRecord* find(const std::string& peerId) const;
    /// The record whose psk_id is this one (see pskId in noise.h) or null.
    const PairingRecord* findByPskId(const std::string& pskId) const;
    /// Stores the record, replacing the one of the same peer; when full the least recently used record that is not in {@code pinned} goes (if all are pinned the table grows: a pairing never fails for lack of room).
    void put(const std::string& peerId, const uint8_t psk[32], const std::vector<std::string>& pinned, const std::string& name = std::string());
    bool remove(const std::string& peerId);
    /// Marks the record as used now.
    void touch(const std::string& peerId);
    void clear();

    /// One line per record: "peerId psk lastUse name" (the name in base64url, left out when empty). For the NVS.
    std::string serialise() const;
    /// Replaces the records by those of the text (the least recently used beyond the capacity are dropped). @return false for a malformed text (nothing is changed)
    bool parse(const std::string& text);

private:
    PairingRecord* findMutable(const std::string& peerId);
    size_t capacity_;
    uint32_t tick_;
    std::vector<PairingRecord> records_;
};

}  // namespace sp
