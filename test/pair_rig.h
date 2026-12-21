// A server session and a client session connected without a network, for the tests of the server side and of pairing.
#pragma once
#include <deque>
#include <map>

#include "check.h"
#include "curve25519.h"
#include "fake_server.h"
#include "pairing_records.h"
#include "role_player.h"
#include "server_session.h"
#include "session.h"

namespace tst {



/// What the player's sink saw.
struct RecordingSink : sp::PlayerSink {
    struct Chunk {
        int64_t timestamp;
        size_t len;
    };
    bool started = false, ended = false, cleared = false, clearHasFrom = false;
    sp::PcmFormat format;
    int64_t clearFrom = 0;
    std::vector<Chunk> chunks;
    int volume = -1;
    int muted = -1;
    int delay = -1;
    bool start(const sp::PcmFormat& f) override {
        started = true;
        ended = false;
        format = f;
        return true;
    }
    bool chunk(int64_t ts, const uint8_t*, size_t len) override {
        chunks.push_back({ts, len});
        return true;
    }
    void clear(bool has, int64_t from) override {
        cleared = true;
        clearHasFrom = has;
        clearFrom = from;
    }
    void end() override { ended = true; }
    void setVolume(int p) override { volume = p; }
    void setMuted(bool m) override { muted = m ? 1 : 0; }
    void setOutputDelayMs(int ms) override { delay = ms; }
};

/// The operator's side of the server: the pairing records, the tokens entered and the approvals; it persists what the session reports.
struct Creds : sp::CredentialProvider {
    std::map<std::string, sp::ClientCredentials> map;
    int lookups = 0;
    sp::ClientCredentials lookup(const std::string& clientId) override {
        lookups++;
        auto it = map.find(clientId);
        return it == map.end() ? sp::ClientCredentials() : it->second;
    }
};

struct Listener : sp::ServerSessionListener {
    int ready = 0, states = 0, paired = 0, unpaired = 0, held = 0, pairFailed = 0;
    std::string closed, failReason;
    sp::Hold lastHold = sp::Hold::None;
    uint8_t pairedPsk[32] = {0};
    Creds* creds = nullptr;
    sp::PlayerState last;
    std::vector<sp::GroupCommand> groupCommands;
    void onGroupCommand(const sp::GroupCommand& c) override { groupCommands.push_back(c); }
    void onReady() override { ready++; }
    void onPlayerState(const sp::PlayerState& s) override {
        states++;
        last = s;
    }
    void onClosed(const std::string& r) override { closed = r; }
    void onPaired(const std::string& clientId, const uint8_t psk[32]) override {
        paired++;
        memcpy(pairedPsk, psk, 32);
        if (creds != nullptr) {
            sp::ClientCredentials& c = creds->map[clientId];
            memcpy(c.longTerm, psk, 32);
            c.hasLongTerm = true;
            c.hasPairingPsk = false;
            c.approved = false;
        }
    }
    void onUnpaired(const std::string& clientId) override {
        unpaired++;
        if (creds != nullptr) creds->map.erase(clientId);
    }
    void onHeld(sp::Hold reason) override {
        held++;
        lastHold = reason;
    }
    void onPairingFailed(const std::string& reason) override {
        pairFailed++;
        failReason = reason;
    }
};

/// A server session and a client session (the speaker's) connected without a network. The two devices have clocks that differ by a known amount.
struct Pair {
    tst::Wire serverWire, clientWire;
    sp::ServerSessionConfig serverCfg;
    sp::SessionConfig clientCfg;
    RecordingSink sink;
    sp::PlayerConfig playerCfg;
    std::unique_ptr<sp::PlayerRole> player;
    std::unique_ptr<sp::ServerSession> server;
    std::unique_ptr<sp::Session> client;
    Listener listener;
    static constexpr int64_t kServerAhead = 5000000;  // the server's clock reads 5 s more than the client's

    sp::PairingRecords clientRecords{5};
    Creds creds;
    uint8_t pairingPsk[32];

    /// @param withPairing both sides have their pairing stores (records, the pairing PSK of the client, the credentials of the server)
    explicit Pair(bool clientAllowsUnpaired = true, bool withPairing = false) {
        seqKey(serverCfg.staticPrivate, 2);
        sp::x25519Base(serverCfg.staticPublic, serverCfg.staticPrivate);
        serverCfg.name = "Test server";
        seqKey(clientCfg.staticPrivate, 1);
        sp::x25519Base(clientCfg.staticPublic, clientCfg.staticPrivate);
        clientCfg.name = "Test speaker";
        clientCfg.productName = "test-speaker";
        clientCfg.softwareVersion = "1.2";
        clientCfg.allowUnpaired = clientAllowsUnpaired;
        playerCfg.supportsFlac = false;
        player.reset(new sp::PlayerRole(playerCfg, sink));
        serverWire.now = 1000000 + kServerAhead;
        clientWire.now = 1000000;
        if (withPairing) {
            seqKey(pairingPsk, 40);
            memcpy(clientCfg.pairingPsk, pairingPsk, 32);
            clientCfg.hasPairingPsk = true;
            clientCfg.records = &clientRecords;
            serverCfg.credentials = &creds;
            listener.creds = &creds;
        }
        rebuild();
    }

    /// A new connection of the same two devices (their records and credentials stay).
    void rebuild() {
        serverWire.texts.clear();
        serverWire.binaries.clear();
        clientWire.texts.clear();
        clientWire.binaries.clear();
        server.reset(new sp::ServerSession(serverCfg, serverWire));
        server->setListener(&listener);
        player.reset(new sp::PlayerRole(playerCfg, sink));
        client.reset(new sp::Session(clientCfg, clientWire));
        client->addRole(player.get());
    }

    std::string clientId() const { return sp::base64UrlEncode(clientCfg.staticPublic, 32); }
    std::string serverId() const { return sp::base64UrlEncode(serverCfg.staticPublic, 32); }
    /// The operator enters the pairing token of the client at the server.
    bool enterToken() { return server->pairWithToken(clientCfg.staticPublic, pairingPsk); }
    /// Like the owner of the server does when the token is known before the client connects.
    void storeToken() {
        sp::ClientCredentials& c = creds.map[clientId()];
        memcpy(c.pairingPsk, pairingPsk, 32);
        c.hasPairingPsk = true;
    }
    void approveClient() { creds.map[clientId()].approved = true; }

    /// Moves what each side wrote to the other until nothing is left. @return the number of messages moved
    int pump() {
        int moved = 0;
        for (int round = 0; round < 200; round++) {
            bool any = false;
            while (!serverWire.texts.empty()) {
                std::string t = serverWire.texts.front();
                serverWire.texts.pop_front();
                client->onMessage(true, (const uint8_t*)t.data(), t.size());
                any = true;
                moved++;
            }
            while (!serverWire.binaries.empty()) {
                std::vector<uint8_t> b = serverWire.binaries.front();
                serverWire.binaries.pop_front();
                client->onMessage(false, b.data(), b.size());
                any = true;
                moved++;
            }
            while (!clientWire.texts.empty()) {
                std::string t = clientWire.texts.front();
                clientWire.texts.pop_front();
                server->onMessage(true, (const uint8_t*)t.data(), t.size());
                any = true;
                moved++;
            }
            while (!clientWire.binaries.empty()) {
                std::vector<uint8_t> b = clientWire.binaries.front();
                clientWire.binaries.pop_front();
                server->onMessage(false, b.data(), b.size());
                any = true;
                moved++;
            }
            if (!any) break;
        }
        return moved;
    }

    /// Delivers what the server wrote to the client, once (one round). @return the number of messages
    int toClient() {
        int moved = 0;
        std::deque<std::string> texts;
        texts.swap(serverWire.texts);
        for (const std::string& t : texts) {
            client->onMessage(true, (const uint8_t*)t.data(), t.size());
            moved++;
        }
        std::deque<std::vector<uint8_t>> bins;
        bins.swap(serverWire.binaries);
        for (const std::vector<uint8_t>& b : bins) {
            client->onMessage(false, b.data(), b.size());
            moved++;
        }
        return moved;
    }
    /// Delivers what the client wrote to the server, once.
    int toServer() {
        int moved = 0;
        std::deque<std::string> texts;
        texts.swap(clientWire.texts);
        for (const std::string& t : texts) {
            server->onMessage(true, (const uint8_t*)t.data(), t.size());
            moved++;
        }
        std::deque<std::vector<uint8_t>> bins;
        bins.swap(clientWire.binaries);
        for (const std::vector<uint8_t>& b : bins) {
            server->onMessage(false, b.data(), b.size());
            moved++;
        }
        return moved;
    }

    /// Both devices' time moves by the same amount.
    void advance(int64_t micros) {
        serverWire.now += micros;
        clientWire.now += micros;
    }

    bool connect() {
        server->start();
        client->start();  // the client sends client/init
        pump();
        return server->active() && client->phase() == sp::Session::Active;
    }
};


}  // namespace tst
