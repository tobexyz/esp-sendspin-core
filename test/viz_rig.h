// A real client session with the visualizer role (the one the visualizer firmware runs) on the other end of a simulated wire from a ServerSession that serves the role.
#pragma once
#include <deque>
#include <memory>

#include "curve25519.h"
#include "role_visualizer.h"
#include "server_session.h"
#include "session.h"

namespace tst {

struct VizWire : sp::SessionHooks {
    std::deque<std::string> texts;
    std::deque<std::vector<uint8_t>> binaries;
    int64_t* clock;
    int64_t offset;
    uint8_t counter = 1;
    VizWire(int64_t* c, int64_t o) : clock(c), offset(o) {}
    void sendText(const std::string& t) override { texts.push_back(t); }
    void sendBinary(const uint8_t* d, size_t n) override { binaries.emplace_back(d, d + n); }
    int64_t nowMicros() override { return *clock + offset; }
    void randomBytes(uint8_t* out, size_t len) override {
        for (size_t i = 0; i < len; i++) out[i] = (uint8_t)(counter * 31 + i * 7 + 5);
        counter++;
    }
};

struct VizPeer : sp::ServerSessionListener {
    VizWire serverWire, clientWire;
    sp::VizRequest request;
    std::unique_ptr<sp::VisualizerRole> role;
    std::unique_ptr<sp::Session> client;
    std::unique_ptr<sp::ServerSession> server;
    int stateEvents = 0;
    uint8_t serverKey[32], clientKey[32];

    VizPeer(int64_t* clock, const sp::VizRequest& asked, uint32_t capacity = 24 * 1024, bool serve = true) : serverWire(clock, 0), clientWire(clock, -5000000), request(asked) {
        for (int i = 0; i < 32; i++) {
            serverKey[i] = (uint8_t)(i * 3 + 1);
            clientKey[i] = (uint8_t)(i * 5 + 2);
        }
        sp::SessionConfig cc;
        memcpy(cc.staticPrivate, clientKey, 32);
        sp::x25519Base(cc.staticPublic, clientKey);
        cc.name = "Display";
        role.reset(new sp::VisualizerRole(request, capacity));
        client.reset(new sp::Session(cc, clientWire));
        client->addRole(role.get());
        sp::ServerSessionConfig sc;
        memcpy(sc.staticPrivate, serverKey, 32);
        sp::x25519Base(sc.staticPublic, serverKey);
        sc.name = "Server";
        sc.servePlayer = false;
        sc.serveVisualizer = serve;
        server.reset(new sp::ServerSession(sc, serverWire));
        server->setListener(this);
        server->start();
        client->start();
        pump();
    }

    void onVisualizerState(const sp::VizClientState&) override { stateEvents++; }

    void pump() {
        for (int round = 0; round < 100; round++) {
            bool any = false;
            while (!serverWire.texts.empty()) {
                std::string t = serverWire.texts.front();
                serverWire.texts.pop_front();
                client->onMessage(true, (const uint8_t*)t.data(), t.size());
                any = true;
            }
            while (!serverWire.binaries.empty()) {
                std::vector<uint8_t> b = serverWire.binaries.front();
                serverWire.binaries.pop_front();
                client->onMessage(false, b.data(), b.size());
                any = true;
            }
            while (!clientWire.texts.empty()) {
                std::string t = clientWire.texts.front();
                clientWire.texts.pop_front();
                server->onMessage(true, (const uint8_t*)t.data(), t.size());
                any = true;
            }
            while (!clientWire.binaries.empty()) {
                std::vector<uint8_t> b = clientWire.binaries.front();
                clientWire.binaries.pop_front();
                server->onMessage(false, b.data(), b.size());
                any = true;
            }
            if (!any) break;
        }
    }

    void step() {
        server->tick();
        client->tick();
        pump();
    }

    /// Lets the time pass in steps of {@code stepMicros}, so that the client sets its clock by the server's (it needs a few exchanges).
    void settle(int64_t* clock, int steps = 60, int64_t stepMicros = 50000) {
        for (int i = 0; i < steps; i++) {
            *clock += stepMicros;
            step();
        }
    }
};

}  // namespace tst
