// The metadata role on the server side: a client that lists metadata@v1 gets it activated and the state of the current track in server/state; changes are sent, repeats are not.
#include "check.h"
#include "scripted_client.h"

using sp::TrackMetadata;
using tst::ScriptedClient;

namespace {
/// A client with the metadata role (and the player role unless {@code player} is false) that the operator approved, so that the roles are activated.
struct MetaRig : ScriptedClient {
    explicit MetaRig(bool player = true, bool serve = true) {
        allowUnpaired = true;
        withPlayer = player;
        withMetadata = true;
        serverCfg.serveMetadata = serve;
        serverCfg.servePlayer = player;
        server.reset(new sp::ServerSession(serverCfg, serverWire));
        server->setListener(&listener);
        creds.map[clientId()].approved = true;
    }
};

const sp::Json* metadataOf(const sp::Json& state) {
    const sp::Json* p = state.get("payload");
    return p != nullptr ? p->get("metadata") : nullptr;
}
}  // namespace

TEST(metadata_role_is_activated_when_the_client_lists_it_and_the_server_serves_it) {
    MetaRig r;
    CHECK(r.connect());  // consumes the server/activate
    CHECK(r.server->active());
    CHECK(r.server->metadataActive());
}

TEST(metadata_role_is_not_activated_when_the_server_does_not_serve_it) {
    MetaRig r(true, false);
    CHECK(r.connect());
    CHECK(!r.server->metadataActive());
    sp::TrackMetadata m;
    m.title = "x";
    r.server->setMetadata(m);
    sp::Json j;
    while (r.receive(j)) CHECK(metadataOf(j) == nullptr);
}

TEST(metadata_role_the_activation_names_the_role) {
    MetaRig r;
    r.keepActivation = true;
    CHECK(r.connect());
    const sp::Json* roles = r.lastActivate.get("payload") != nullptr ? r.lastActivate.get("payload")->get("active_roles") : nullptr;
    CHECK(roles != nullptr);
    bool player = false, metadata = false;
    for (size_t i = 0; roles != nullptr && i < roles->size(); i++) {
        player = player || roles->at(i).asString() == "player@v1";
        metadata = metadata || roles->at(i).asString() == "metadata@v1";
    }
    CHECK(player && metadata);
}

TEST(metadata_role_a_client_with_only_the_metadata_role_is_served) {
    MetaRig r(false);
    CHECK(r.connect());
    CHECK(r.server->active());
    CHECK(r.server->metadataActive());
    CHECK(!r.server->client().hasPlayer);
}

TEST(metadata_role_the_state_follows_the_activation_promptly_and_carries_the_track) {
    MetaRig r;
    TrackMetadata m;
    m.title = "Song";
    m.artist = "Band";
    m.album = "Record";
    m.albumArtist = "Various";
    m.year = 2024;
    m.track = 3;
    r.server->setMetadata(m);  // before the client is there: kept for the activation
    CHECK(r.connect());
    sp::Json j;
    bool found = false;
    while (r.receive(j)) {
        const sp::Json* md = metadataOf(j);
        if (md == nullptr) continue;
        found = true;
        CHECK_EQ(md->get("title")->asString(), std::string("Song"));
        CHECK_EQ(md->get("artist")->asString(), std::string("Band"));
        CHECK_EQ(md->get("album")->asString(), std::string("Record"));
        CHECK_EQ(md->get("album_artist")->asString(), std::string("Various"));
        CHECK_EQ(md->get("year")->asInt(), (int64_t)2024);
        CHECK_EQ(md->get("track")->asInt(), (int64_t)3);
        CHECK(md->get("timestamp") != nullptr && md->get("timestamp")->isInt());
        CHECK(md->get("progress") == nullptr);  // none given: the client's position is cleared
    }
    CHECK(found);
}

TEST(metadata_role_an_empty_state_is_sent_when_there_is_no_track) {
    MetaRig r;
    CHECK(r.connect());
    sp::Json j;
    bool found = false;
    while (r.receive(j)) {
        const sp::Json* md = metadataOf(j);
        if (md == nullptr) continue;
        found = true;  // "MUST NOT activate such a role until it can provide a complete state object": an empty one is complete
        CHECK(md->get("timestamp") != nullptr);
        CHECK(md->get("title") == nullptr);
    }
    CHECK(found);
}

TEST(metadata_role_a_change_is_sent_and_a_repeat_is_not) {
    MetaRig r;
    CHECK(r.connect());
    sp::Json j;
    while (r.receive(j)) {
    }
    TrackMetadata m;
    m.title = "One";
    r.server->setMetadata(m);
    CHECK(r.receive(j));
    CHECK(metadataOf(j) != nullptr);
    CHECK_EQ(metadataOf(j)->get("title")->asString(), std::string("One"));
    r.server->setMetadata(m);
    CHECK(r.silent());
    m.title = "Two";
    r.serverWire.now += 1000;
    r.server->setMetadata(m);
    CHECK(r.receive(j));
    CHECK_EQ(metadataOf(j)->get("title")->asString(), std::string("Two"));
    int64_t t = metadataOf(j)->get("timestamp")->asInt();
    CHECK_EQ(t, r.serverWire.now);  // the server clock: the metadata takes effect now
}

TEST(metadata_role_progress_is_sent_when_given) {
    MetaRig r;
    CHECK(r.connect());
    sp::Json j;
    while (r.receive(j)) {
    }
    TrackMetadata m;
    m.title = "Live";
    m.hasProgress = true;
    m.progressMs = 1500;
    m.durationMs = 0;  // unlimited: a live stream
    m.speedMilli = 1000;
    r.server->setMetadata(m);
    CHECK(r.receive(j));
    const sp::Json* pr = metadataOf(j)->get("progress");
    CHECK(pr != nullptr);
    if (pr != nullptr) {
        CHECK_EQ(pr->get("track_progress")->asInt(), (int64_t)1500);
        CHECK_EQ(pr->get("track_duration")->asInt(), (int64_t)0);
        CHECK_EQ(pr->get("playback_speed")->asInt(), (int64_t)1000);
    }
    // paused: speed 0
    m.speedMilli = 0;
    r.server->setMetadata(m);
    CHECK(r.receive(j));
    CHECK_EQ(metadataOf(j)->get("progress")->get("playback_speed")->asInt(), (int64_t)0);
}

TEST(metadata_role_a_moving_position_alone_is_not_a_new_state) {
    MetaRig r;
    CHECK(r.connect());
    sp::Json j;
    while (r.receive(j)) {
    }
    TrackMetadata m;
    m.title = "Live";
    m.hasProgress = true;
    m.progressMs = 1000;
    r.server->setMetadata(m);
    CHECK(r.receive(j));
    m.progressMs = 2000;  // a second later: the client extrapolates, nothing is sent
    r.server->setMetadata(m);
    CHECK(r.silent());
    m.durationMs = 180000;  // a duration that becomes known is a change
    r.server->setMetadata(m);
    CHECK(r.receive(j));
    CHECK_EQ(metadataOf(j)->get("progress")->get("track_progress")->asInt(), (int64_t)2000);  // with the position of now
}

TEST(metadata_role_strings_are_cut_at_255_bytes_without_breaking_a_character) {
    MetaRig r;
    CHECK(r.connect());
    sp::Json j;
    while (r.receive(j)) {
    }
    TrackMetadata m;
    m.title = std::string(254, 'a') + "\xC3\xA4" + "tail";  // the two bytes of a-umlaut start at byte 254 and would end at 256
    m.artist = std::string(300, 'b');
    r.server->setMetadata(m);
    CHECK(r.receive(j));
    CHECK_EQ(metadataOf(j)->get("title")->asString(), std::string(254, 'a'));
    CHECK_EQ(metadataOf(j)->get("artist")->asString().size(), (size_t)255);
}

TEST(metadata_role_no_state_is_sent_to_a_client_without_the_role) {
    ScriptedClient c;  // only the player role
    c.allowUnpaired = true;
    c.serverCfg.serveMetadata = true;
    c.server.reset(new sp::ServerSession(c.serverCfg, c.serverWire));
    c.server->setListener(&c.listener);
    c.creds.map[c.clientId()].approved = true;
    CHECK(c.connect());
    CHECK(!c.server->metadataActive());
    TrackMetadata m;
    m.title = "x";
    c.server->setMetadata(m);
    sp::Json j;
    while (c.receive(j)) CHECK(metadataOf(j) == nullptr);
}
