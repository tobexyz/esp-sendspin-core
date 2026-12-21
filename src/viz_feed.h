// The frames of the visualizer role for one connection: from the audio that the analyzer holds, and the state of the client, it decides when the stream starts, is
// updated, cleared and ended (the rules of the specification: the stream runs only while the client has said what it wants, is available and the group plays; it is
// updated in place when what the client asks changes; a jump in the audio is a stream/clear) and makes the frames of a chunk: a periodic type every whole number of
// chunks, an onset whenever one was found, in the order of their times. The two halves belong to two tasks of the owner: {@link #frames} runs where the audio is
// analysed, {@link #pump} on the task of the connection; the owner serialises the calls (a mutex), this class has none. A frame that the client cannot take is dropped,
// never sent late.
#pragma once
#include <cstdint>
#include <deque>
#include <vector>

#include "server_session.h"
#include "viz_analyzer.h"
#include "visualizer.h"

namespace sp {

/// The lock of the owner (a no-op where there is one task).
class VizLock {
public:
    virtual ~VizLock() {}
    virtual void lock() = 0;
    virtual void unlock() = 0;
};

/// Where the messages go: the connection (see SessionVizOut), or a recording sink in the tests.
class VizOut {
public:
    virtual ~VizOut() {}
    /// The role is active on the connection.
    virtual bool active() = 0;
    virtual const VizClientState& state() = 0;
    /// stream/start (also to update a stream in place). @return false if it could not be sent
    virtual bool start(const VizServerConfig& config) = 0;
    /// One frame. @return false if it was not sent (past, or the buffer of the client is full)
    virtual bool send(uint8_t type, int64_t timestampMicros, const std::vector<uint8_t>& body) = 0;
    virtual void clear() = 0;
    virtual void end() = 0;
};

/// The connection as the sink of the frames.
class SessionVizOut : public VizOut {
public:
    explicit SessionVizOut(ServerSession& session) : s_(session) {}
    bool active() override { return s_.visualizerActive(); }
    const VizClientState& state() override { return s_.visualizerState(); }
    bool start(const VizServerConfig& config) override { return s_.startVisualizer(config); }
    bool send(uint8_t type, int64_t ts, const std::vector<uint8_t>& body) override { return s_.sendVisualizerFrame(type, ts, body); }
    void clear() override { s_.clearVisualizer(); }
    void end() override { s_.endVisualizer(); }

private:
    ServerSession& s_;
};

class VizFeed {
public:
    /// The most frames that wait for the connection; more are dropped.
    static constexpr size_t kQueueLimit = 64;

    /// The lock that guards the state shared by {@link #pump} and {@link #frames} (null: none). It is held for short sections only: nothing is written to the connection
    /// while it is held.
    void setLock(VizLock* lock) { lock_ = lock; }
    /// The connection ended: the stream is forgotten without a message.
    void reset();

    /// The task of the connection, every few milliseconds: looks at what the client wants and whether the group plays, starts, updates, clears or ends the stream, and sends the
    /// frames that wait.
    void pump(VizOut& out, bool groupPlaying);

    /// The task of the audio, after each chunk was given to the analyzer: the frames of this connection for it (nothing while no stream runs).
    void frames(VizAnalyzer& analyzer);

    /// The audio jumped (a seek, a skip, a restarted timeline): what the client holds is cleared at the next {@link #pump}.
    void audioJumped();

    bool streaming() const { return streaming_; }
    /// True while frames are made: the audio is analysed only then (the cheap test of the owner before it gives a chunk to the analyzer).
    bool wantsFrames() const { return streaming_; }
    uint32_t sent() const { return sent_; }
    uint32_t dropped() const { return dropped_; }
    size_t waiting() const { return queue_.size(); }

private:
    struct Frame {
        uint8_t type;
        int64_t ts;
        std::vector<uint8_t> body;
    };
    struct Hold {
        explicit Hold(VizLock* l) : l_(l) {
            if (l_ != nullptr) l_->lock();
        }
        ~Hold() {
            if (l_ != nullptr) l_->unlock();
        }
        VizLock* l_;
    };
    void push(uint8_t type, int64_t ts, std::vector<uint8_t> body);
    void stop();

    VizLock* lock_ = nullptr;

    bool streaming_ = false;
    VizServerConfig config_;
    int periodChunks_ = 1;
    int chunkCount_ = 0;
    int64_t lastTs_ = INT64_MIN;
    bool clearPending_ = false;
    std::deque<Frame> queue_;
    uint32_t sent_ = 0;
    uint32_t dropped_ = 0;
};

}  // namespace sp
