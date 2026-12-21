// The visualizer role of a client as a plug-in of the session: the stream of frames (see visualizer.h) and what the client asks of the server.
#pragma once
#include "role.h"
#include "visualizer.h"

namespace sp {

class VisualizerRole : public Role {
public:
    /// @param bufferCapacity the {@code buffer_capacity} of {@code visualizer@v1_support} in bytes
    VisualizerRole(const VizRequest& request, uint32_t bufferCapacity) : request_(request), bufferCapacity_(bufferCapacity) {}

    const char* id() const override { return kVisualizerRole; }
    void bind(RoleContext* context) override { ctx_ = context; }
    void addHello(Json& hello) override;
    void addState(Json& state) override;
    bool takesBinary(int id) const override { return id >= kVizLoudness && id <= kVizPeak; }
    int onBinary(int id, const uint8_t* body, size_t len) override;
    int onStreamStart(const Json& payload, bool active) override;
    void onStreamClear(bool hasFrom, int64_t from) override { stream_.clear(hasFrom, from); }
    void onStreamEnd() override { stream_.end(); }
    void onActive(bool active) override;

    /// The server decided that this client visualizes (the role is active and a stream runs).
    bool visualizing() const { return active_ && stream_.active(); }
    /// What the display shows now.
    VizView view() { return stream_.view(ctx_ != nullptr ? ctx_->serverNowMicros() : 0); }
    VizStream& stream() { return stream_; }
    /// What the client asks for; after a change {@link Session#sendState} tells the server.
    VizRequest& request() { return request_; }

private:
    VizRequest request_;
    uint32_t bufferCapacity_;
    RoleContext* ctx_ = nullptr;
    VizStream stream_;
    bool active_ = false;
};

}  // namespace sp
