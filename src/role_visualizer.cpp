#include "role_visualizer.h"

namespace sp {

void VisualizerRole::addHello(Json& hello) {
    Json support = Json::object();
    support.set("buffer_capacity", Json::integer(bufferCapacity_));
    hello.set("visualizer@v1_support", support);
}

void VisualizerRole::addState(Json& state) { state.set("visualizer", vizStateObject(request_)); }

int VisualizerRole::onBinary(int id, const uint8_t* body, size_t len) {
    VizStream::Result r = stream_.receive((uint8_t)id, body, len, ctx_ != nullptr ? ctx_->serverNowMicros() : 0);
    return r == VizStream::ProtocolError ? -1 : r == VizStream::Ok ? 1 : 0;
}

int VisualizerRole::onStreamStart(const Json& payload, bool active) {
    VizConfig config;
    int r = vizParseStreamStart(payload, config);
    if (r <= 0 || !active) return r;
    stream_.start(config);
    return 1;
}

void VisualizerRole::onActive(bool active) {
    active_ = active;
    if (!active) stream_.end();
}

}  // namespace sp
