// The estimate of the server's clock from the round trips of client/time (the spec's "Clock Synchronization"): for each burst the
// sample with the shortest round trip is the best (the least queueing), and the offsets of the bursts are smoothed.
#pragma once
#include <cstdint>

namespace sp {

class ServerClock {
public:
    ServerClock() : offset_(0), have_(false), burstBestRtt_(INT64_MAX), burstOffset_(0), bursts_(0) {}

    /// One round trip (microseconds): the client's send time, the server's receive and send time, the client's receive time.
    void add(int64_t t1, int64_t t2, int64_t t3, int64_t t4);
    /// The burst is over: its best sample moves the estimate.
    void endBurst();

    bool hasEstimate() const { return have_; }
    int64_t offsetMicros() const { return offset_; }
    int bursts() const { return bursts_; }
    int64_t serverTimeAt(int64_t clientMicros) const { return clientMicros + offset_; }

private:
    int64_t offset_;
    bool have_;
    int64_t burstBestRtt_;
    int64_t burstOffset_;
    int bursts_;
};

}  // namespace sp
