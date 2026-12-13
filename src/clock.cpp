#include "clock.h"

namespace sp {

void ServerClock::add(int64_t t1, int64_t t2, int64_t t3, int64_t t4) {
    int64_t rtt = (t4 - t1) - (t3 - t2);
    if (rtt < 0) return;  // a clock that ran backwards: no sample
    if (rtt < burstBestRtt_) {
        burstBestRtt_ = rtt;
        burstOffset_ = ((t2 - t1) + (t3 - t4)) / 2;
    }
}

void ServerClock::endBurst() {
    if (burstBestRtt_ == INT64_MAX) return;
    if (!have_) {
        offset_ = burstOffset_;
        have_ = true;
    } else {
        int64_t delta = burstOffset_ - offset_;
        if (delta > 500000 || delta < -500000) {
            offset_ = burstOffset_;  // a jump of the clock (the server restarted its clock): follow at once
        } else {
            offset_ += delta / 4;
        }
    }
    bursts_++;
    burstBestRtt_ = INT64_MAX;
}

}  // namespace sp
