#include "check.h"
#include "clock.h"

TEST(clock_takes_the_sample_with_the_shortest_round_trip) {
    sp::ServerClock c;
    // the server is 1,000,000 us ahead; the samples differ in how long the messages queued
    auto sample = [&](int64_t out, int64_t back) {
        int64_t t1 = 5000;
        int64_t t2 = t1 + out + 1000000;
        int64_t t3 = t2 + 50;
        int64_t t4 = t3 - 1000000 + back;
        c.add(t1, t2, t3, t4);
    };
    sample(30000, 2000);  // asymmetric and slow: its offset is wrong
    sample(1000, 1000);   // fast: the right one
    sample(9000, 3000);
    c.endBurst();
    CHECK(c.hasEstimate());
    CHECK(std::llabs(c.offsetMicros() - 1000000) < 100);
}

TEST(clock_smooths_the_bursts_and_follows_a_jump) {
    sp::ServerClock c;
    c.add(0, 100, 110, 20);
    c.endBurst();
    int64_t first = c.offsetMicros();
    c.add(0, 100 + 4000, 110 + 4000, 20);  // 4 ms more: a quarter of it is taken
    c.endBurst();
    CHECK(c.offsetMicros() > first && c.offsetMicros() < first + 2000);
    c.add(0, 100 + 5000000, 110 + 5000000, 20);  // the server clock jumped
    c.endBurst();
    CHECK(std::llabs(c.offsetMicros() - (first + 5000000)) < 1000);
}

TEST(clock_ignores_a_sample_with_a_negative_round_trip) {
    sp::ServerClock c;
    c.add(100, 0, 500, 200);  // t3 - t2 > t4 - t1
    c.endBurst();
    CHECK(!c.hasEstimate());
}
