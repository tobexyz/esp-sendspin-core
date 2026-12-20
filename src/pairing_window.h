// The pairing window of the code-based pairing (specification, "Pairing Window"): a state of the device in which it accepts pairing attempts. An
// operator gesture on the device (a button) opens it; it admits attempts only on the connection that carries its first, closes when a pairing
// completes, on cancellation by a gesture and after its lifetime, and is exhausted after the fifth failed attempt (it stays open, but admits no
// more). A drop of the connection frees an unexhausted window for another connection. The device owns one window, shared by its sessions.
#pragma once
#include <cstdint>

namespace sp {

class PairingWindow {
public:
    static constexpr int64_t kLifetimeMicros = 300000000;  // 5 minutes from the opening, not paused by attempts
    static constexpr int kMaxFailedAttempts = 5;

    /// The opening gesture: a new window (a window that is open is replaced: its failures and its connection are forgotten).
    void open(int64_t nowMicros);
    /// The operator cancels the window by a gesture.
    void cancel();
    /// A pairing completed.
    void completed() { cancel(); }

    /// Open and not expired. (An exhausted window is open.)
    bool isOpen(int64_t nowMicros) const;
    /// The time an open window has left (0 when it is closed or has expired).
    int64_t microsLeft(int64_t nowMicros) const { return isOpen(nowMicros) ? kLifetimeMicros - (nowMicros - openedAt_) : 0; }
    bool exhausted() const { return exhausted_; }
    /// The window admits a new attempt on this connection: it is open, not exhausted and carries no first attempt of another connection. Binds the window to the connection.
    bool tryStart(const void* connection, int64_t nowMicros);
    /// The connection has an attempt running that this window admitted.
    bool attemptRunning(const void* connection) const { return bound_ == connection && connection != nullptr; }
    /// The attempt on this connection ended without a verdict (timeout, cancellation, abandoned): the window is neither closed nor exhausted.
    void attemptEnded(const void* connection) { (void)connection; }
    /// The attempt failed (the client's verification of the server's key confirmation did not hold). The fifth failure exhausts the window.
    void attemptFailed();
    /// The connection dropped: an unexhausted window is free for another connection.
    void release(const void* connection);

private:
    bool open_ = false;
    bool exhausted_ = false;
    int64_t openedAt_ = 0;
    int failures_ = 0;
    const void* bound_ = nullptr;
};

}  // namespace sp
