#include "pairing_window.h"

namespace sp {

void PairingWindow::open(int64_t nowMicros) {
    open_ = true;
    exhausted_ = false;
    openedAt_ = nowMicros;
    failures_ = 0;
    bound_ = nullptr;
}

void PairingWindow::cancel() {
    open_ = false;
    exhausted_ = false;
    failures_ = 0;
    bound_ = nullptr;
}

bool PairingWindow::isOpen(int64_t nowMicros) const { return open_ && nowMicros - openedAt_ < kLifetimeMicros; }

bool PairingWindow::tryStart(const void* connection, int64_t nowMicros) {
    if (!isOpen(nowMicros) || exhausted_ || connection == nullptr) return false;
    if (bound_ != nullptr && bound_ != connection) return false;
    bound_ = connection;
    return true;
}

void PairingWindow::attemptFailed() {
    if (++failures_ >= kMaxFailedAttempts) exhausted_ = true;
}

void PairingWindow::release(const void* connection) {
    if (bound_ == connection && !exhausted_) bound_ = nullptr;
}

}  // namespace sp
