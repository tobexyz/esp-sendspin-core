#include "check.h"

int main(int argc, char** argv) {
    const char* only = argc > 1 ? argv[1] : nullptr;
    int ran = 0;
    for (auto& c : tst::cases()) {
        if (only && !strstr(c.name, only)) continue;
        int before = tst::failures();
        c.fn();
        ran++;
        printf("%s %s\n", tst::failures() == before ? "ok  " : "FAIL", c.name);
        fflush(stdout);  // a test that crashes must not lose the lines before it
    }
    printf("%d tests, %d failed checks\n", ran, tst::failures());
    return tst::failures() == 0 ? 0 : 1;
}
