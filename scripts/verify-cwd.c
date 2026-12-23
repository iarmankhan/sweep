// SPDX-License-Identifier: GPL-3.0-only
// Feed synthetic field records directly to the parser, without running lsof.
#include "../quarantine.c"
#include <assert.h>

static int clear(const char *fields) {
    char input[512];
    snprintf(input, sizeof input, "p%ld\n%s", (long)getpid(), fields);
    return cwd_clear(input, "/project");
}

int main(void) {
    assert(clear("R1\ncsweep\nn/project\n"));
    assert(clear("csweep\nR1\nn/project\n"));
    assert(clear("R1\ncsweep\nfcwd\nn/project\n"));
    assert(clear("csweep\nR1\nfcwd\nn/project\n"));
    assert(!clear("R1\ncsweep\nn/\np2147483647\ncnode\nR1\nfcwd\nn/project/sub\n"));
    assert(!clear("R1\ncsweep\nftxt\nn/\n"));
    assert(!clear("R1\nR2\nn/\n"));
    assert(!clear("csweep\nR1\nfcwd\n"));
    assert(!clear("csweep\nR1\nn/\nwarning\n"));
    return 0;
}
