// SPDX-License-Identifier: GPL-3.0-only
// Exercise the atomic install against a newly created directory only.
#include "../touchid.c"
#include <assert.h>
#include <stdlib.h>

int main(void) {
    char home[] = "./pam-test.XXXXXX";
    assert(mkdtemp(home));
    int dir = open(home, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    assert(dir >= 0);
    // macOS may inherit the temporary parent’s group. Keep only the
    // fixture directory in our primary group, as required by the writer.
    struct stat parent;
    assert(!fstat(dir, &parent));
    if (parent.st_gid != getegid()) assert(!fchown(dir, (uid_t)-1, getegid()));
    const uint8_t policy[] = "auth include sudo_local\n";
    const uint8_t rule[] = "auth sufficient pam_tid.so\n";
    const uint8_t off[] = "#auth sufficient pam_tid.so\n";
    int fd = openat(dir, "sudo", O_CREAT | O_EXCL | O_WRONLY, 0600);
    assert(fd >= 0 && !fchmod(fd, 0644));
    assert(write(fd, policy, sizeof policy - 1) == sizeof policy - 1);
    assert(!close(fd));
    assert(install_policy(dir, "sudo_local", policy, sizeof policy - 1, NULL, 0, rule, sizeof rule - 1));
    struct stat mode;
    assert(!fstatat(dir, "sudo_local", &mode, AT_SYMLINK_NOFOLLOW) && (mode.st_mode & 07777) == 0444);
    assert(!fchmodat(dir, "sudo", 0444, 0));
    assert(!fchmodat(dir, "sudo_local", 0664, 0));
    assert(!install_policy(dir, "sudo_local", policy, sizeof policy - 1, rule, sizeof rule - 1, off, sizeof off - 1));
    assert(!fchmodat(dir, "sudo_local", 0644, 0));
    assert(!install_policy(dir, "sudo_local", policy, sizeof policy - 1, NULL, 0, off, sizeof off - 1));
    assert(unchanged(dir, "sudo_local", rule, sizeof rule - 1, 0));
    assert(install_policy(dir, "sudo_local", policy, sizeof policy - 1, rule, sizeof rule - 1, off, sizeof off - 1));
    assert(unchanged(dir, "sudo_local", off, sizeof off - 1, 0) == 0644);
    assert(!unlinkat(dir, "sudo_local", 0));
    assert(!symlinkat("sudo", dir, "sudo_local"));
    assert(!install_policy(dir, "sudo_local", policy, sizeof policy - 1, NULL, 0, rule, sizeof rule - 1));
    assert(unchanged(dir, "sudo", policy, sizeof policy - 1, 0));
    assert(!unlinkat(dir, "sudo_local", 0) && !unlinkat(dir, "sudo", 0));
    const uint8_t both[] = "auth include sudo_local\nauth sufficient pam_tid.so\nauth required pam_opendirectory.so\n";
    const uint8_t cleaned[] = "auth include sudo_local\nauth required pam_opendirectory.so\n";
    fd = openat(dir, "sudo", O_CREAT | O_EXCL | O_WRONLY, 0600);
    assert(fd >= 0 && !fchmod(fd, 0644));
    assert(write(fd, both, sizeof both - 1) == sizeof both - 1 && !close(fd));
    assert(!migrate_local(dir, both, sizeof both - 1, off, sizeof off - 1,
                          rule, sizeof rule - 1, cleaned, sizeof cleaned - 1));
    assert(unchanged(dir, "sudo", both, sizeof both - 1, 0));
    assert(migrate_local(dir, both, sizeof both - 1, NULL, 0,
                         rule, sizeof rule - 1, cleaned, sizeof cleaned - 1) == 1);
    assert(unchanged(dir, "sudo", cleaned, sizeof cleaned - 1, 0) == 0644);
    assert(unchanged(dir, "sudo_local", rule, sizeof rule - 1, 0));
    assert(!unlinkat(dir, "sudo_local", 0) && !unlinkat(dir, "sudo", 0));
    close(dir);
    assert(!rmdir(home));
}
