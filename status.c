// SPDX-License-Identifier: GPL-3.0-only
// Only system counters cross this boundary. Sampling, rates and output live in Blood.
#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <mach/mach.h>
#include <net/if_dl.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#else
#define _DEFAULT_SOURCE 1
#include <linux/if_link.h>
#include <sys/sysinfo.h>
#endif
#include <errno.h>
#include <ifaddrs.h>
#include <sys/socket.h>
#include <net/if.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

enum { BUSY, TICKS, CPUS, TOTAL, AVAIL, UPTIME, RX, TX, NET_OK, READ_BYTES,
       WRITE_BYTES, IO_SOURCE, HOST_LEN, COUNTERS };

static void network(uint64_t *v) {
    struct ifaddrs *list = NULL;
    if (getifaddrs(&list)) return;
    for (struct ifaddrs *p = list; p; p = p->ifa_next) {
        if (!p->ifa_addr || !p->ifa_data || (p->ifa_flags & IFF_LOOPBACK)) continue;
#ifdef __APPLE__
        if (p->ifa_addr->sa_family != AF_LINK) continue;
        const struct if_data *stats = p->ifa_data;
        v[RX] += stats->ifi_ibytes;
        v[TX] += stats->ifi_obytes;
#else
        if (p->ifa_addr->sa_family != AF_PACKET) continue;
        const struct rtnl_link_stats *stats = p->ifa_data;
        v[RX] += stats->rx_bytes;
        v[TX] += stats->tx_bytes;
#endif
        v[NET_OK] = 1;
    }
    freeifaddrs(list);
}

#ifdef __APPLE__
static int add_counter(CFDictionaryRef stats, CFStringRef key, uint64_t *total) {
    CFNumberRef value = CFDictionaryGetValue(stats, key);
    int64_t n;
    if (!value || CFGetTypeID(value) != CFNumberGetTypeID() ||
        !CFNumberGetValue(value, kCFNumberSInt64Type, &n) ||
        n < 0 || (uint64_t)n > UINT64_MAX - *total) return 0;
    *total += (uint64_t)n;
    return 1;
}

// Aggregate each storage driver once, below partitions and APFS volumes.
// An incomplete snapshot or a changed device set cannot yield a valid rate.
static void disk_io(uint64_t *v) {
    CFMutableDictionaryRef match = IOServiceMatching("IOBlockStorageDriver");
    io_iterator_t iter = IO_OBJECT_NULL;
    // IOServiceGetMatchingServices consumes the matching dictionary.
    if (!match || IOServiceGetMatchingServices(kIOMainPortDefault, match, &iter) != KERN_SUCCESS) return;
    uint64_t reads = 0, writes = 0, source = 0;
    unsigned count = 0;
    io_service_t device;
    while ((device = IOIteratorNext(iter)) != IO_OBJECT_NULL) {
        uint64_t id;
        if (++count > 64 || IORegistryEntryGetRegistryEntryID(device, &id) != KERN_SUCCESS) {
            IOObjectRelease(device);
            goto done;
        }
        CFTypeRef stats = IORegistryEntryCreateCFProperty(device, CFSTR("Statistics"), kCFAllocatorDefault, 0);
        IOObjectRelease(device);
        if (!stats) goto done;
        int valid = CFGetTypeID(stats) == CFDictionaryGetTypeID() &&
                    add_counter(stats, CFSTR("Bytes (Read)"), &reads) &&
                    add_counter(stats, CFSTR("Bytes (Write)"), &writes);
        CFRelease(stats);
        if (!valid) goto done;
        source = source * 1099511628211ULL + id;
    }
    if (count && IOIteratorIsValid(iter)) {
        v[READ_BYTES] = reads;
        v[WRITE_BYTES] = writes;
        v[IO_SOURCE] = source;
    }
done:
    IOObjectRelease(iter);
}

static int counters(uint64_t *v) {
    size_t sz = sizeof v[TOTAL];
    if (sysctlbyname("hw.memsize", &v[TOTAL], &sz, NULL, 0)) return -1;
    struct timespec up;
    if (clock_gettime(CLOCK_MONOTONIC, &up)) return -1;
    v[UPTIME] = up.tv_sec;
    host_cpu_load_info_data_t cpu;
    vm_statistics64_data_t vm;
    mach_msg_type_number_t nc = HOST_CPU_LOAD_INFO_COUNT;
    mach_msg_type_number_t nv = HOST_VM_INFO64_COUNT;
    mach_port_t host = mach_host_self();
    int ok = host_statistics(host, HOST_CPU_LOAD_INFO, (host_info_t)&cpu, &nc) == KERN_SUCCESS &&
             host_statistics64(host, HOST_VM_INFO64, (host_info64_t)&vm, &nv) == KERN_SUCCESS;
    mach_port_deallocate(mach_task_self(), host);
    if (!ok) return -1;
    v[BUSY] = (uint64_t)cpu.cpu_ticks[CPU_STATE_USER] + cpu.cpu_ticks[CPU_STATE_SYSTEM]
              + cpu.cpu_ticks[CPU_STATE_NICE];
    v[TICKS] = v[BUSY] + cpu.cpu_ticks[CPU_STATE_IDLE];
    v[AVAIL] = ((uint64_t)vm.free_count + vm.inactive_count) * (uint64_t)getpagesize();
    disk_io(v);
    return 0;
}
#else
static int counters(uint64_t *v) {
    struct sysinfo info;
    if (sysinfo(&info)) return -1;
    v[UPTIME] = info.uptime;
    v[TOTAL] = info.totalram * (uint64_t)info.mem_unit;
    v[AVAIL] = (info.freeram + info.bufferram) * (uint64_t)info.mem_unit;
    FILE *f = fopen("/proc/stat", "r");
    if (!f) return -1;
    unsigned long long user, nice, sys, idle, wait, irq, soft, steal;
    int n = fscanf(f, "cpu %llu %llu %llu %llu %llu %llu %llu %llu",
                   &user, &nice, &sys, &idle, &wait, &irq, &soft, &steal);
    fclose(f);
    if (n != 8) return -1;
    v[BUSY] = user + nice + sys + irq + soft + steal;
    v[TICKS] = v[BUSY] + idle + wait;
    char line[512];
    f = fopen("/proc/meminfo", "r");
    if (f) {
        unsigned long long kb;
        while (fgets(line, sizeof line, f)) {
            if (sscanf(line, "MemAvailable: %llu", &kb) == 1) {
                v[AVAIL] = kb * 1024;
                break;
            }
        }
        fclose(f);
    }
    f = fopen("/proc/diskstats", "r");
    if (f) {
        char name[64], device[96];
        unsigned long long rd, wr;
        while (fgets(line, sizeof line, f)) {
            if (sscanf(line, "%*u %*u %63s %*s %*s %llu %*s %*s %*s %llu", name, &rd, &wr) != 3) continue;
            // Count whole hardware devices only, not partitions or stacked volumes.
            snprintf(device, sizeof device, "/sys/block/%s/device", name);
            if (access(device, F_OK)) continue;
            v[READ_BYTES] += rd * 512;
            v[WRITE_BYTES] += wr * 512;
            v[IO_SOURCE] = 1;
        }
        fclose(f);
    }
    return 0;
}
#endif

int32_t sweep_metrics(uint64_t *v, size_t count, uint8_t *text, size_t cap) {
    if (count < COUNTERS || cap < 288) return -1;
    memset(v, 0, COUNTERS * sizeof *v);
    long cores = sysconf(_SC_NPROCESSORS_ONLN);
    if (cores <= 0 || counters(v) || !v[TOTAL] || v[AVAIL] > v[TOTAL]) return -1;
    v[CPUS] = (uint64_t)cores;
    network(v);
    struct timespec now;
    struct tm utc;
    if (clock_gettime(CLOCK_REALTIME, &now) || !gmtime_r(&now.tv_sec, &utc)) return -1;
    if (strftime((char *)text, 21, "%Y-%m-%dT%H:%M:%S", &utc) != 19) return -1;
    if (snprintf((char *)text + 19, 6, ".%03ldZ", now.tv_nsec / 1000000) != 5) return -1;
    char *name = (char *)text + 24;
    if (gethostname(name, cap - 24)) return -1;
    text[cap - 1] = 0;
    v[HOST_LEN] = strlen(name);
    return 0;
}

// A zero delay polls for Enter without changing terminal settings.
int32_t sweep_pause_ms(uint64_t ms) {
    if (!ms) {
        struct pollfd input = { .fd = STDIN_FILENO, .events = POLLIN };
        if (poll(&input, 1, 0) <= 0) return 0;
        char line[256];
        if (input.revents & POLLIN) (void)read(STDIN_FILENO, line, sizeof line);
        return 1;
    }
    struct timespec delay = { .tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000 };
    while (nanosleep(&delay, &delay)) if (errno != EINTR) return -1;
    return 0;
}
