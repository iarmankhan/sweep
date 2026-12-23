// SPDX-License-Identifier: GPL-3.0-only
// Only system counters cross this boundary. Sampling, rates and output live in Blood.
#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#include <CoreFoundation/CoreFoundation.h>
#include <CoreGraphics/CoreGraphics.h>
#include <SystemConfiguration/SystemConfiguration.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/ps/IOPowerSources.h>
#include <IOKit/ps/IOPSKeys.h>
#include <libproc.h>
#include <sys/proc.h>
#include <sys/proc_info.h>
#include <sys/mount.h>
#include <mach/mach.h>
#include <net/if_dl.h>
#include <net/route.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#else
#define _DEFAULT_SOURCE 1
#include <inttypes.h>
#include <sys/sysmacros.h>
#include <sys/sysinfo.h>
#endif
#include <sys/utsname.h>
#include <dirent.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <errno.h>
#include <ifaddrs.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <net/if.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

enum { BUSY, TICKS, CPUS, TOTAL, AVAIL, UPTIME, RX, TX, NET_OK, READ_BYTES,
       WRITE_BYTES, IO_SOURCE, HOST_LEN, COUNTERS };
// Optional extended samples. Keep the 13-counter maintenance call inexpensive.
enum { PHYSICAL = COUNTERS, PERFORMANCE, EFFICIENCY, LOAD_ONE, LOAD_FIVE, LOAD_FIFTEEN,
       SWAP_USED, SWAP_TOTAL, CACHED, PRESSURE, PROCESSES, BAT_STATE, CHARGE,
       MINUTES_LEFT, CYCLES, CAPACITY, BAT_TEMP, ADAPTER_W, SYSTEM_MW,
       BAT_DISCHARGE_MW, BAT_CHARGE_MW, SAMPLED_CORES, TICK_HZ,
       CORE_BASE = 40, MAX_CORES = 512, EXTENDED = CORE_BASE + 2 * MAX_CORES };

// Read active modes only. A display name or a supported mode can advertise
// a rate the user isn't running. Zero also covers variable or unknown modes.
uint64_t sweep_refresh_rate(void) {
    uint64_t best = 0;
#ifdef __APPLE__
    CGDirectDisplayID displays[32];
    uint32_t count = 0;
    if (CGGetActiveDisplayList(32, displays, &count) != kCGErrorSuccess || count > 32) return 0;
    for (uint32_t i = 0; i < count; ++i) {
        CGDisplayModeRef mode = CGDisplayCopyDisplayMode(displays[i]);
        if (!mode) continue;
        double hz = CGDisplayModeGetRefreshRate(mode);
        CGDisplayModeRelease(mode);
        // Mole truncates fractional Hz and ignores readings at or above 500.
        if (hz >= 1 && hz < 500 && (uint64_t)hz > best) best = (uint64_t)hz;
    }
#endif
    return best;
}

// Look up the IPv4 default locally, without probing a remote host.
#ifdef __APPLE__
// Routing messages pack variable-length addresses on four-byte boundaries.
static int default_mask(const struct rt_msghdr *h, const unsigned char *msg) {
    if (!(h->rtm_addrs & RTA_NETMASK)) return 1;
    size_t off = sizeof *h;
    for (int bit = RTA_DST; bit <= RTA_NETMASK; bit <<= 1) {
        if (!(h->rtm_addrs & bit)) continue;
        if (off >= h->rtm_msglen) return 0;
        size_t len = msg[off];
        if (len > h->rtm_msglen - off) return 0;
        if (bit == RTA_NETMASK) {
            for (size_t i = 4; i < len && i < 8; i++) if (msg[off+i]) return 0;
            return 1;
        }
        off += len ? (len+3) & ~(size_t)3 : 4;
    }
    return 0;
}
#endif

static unsigned default_index(void) {
#ifdef __APPLE__
    int mib[] = {CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_DUMP, 0};
    size_t size = 0;
    if (sysctl(mib, 6, NULL, &size, NULL, 0) || !size || size > 8388608) return 0;
    unsigned char *buf = malloc(size);
    if (!buf) return 0;
    unsigned index = 0;
    if (!sysctl(mib, 6, buf, &size, NULL, 0)) {
        for (size_t pos = 0; size - pos >= sizeof(struct rt_msghdr);) {
            struct rt_msghdr h;
            memcpy(&h, buf + pos, sizeof h);
            if (h.rtm_msglen < sizeof h || h.rtm_msglen > size - pos) break;
            if ((h.rtm_addrs & RTA_DST) && (h.rtm_flags & RTF_UP) &&
                !(h.rtm_flags & (RTF_HOST | RTF_IFSCOPE)) &&
                h.rtm_msglen >= sizeof h + sizeof(struct sockaddr_in)) {
                struct sockaddr_in dst;
                memcpy(&dst, buf + pos + sizeof h, sizeof dst);
                if (dst.sin_family == AF_INET && !dst.sin_addr.s_addr && default_mask(&h, buf + pos)) {
                    index = h.rtm_index;
                    break;
                }
            }
            pos += h.rtm_msglen;
        }
    }
    free(buf);
    return index;
#else
    FILE *f = fopen("/proc/net/route", "r");
    if (!f) return 0;
    char line[512], name[16];
    unsigned index = 0, dst, flags, metric, mask, best = UINT32_MAX;
    while (fgets(line, sizeof line, f)) {
        if (sscanf(line, "%15s %x %*s %x %*s %*s %u %x", name, &dst, &flags, &metric, &mask) == 5 &&
            !dst && !mask && (flags & 1) && metric < best) {
            best = metric;
            index = if_nametoindex(name);
        }
    }
    fclose(f);
    return index;
#endif
}

// Each row contains an interface name, IPv4 address and three counters.
int32_t sweep_interfaces(uint64_t *v, size_t count, uint8_t *text, size_t cap) {
    struct ifaddrs *list = NULL;
    if (getifaddrs(&list)) return 0;
    unsigned route = default_index();
    size_t n = 0;
    // getifaddrs supplies addresses, but its 32-bit byte counters wrap quickly.
#ifdef __APPLE__
    int mib[] = {CTL_NET, PF_ROUTE, 0, 0, NET_RT_IFLIST2, 0};
    size_t len = 0;
    if (sysctl(mib, 6, NULL, &len, NULL, 0) || !len || len > 8388608) { freeifaddrs(list); return 0; }
    unsigned char *data = malloc(len);
    if (!data || sysctl(mib, 6, data, &len, NULL, 0)) { free(data); freeifaddrs(list); return 0; }
    for (size_t pos = 0; len-pos >= 4 && n < count/3 && n < cap/32;) {
        uint16_t size;
        memcpy(&size, data + pos, sizeof size);
        if (size < 4 || size > len-pos) break;
        pos += size;
        if (size < sizeof(struct if_msghdr2) || data[pos-size+3] != RTM_IFINFO2) continue;
        struct if_msghdr2 h;
        memcpy(&h, data + pos-size, sizeof h);
        char name[IF_NAMESIZE];
        if ((h.ifm_flags & IFF_LOOPBACK) || !if_indextoname(h.ifm_index, name)) continue;
        v[n*3] = h.ifm_data.ifi_ibytes;
        v[n*3+1] = h.ifm_data.ifi_obytes;
#else
    FILE *dev = fopen("/proc/net/dev", "r");
    if (!dev) { freeifaddrs(list); return 0; }
    char line[1024], name[16];
    while (n < count/3 && n < cap/32 && fgets(line, sizeof line, dev)) {
        if (sscanf(line, " %15[^:]: %" SCNu64 " %*s %*s %*s %*s %*s %*s %*s %" SCNu64,
                   name, &v[n*3], &v[n*3+1]) != 3 || !strcmp(name, "lo")) continue;
#endif
        v[n*3+2] = route && route == if_nametoindex(name);
        char *row = (char *)text + 32*n++;
        snprintf(row, 16, "%s", name);
        row[16] = 0;
        for (struct ifaddrs *a = list; a; a = a->ifa_next) {
            if (!a->ifa_addr || a->ifa_addr->sa_family != AF_INET || strcmp(a->ifa_name, name)) continue;
            const struct sockaddr_in *addr = (const struct sockaddr_in *)a->ifa_addr;
            if ((ntohl(addr->sin_addr.s_addr) >> 24) == 127) continue;
            if (inet_ntop(AF_INET, &addr->sin_addr, row + 16, 16)) break;
        }
    }
#ifdef __APPLE__
    free(data);
#else
    fclose(dev);
#endif
    freeifaddrs(list);
    return (int32_t)n;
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

static int counters(uint64_t *v, size_t count) {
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
    if (count >= EXTENDED) v[CACHED] = (uint64_t)vm.external_page_count * (uint64_t)getpagesize();
    disk_io(v);
    return 0;
}
#else
static int counters(uint64_t *v, size_t count) {
    (void)count;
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

#ifdef __APPLE__
static int64_t number(CFDictionaryRef dict, CFStringRef key) {
    CFNumberRef value = dict ? CFDictionaryGetValue(dict, key) : NULL;
    int64_t result = 0;
    if (value && CFGetTypeID(value) == CFNumberGetTypeID())
        CFNumberGetValue(value, kCFNumberSInt64Type, &result);
    return result;
}

static CFDictionaryRef properties(const char *class_name) {
    io_service_t service = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching(class_name));
    if (!service) return NULL;
    CFMutableDictionaryRef props = NULL;
    IORegistryEntryCreateCFProperties(service, &props, kCFAllocatorDefault, 0);
    IOObjectRelease(service);
    return props;
}

static int64_t nested(CFDictionaryRef dict, CFStringRef key, CFStringRef field) {
    CFDictionaryRef sub = CFDictionaryGetValue(dict, key);
    return sub && CFGetTypeID(sub) == CFDictionaryGetTypeID() ? number(sub, field) : 0;
}

// IOPS supplies charge and condition. Raw gauge capacity is a different
// measurement, relative to design capacity, not today's battery percentage.
static void battery(uint64_t *v, char *text) {
    CFTypeRef info = IOPSCopyPowerSourcesInfo();
    CFArrayRef sources = info ? IOPSCopyPowerSourcesList(info) : NULL;
    for (CFIndex i = 0; sources && i < CFArrayGetCount(sources); i++) {
        CFDictionaryRef d = IOPSGetPowerSourceDescription(info, CFArrayGetValueAtIndex(sources, i));
        CFStringRef type = d ? CFDictionaryGetValue(d, CFSTR(kIOPSTypeKey)) : NULL;
        if (!type || !CFEqual(type, CFSTR(kIOPSInternalBatteryType))) continue;
        int64_t maximum = number(d, CFSTR(kIOPSMaxCapacityKey));
        int64_t current = number(d, CFSTR(kIOPSCurrentCapacityKey));
        if (maximum <= 0 || current < 0 || current > maximum ||
            !CFDictionaryContainsKey(d, CFSTR(kIOPSCurrentCapacityKey))) continue;
        v[CHARGE] = (uint64_t)(100.0 * current / maximum + 0.5);
        CFTypeRef state = CFDictionaryGetValue(d, CFSTR(kIOPSPowerSourceStateKey));
        int draining = state && CFEqual(state, CFSTR(kIOPSBatteryPowerValue));
        int charging = CFDictionaryGetValue(d, CFSTR(kIOPSIsChargingKey)) == kCFBooleanTrue;
        v[BAT_STATE] = draining ? 1 : charging ? 2 : current == maximum ? 3 : 4;
        int64_t minutes = number(d, CFSTR(kIOPSTimeToEmptyKey));
        if (draining && minutes > 0) v[MINUTES_LEFT] = minutes;
        CFStringRef condition = CFDictionaryGetValue(d, CFSTR(kIOPSBatteryHealthKey));
        if (condition && CFGetTypeID(condition) == CFStringGetTypeID())
            CFStringGetCString(condition, text + 704, 128, kCFStringEncodingUTF8);
        break;
    }
    if (sources) CFRelease(sources);
    if (info) CFRelease(info);
    CFDictionaryRef d = properties("AppleSmartBattery");
    int64_t temp = number(d, CFSTR("Temperature"));
    if (temp <= 0 || temp >= 10000) {
        CFDictionaryRef pack = properties("AppleSmartBatteryPack");
        temp = number(pack, CFSTR("Temperature"));
        if (pack) CFRelease(pack);
    }
    if (temp > 0 && temp < 10000) v[BAT_TEMP] = temp;
    if (!d) return;
    int64_t cycles = number(d, CFSTR("CycleCount"));
    if (cycles > 0) v[CYCLES] = cycles;
    int64_t design = number(d, CFSTR("DesignCapacity"));
    int64_t full = number(d, CFSTR("AppleRawMaxCapacity"));
    if (!full) full = number(d, CFSTR("NominalChargeCapacity"));
    if (design > 0 && full > 0)
        v[CAPACITY] = full >= design ? 100 : (uint64_t)(100.0 * full / design + 0.5);
    int64_t adapter = nested(d, CFSTR("AdapterDetails"), CFSTR("Watts"));
    if (adapter > 0 && adapter < 1000) v[ADAPTER_W] = adapter;
    int64_t system = nested(d, CFSTR("PowerTelemetryData"), CFSTR("SystemPowerIn"));
    if (!system) system = nested(d, CFSTR("PowerTelemetryData"), CFSTR("SystemPower"));
    if (system > 0 && system < 1000000) v[SYSTEM_MW] = system;
    int64_t power = nested(d, CFSTR("PowerTelemetryData"), CFSTR("BatteryPower"));
    if (!power) {
        int64_t mv = number(d, CFSTR("Voltage"));
        int64_t ma = number(d, CFSTR("InstantAmperage"));
        if (!ma) ma = number(d, CFSTR("Amperage"));
        if (mv > 0 && mv < 100000 && ma > -100000 && ma < 100000) power = -mv * ma / 1000;
    }
    if (power > -200000 && power < 200000) {
        v[BAT_DISCHARGE_MW] = power > 0 ? power : 0;
        v[BAT_CHARGE_MW] = power < 0 ? -power : 0;
    }
    CFRelease(d);
}

// Keep each accelerator's name, load and memory together. The first
// counter is utilization in hundredths of a percent plus one (zero means
// unavailable), followed by core count and bytes in use.
static void gpu_row(io_service_t service, uint64_t *v, char *name) {
    enum { GPU_BUSY, GPU_CORES, GPU_BYTES };
    CFTypeRef model = IORegistryEntryCreateCFProperty(service, CFSTR("model"), NULL, 0);
    if (model) {
        if (CFGetTypeID(model) == CFStringGetTypeID() &&
            !CFStringGetCString(model, name, 128, kCFStringEncodingUTF8)) name[0] = 0;
        CFRelease(model);
    }
    CFNumberRef cores = IORegistryEntryCreateCFProperty(service, CFSTR("gpu-core-count"), NULL, 0);
    if (cores) {
        int32_t n = 0;
        if (CFGetTypeID(cores) == CFNumberGetTypeID() && CFNumberGetValue(cores, kCFNumberSInt32Type, &n) && n > 0)
            v[GPU_CORES] = n;
        CFRelease(cores);
    }
    CFDictionaryRef stats = IORegistryEntryCreateCFProperty(service, CFSTR("PerformanceStatistics"), NULL, 0);
    if (stats && CFGetTypeID(stats) == CFDictionaryGetTypeID()) {
        CFNumberRef busy = CFDictionaryGetValue(stats, CFSTR("Device Utilization %"));
        double percent = 0;
        if (busy && CFGetTypeID(busy) == CFNumberGetTypeID() &&
            CFNumberGetValue(busy, kCFNumberDoubleType, &percent) && percent >= 0 && percent <= 100)
            v[GPU_BUSY] = 1 + (uint64_t)(percent * 100 + 0.5);
        int64_t bytes = number(stats, CFSTR("In use system memory"));
        if (bytes > 0) v[GPU_BYTES] = bytes;
    }
    if (stats) CFRelease(stats);
}

static uint32_t sysvalue(const char *key) {
    uint32_t result = 0;
    size_t size = sizeof result;
    return sysctlbyname(key, &result, &size, NULL, 0) ? 0 : result;
}

static void sysstring(const char *key, char *dst) {
    size_t size = 127;
    if (sysctlbyname(key, dst, &size, NULL, 0)) dst[0] = 0;
}

static void details(uint64_t *v, char *text) {
    sysstring("kern.osproductversion", text + 320);
    sysstring("hw.model", text + 448);
    sysstring("machdep.cpu.brand_string", text + 576);
    v[PHYSICAL] = sysvalue("hw.physicalcpu");
    v[PERFORMANCE] = sysvalue("hw.perflevel0.physicalcpu");
    v[EFFICIENCY] = sysvalue("hw.perflevel1.physicalcpu");
    v[PRESSURE] = sysvalue("kern.memorystatus_vm_pressure_level");
    struct xsw_usage swap;
    size_t size = sizeof swap;
    if (!sysctlbyname("vm.swapusage", &swap, &size, NULL, 0)) {
        v[SWAP_USED] = swap.xsu_used;
        v[SWAP_TOTAL] = swap.xsu_total;
    }
    mach_port_t host = mach_host_self();
    processor_info_array_t info = NULL;
    mach_msg_type_number_t count = 0;
    natural_t cores = 0;
    if (host_processor_info(host, PROCESSOR_CPU_LOAD_INFO, &cores, &info, &count) == KERN_SUCCESS) {
        if (cores <= MAX_CORES && count >= cores * CPU_STATE_MAX) {
            v[SAMPLED_CORES] = cores;
            for (unsigned i = 0; i < cores; i++) {
                natural_t *ticks = (natural_t *)info + i * CPU_STATE_MAX;
                uint64_t busy = (uint64_t)ticks[CPU_STATE_USER] + ticks[CPU_STATE_SYSTEM] + ticks[CPU_STATE_NICE];
                v[CORE_BASE + 2*i] = busy;
                v[CORE_BASE + 2*i + 1] = busy + ticks[CPU_STATE_IDLE];
            }
        }
        vm_deallocate(mach_task_self(), (vm_address_t)info, (vm_size_t)count * sizeof(*info));
    }
    mach_port_deallocate(mach_task_self(), host);
    battery(v, text);
}
#else
static void details(uint64_t *v, char *text) {
    struct utsname host;
    if (!uname(&host)) {
        snprintf(text + 320, 128, "%s", host.release);
        snprintf(text + 448, 128, "%s", host.machine);
    }
    FILE *f = fopen("/proc/cpuinfo", "r");
    char line[512];
    if (f) {
        while (fgets(line, sizeof line, f)) {
            if (sscanf(line, "model name : %127[^\n]", text + 576) == 1) break;
        }
        fclose(f);
    }
    f = fopen("/proc/stat", "r");
    if (f) {
        unsigned index;
        unsigned long long user, nice, sys, idle, wait, irq, soft, steal;
        while (fgets(line, sizeof line, f) && v[SAMPLED_CORES] < MAX_CORES) {
            if (sscanf(line, "cpu%u %llu %llu %llu %llu %llu %llu %llu %llu",
                       &index, &user, &nice, &sys, &idle, &wait, &irq, &soft, &steal) != 9 ||
                line[3] == ' ' || index != v[SAMPLED_CORES]) continue;
            v[CORE_BASE + index*2] = user + nice + sys + irq + soft + steal;
            v[CORE_BASE + index*2 + 1] = v[CORE_BASE + index*2] + idle + wait;
            v[SAMPLED_CORES]++;
        }
        fclose(f);
    }
    f = fopen("/proc/meminfo", "r");
    if (f) {
        unsigned long long kb;
        while (fgets(line, sizeof line, f)) {
            if (sscanf(line, "Cached: %llu", &kb) == 1) v[CACHED] = kb * 1024;
        }
        fclose(f);
    }
    struct sysinfo info;
    if (!sysinfo(&info)) {
        v[SWAP_TOTAL] = info.totalswap * (uint64_t)info.mem_unit;
        v[SWAP_USED] = (info.totalswap - info.freeswap) * (uint64_t)info.mem_unit;
    }

}
#endif

#ifdef __APPLE__
extern void sweep_smart_status(const char *source, char *result, size_t cap, uint64_t deadline);
extern int sweep_status_external(const struct statfs *fs);
#endif

// Ask only about the startup APFS volume (including its writable Data
// volume). Do not send Apple events to Finder or probe arbitrary mount paths.
uint64_t sweep_volume_important_capacity(uint64_t dir) {
#ifdef __APPLE__
    struct statfs fs;
    if (fstatfs(dirfd((DIR *)(uintptr_t)dir), &fs) || !(fs.f_flags & MNT_LOCAL) ||
        strcmp(fs.f_fstypename, "apfs") || (strcmp(fs.f_mntonname, "/") &&
        strcmp(fs.f_mntonname, "/System/Volumes/Data"))) return 0;
    CFURLRef url = CFURLCreateFromFileSystemRepresentation(NULL, (const UInt8 *)fs.f_mntonname,
        (CFIndex)strlen(fs.f_mntonname), true);
    if (!url) return 0;
    CFTypeRef value = NULL;
    int64_t bytes = 0;
    if (CFURLCopyResourcePropertyForKey(url, kCFURLVolumeAvailableCapacityForImportantUsageKey,
            &value, NULL) && value && CFGetTypeID(value) == CFNumberGetTypeID()) {
        if (!CFNumberGetValue(value, kCFNumberSInt64Type, &bytes)) bytes = 0;
    }
    if (value) CFRelease(value);
    CFRelease(url);
    return bytes > 0 ? (uint64_t)bytes : 0;
#else
    (void)dir;
    return 0;
#endif
}

int32_t sweep_volume_info(uint64_t dir, uint64_t deadline, uint8_t *text, size_t cap) {
    if (cap < 2176) return -1;
    memset(text, 0, cap);
    int fd = dirfd((DIR *)(uintptr_t)dir);
#ifdef __APPLE__
    struct statfs fs;
    if (fstatfs(fd, &fs)) return -1;
    snprintf((char *)text, 1024, "%s", fs.f_mntonname);
    if (!strncmp(fs.f_mntfromname, "/dev/", 5))
        snprintf((char *)text + 1024, 1024, "%s", fs.f_mntfromname);
    snprintf((char *)text + 2048, 128, "%s", fs.f_fstypename);
    if (cap >= 2240 && (fs.f_flags & MNT_LOCAL))
        sweep_smart_status(fs.f_mntfromname, (char *)text + 2176, 64, deadline);
    return sweep_status_external(&fs);
#else
    (void)deadline;
    struct stat st;
    if (fstat(fd, &st)) return -1;
    FILE *mounts = fopen("/proc/self/mountinfo", "r");
    if (!mounts) return -1;
    char line[8192];
    while (fgets(line, sizeof line, mounts)) {
        unsigned maj, min;
        char *type = strstr(line, " - ");
        if (!type || sscanf(line, "%*u %*u %u:%u", &maj, &min) != 2 ||
            maj != major(st.st_dev) || min != minor(st.st_dev)) continue;
        if (sscanf(line, "%*s %*s %*s %*s %1023s", (char *)text) != 1) continue;
        (void)sscanf(type + 3, "%127s %1023s", (char *)text + 2048, (char *)text + 1024);
        if (strncmp((char *)text + 1024, "/dev/", 5)) text[1024] = 0;
        break;
    }
    fclose(mounts);
    return 0;
#endif
}

// Sample once per displayed frame. The CPU baseline and diagnostics
// never need GPU data. No profiler subprocess or privileged sampler.
int32_t sweep_audit_gpus(uint64_t *rows, size_t count, uint8_t *names, size_t cap) {
#ifdef __APPLE__
    if (count != 8 * 3 || cap != 8 * 128) return -1;
    CFMutableDictionaryRef match = IOServiceMatching("IOAccelerator");
    io_iterator_t iter = IO_OBJECT_NULL;
    if (!match || IOServiceGetMatchingServices(kIOMainPortDefault, match, &iter) != KERN_SUCCESS) return -1;
    memset(rows, 0, count * sizeof *rows);
    memset(names, 0, cap);
    int n = 0;
    for (; n < 8; n++) {
        io_service_t service = IOIteratorNext(iter);
        if (!service) break;
        gpu_row(service, rows + n * 3, (char *)names + n * 128);
        IOObjectRelease(service);
    }
    IOObjectRelease(iter);
    return n;
#else
    (void)rows; (void)count; (void)names; (void)cap;
    return 0;
#endif
}

int32_t sweep_metrics(uint64_t *v, size_t count, uint8_t *text, size_t cap) {
    if (count < COUNTERS || cap < 288) return -1;
    memset(v, 0, count * sizeof *v);
    memset(text, 0, cap);
    long cores = sysconf(_SC_NPROCESSORS_ONLN);
    if (cores <= 0 || counters(v, count) || !v[TOTAL] || v[AVAIL] > v[TOTAL]) return -1;
    v[CPUS] = (uint64_t)cores;
    struct timespec now;
    struct tm utc;
    if (clock_gettime(CLOCK_REALTIME, &now) || !gmtime_r(&now.tv_sec, &utc)) return -1;
    if (strftime((char *)text, 21, "%Y-%m-%dT%H:%M:%S", &utc) != 19) return -1;
    if (snprintf((char *)text + 19, 6, ".%03ldZ", now.tv_nsec / 1000000) != 5) return -1;
    char *name = (char *)text + 24;
    if (gethostname(name, cap - 24)) return -1;
    text[cap - 1] = 0;
    v[HOST_LEN] = strlen(name);
    if (count >= EXTENDED && cap >= 960) {
        double loads[3];
        if (getloadavg(loads, 3) == 3)
            for (int i = 0; i < 3; i++) v[LOAD_ONE+i] = (uint64_t)(loads[i]*1000);
        long hz = sysconf(_SC_CLK_TCK);
        if (hz > 0) v[TICK_HZ] = hz;
        details(v, (char *)text);
    }
    return 0;
}

int32_t sweep_pause_ns(uint64_t ns) {
    struct timespec delay = { .tv_sec = ns / 1000000000, .tv_nsec = ns % 1000000000 };
    while (nanosleep(&delay, &delay)) if (errno != EINTR) return -1;
    return 0;
}

int32_t sweep_pause_ms(uint64_t ms) {
    if (ms > UINT64_MAX / 1000000) return -1;
    return sweep_pause_ns(ms * 1000000);
}

// Query configuration only. Never fetch or execute a proxy auto-config URL.
int32_t sweep_proxy(uint8_t *text, size_t cap) {
#ifdef __APPLE__
    if (cap < 2) return 0;
    CFDictionaryRef config = SCDynamicStoreCopyProxies(NULL);
    if (!config) return 0;
    const CFStringRef flags[] = {CFSTR("SOCKSEnable"), CFSTR("HTTPSEnable"), CFSTR("HTTPEnable"),
                                 CFSTR("ProxyAutoConfigEnable"), CFSTR("ProxyAutoDiscoveryEnable")};
    const CFStringRef hosts[] = {CFSTR("SOCKSProxy"), CFSTR("HTTPSProxy"), CFSTR("HTTPProxy"),
                                 CFSTR("ProxyAutoConfigURLString")};
    const CFStringRef ports[] = {CFSTR("SOCKSPort"), CFSTR("HTTPSPort"), CFSTR("HTTPPort")};
    int kind = 0;
    for (int i = 0; i < 5; i++) {
        CFNumberRef flag = CFDictionaryGetValue(config, flags[i]);
        int enabled = 0;
        if (!flag || CFGetTypeID(flag) != CFNumberGetTypeID() ||
            !CFNumberGetValue(flag, kCFNumberIntType, &enabled) || !enabled) continue;
        kind = i + 1;
        if (i == 4) break;
        CFStringRef host = CFDictionaryGetValue(config, hosts[i]);
        char raw[4096];
        if (!host || CFGetTypeID(host) != CFStringGetTypeID() ||
            !CFStringGetCString(host, raw, sizeof raw, kCFStringEncodingUTF8)) break;
        int port = 0;
        CFNumberRef number = i < 3 ? CFDictionaryGetValue(config, ports[i]) : NULL;
        int n;
        if (number && CFGetTypeID(number) == CFNumberGetTypeID() &&
            CFNumberGetValue(number, kCFNumberIntType, &port) && port > 0 && port <= 65535)
            n = snprintf((char *)text, cap, strchr(raw, ':') && raw[0] != '[' ? "[%s]:%d" : "%s:%d", raw, port);
        else n = snprintf((char *)text, cap, "%s", raw);
        if (n < 0 || (size_t)n >= cap) text[0] = 0;
        break;
    }
    CFRelease(config);
    return kind;
#else
    (void)text;
    (void)cap;
    return 0;
#endif
}

int32_t sweep_ipv6(const uint8_t *raw, size_t len) {
    char text[INET6_ADDRSTRLEN];
    struct in6_addr address;
    if (!len || len >= sizeof text || memchr(raw, 0, len)) return 0;
    memcpy(text, raw, len);
    text[len] = 0;
    return inet_pton(AF_INET6, text, &address) == 1;
}

// Five words per row: PID, parent, zombie, CPU in tenths of a percent, RSS.
// Read only kernel metadata. Never request argv, environment or process paths.
static void short_name(uint8_t *dest, const char *name, size_t n) {
    if (!n || n >= 32) return;
    for (size_t i = 0; i < n; i++) {
        char c = name[i];
        if ((c < 'a' || c > 'z') && (c < 'A' || c > 'Z') &&
            (c < '0' || c > '9') && c != '-' && c != '_' && c != '.') return;
    }
    memcpy(dest, name, n);
    dest[n] = 0;
}

#ifdef __APPLE__
// As in Mole's Darwin collector, sum the per-thread scheduler usage. An
// inaccessible task contributes only its process identity to zombie grouping.
static int task_usage(pid_t pid, uint64_t *row, size_t *remaining) {
    struct proc_taskinfo task;
    if (!*remaining || proc_pidinfo(pid, PROC_PIDTASKINFO, 0, &task, sizeof task) != sizeof task) return 0;
    uint64_t ids[1024];
    int bytes = proc_pidinfo(pid, PROC_PIDLISTTHREADS, 0, ids, sizeof ids);
    if (bytes <= 0 || (size_t)bytes >= sizeof ids || (size_t)bytes % sizeof *ids) return 0;
    size_t count = (size_t)bytes / sizeof *ids;
    if (count > *remaining) return 0;
    *remaining -= count;
    uint64_t cpu = 0;
    for (size_t i = 0; i < count; i++) {
        struct proc_threadinfo thread;
        if (proc_pidinfo(pid, PROC_PIDTHREADINFO, ids[i], &thread, sizeof thread) != sizeof thread) return 0;
        if (thread.pth_cpu_usage > 0) cpu += thread.pth_cpu_usage;
    }
    row[3] = cpu;
    row[4] = task.pti_resident_size;
    return 1;
}
#else
// Parse the fixed fields after the final ')' in /proc/PID/stat. comm
// itself may contain spaces, right parentheses, or even a newline.
static int linux_task(const char *id, uint64_t *row, uint8_t *name, double now, long hz, long pagesize) {
    char path[64], line[2048];
    if (snprintf(path, sizeof path, "/proc/%s/stat", id) >= (int)sizeof path) return 0;
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    size_t n = fread(line, 1, sizeof line - 1, f);
    fclose(f);
    line[n] = 0;
    char *left = strchr(line, '('), *right = strrchr(line, ')');
    if (!left || !right || right <= left || right[1] != ' ') return 0;
    char state;
    unsigned parent;
    uint64_t user, system, start;
    int64_t rss;
    if (sscanf(right + 2, "%c %u %*s %*s %*s %*s %*s %*s %*s %*s %*s "
               "%" SCNu64 " %" SCNu64 " %*s %*s %*s %*s %*s %*s %" SCNu64 " %*s %" SCNd64,
               &state, &parent, &user, &system, &start, &rss) != 6) return 0;
    row[0] = strtoull(id, NULL, 10);
    row[1] = parent;
    row[2] = state == 'Z';
    double age = now * hz - (double)start;
    if (age >= 1) row[3] = (uint64_t)(1000.0 * (user + system) / age);
    if (rss > 0) row[4] = (uint64_t)rss * pagesize;
    short_name(name, left + 1, (size_t)(right - left - 1));
    return 1;
}
#endif

int32_t sweep_processes(uint64_t *rows, size_t count, uint8_t *names, size_t size) {
    size_t limit = count / 5, n = 0;
    if (!limit || limit > 4096 || size / 32 < limit) return -1;
    memset(rows, 0, limit * 5 * sizeof *rows);
    memset(names, 0, limit * 32);
#ifdef __APPLE__
    int mib[] = {CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0};
    size_t bytes = limit * sizeof(struct kinfo_proc);
    struct kinfo_proc *list = malloc(bytes);
    if (!list) return -1;
    if (sysctl(mib, 4, list, &bytes, NULL, 0) || bytes % sizeof *list) {
        free(list);
        return -1;
    }
    size_t threads = 16384;
    for (size_t i = 0; i < bytes / sizeof *list; i++) {
        const struct kinfo_proc *p = list + i;
        pid_t pid = p->kp_proc.p_pid;
        if (pid <= 0) continue;
        uint64_t *row = rows + n * 5;
        row[0] = pid;
        row[1] = p->kp_eproc.e_ppid > 0 ? (uint64_t)p->kp_eproc.e_ppid : 0;
        row[2] = p->kp_proc.p_stat == SZOMB;
        short_name(names + 32*n, p->kp_proc.p_comm, strnlen(p->kp_proc.p_comm, sizeof p->kp_proc.p_comm));
        // State 0 is sampled, 1 is a zombie, 2 has identity only.
        if (!row[2] && !task_usage(pid, row, &threads)) row[2] = 2;
        n++;
    }
    free(list);
#else
    long hz = sysconf(_SC_CLK_TCK), pagesize = sysconf(_SC_PAGESIZE);
    struct timespec uptime;
    if (hz <= 0 || pagesize <= 0 || clock_gettime(CLOCK_BOOTTIME, &uptime)) return -1;
    double now = uptime.tv_sec + uptime.tv_nsec / 1e9;
    DIR *proc = opendir("/proc");
    if (!proc) return -1;
    size_t visited = 0;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(proc);
        if (!entry) {
            if (errno) n = 0;
            break;
        }
        if (entry->d_name[0] < '0' || entry->d_name[0] > '9') continue;
        if (++visited > limit) { n = 0; break; }
        if (linux_task(entry->d_name, rows + n*5, names + n*32, now, hz, pagesize)) n++;
    }
    closedir(proc);
#endif
    return n ? (int32_t)n : -1;
}

// Keep --version independent of the dashboard, process list and sensor probes.
int32_t sweep_platform(uint8_t *buf, size_t cap) {
    struct utsname host;
    if (cap < 384 || uname(&host)) return 0;
    snprintf((char *)buf, 128, "%.127s", host.machine);
    snprintf((char *)buf + 128, 128, "%.127s", host.release);
#ifdef __APPLE__
    sysstring("kern.osproductversion", (char *)buf + 256);
#endif
    return 1;
}
#ifdef __APPLE__
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <dispatch/dispatch.h>
#include <sys/wait.h>

// Drain while the child runs. A profiler report can exceed the pipe buffer.
// Return only a complete result, never a partial list from a slow process.
extern uint64_t sweep_clock_ms(void);
static int64_t profiler_report(char *section, uint8_t *buf, size_t cap, uint64_t budget) {
    char *args[] = {"/usr/sbin/system_profiler", "-timeout", "2", section, NULL};
    char *env[] = {"PATH=/usr/bin:/bin", "LC_ALL=C", "LANG=C", NULL};
    int pipefd[2];
    if (pipe(pipefd)) return -1;
    int64_t result = -1;
    posix_spawn_file_actions_t actions;
    if (fcntl(pipefd[0], F_SETFL, O_NONBLOCK) || posix_spawn_file_actions_init(&actions)) goto done;
    posix_spawnattr_t attr;
    if (posix_spawnattr_init(&attr)) {
        posix_spawn_file_actions_destroy(&actions);
        goto done;
    }
    pid_t pid;
    int failure = posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT) ||
        posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDOUT_FILENO) ||
        posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0) ||
        posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0) ||
        posix_spawn(&pid, args[0], &actions, &attr, args, env);
    posix_spawnattr_destroy(&attr);
    posix_spawn_file_actions_destroy(&actions);
    if (failure) goto done;
    close(pipefd[1]);
    pipefd[1] = -1;
    uint64_t deadline = sweep_clock_ms() + budget;
    size_t used = 0;
    struct pollfd read_end = { .fd = pipefd[0], .events = POLLIN };
    for (;;) {
        uint64_t now = sweep_clock_ms();
        if (!now || now >= deadline || used == cap) break;
        ssize_t n = read(pipefd[0], buf + used, cap - used);
        if (n > 0) {
            used += n;
        } else if (!n) {
            int status;
            pid_t rc = waitpid(pid, &status, WNOHANG);
            if (rc == pid) {
                if (WIFEXITED(status) && WEXITSTATUS(status) == 0) result = (int64_t)used;
                goto done;
            }
            if (rc < 0 && errno != EINTR) goto done;
            usleep(10000);
        } else if (errno == EAGAIN) {
            if (poll(&read_end, 1, (int)(deadline - now)) < 0 && errno != EINTR) break;
        } else if (errno != EINTR) break;
    }
    kill(pid, SIGKILL);
    while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
done:
    close(pipefd[0]);
    if (pipefd[1] >= 0) close(pipefd[1]);
    return result;
}
#endif

int64_t sweep_audit_bluetooth(uint8_t *buf, size_t cap) {
#ifdef __APPLE__
    return profiler_report("SPBluetoothDataType", buf, cap, 2500);
#else
    (void)buf; (void)cap;
    return -1;
#endif
}

#ifdef __APPLE__
// The serial status loop owns one job. A watch frame never waits for the
// profiler. The worker borrows no caller memory, even if the dashboard exits.
struct power_job {
    dispatch_group_t group;
    uint8_t data[65536];
    int64_t len;
};
static void read_power(void *context) {
    struct power_job *job = context;
    job->len = profiler_report("SPPowerDataType", job->data, sizeof job->data, 1000);
}
#endif

int64_t sweep_audit_power_report(int32_t streaming, uint8_t *buf, size_t cap) {
#ifdef __APPLE__
    static struct power_job job;
    if (cap != sizeof job.data) return -1;
    if (!streaming) return profiler_report("SPPowerDataType", buf, cap, 350);
    if (!job.group) {
        job.group = dispatch_group_create();
        if (!job.group) return -1;
        dispatch_group_async_f(job.group, dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0),
                               &job, read_power);
    }
    if (dispatch_group_wait(job.group, DISPATCH_TIME_NOW)) return -2;
    dispatch_release(job.group);
    job.group = NULL;
    if (job.len > 0) memcpy(buf, job.data, (size_t)job.len);
    memset(job.data, 0, sizeof job.data);
    return job.len;
#else
    (void)streaming; (void)buf; (void)cap;
    return -1;
#endif
}

// Look up attached Bluetooth peripherals in the existing IORegistry only.
// No device discovery, radio access, connection attempts or serial numbers.
// Each row holds a UTF-8 product name and a percentage (255 if unavailable).
int32_t sweep_audit_bluetooth_hid(uint8_t *buf, size_t cap) {
#ifdef __APPLE__
    if (cap != 32 * 256) return -1;
    CFMutableDictionaryRef match = IOServiceMatching("IOHIDDevice");
    io_iterator_t iter = IO_OBJECT_NULL;
    if (!match || IOServiceGetMatchingServices(kIOMainPortDefault, match, &iter) != KERN_SUCCESS) return -1;
    int count = 0;
    for (int i = 0; i < 128 && count < 32; i++) {
        io_service_t dev = IOIteratorNext(iter);
        if (!dev) break;
        CFTypeRef type = IORegistryEntryCreateCFProperty(dev, CFSTR("Transport"), NULL, 0);
        int bt = type && (CFEqual(type, CFSTR("Bluetooth")) ||
                          CFEqual(type, CFSTR("Bluetooth Low Energy")));
        if (type) CFRelease(type);
        if (bt) {
            uint8_t *row = buf + count * 256;
            CFTypeRef name = IORegistryEntryCreateCFProperty(dev, CFSTR("Product"), NULL, 0);
            if (name && CFGetTypeID(name) == CFStringGetTypeID() &&
                CFStringGetCString(name, (char *)row, 255, kCFStringEncodingUTF8) && *row) {
                CFTypeRef battery = IORegistryEntryCreateCFProperty(dev, CFSTR("BatteryPercent"), NULL, 0);
                int32_t pct = -1;
                row[255] = battery && CFGetTypeID(battery) == CFNumberGetTypeID() &&
                    CFNumberGetValue(battery, kCFNumberSInt32Type, &pct) && pct >= 0 && pct <= 100
                    ? (uint8_t)pct : 255;
                if (battery) CFRelease(battery);
                count++;
            }
            if (name) CFRelease(name);
        }
        IOObjectRelease(dev);
    }
    IOObjectRelease(iter);
    return count;
#else
    (void)buf; (void)cap;
    return -1;
#endif
}
