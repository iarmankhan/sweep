// SPDX-License-Identifier: GPL-3.0-only
// Only system counters cross this boundary. Sampling, rates and output live in Blood.
#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/ps/IOPowerSources.h>
#include <IOKit/ps/IOPSKeys.h>
#include <libproc.h>
#include <sys/mount.h>
#include <mach/mach.h>
#include <net/if_dl.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#else
#define _DEFAULT_SOURCE 1
#include <linux/if_link.h>
#include <sys/sysmacros.h>
#include <sys/utsname.h>
#include <sys/sysinfo.h>
#endif
#include <dirent.h>
#include <stdlib.h>
#include <sys/stat.h>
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
// Optional extended samples. Keep the 13-counter maintenance call inexpensive.
enum { PHYSICAL = COUNTERS, PERFORMANCE, EFFICIENCY, LOAD_ONE, LOAD_FIVE, LOAD_FIFTEEN,
       SWAP_USED, SWAP_TOTAL, CACHED, PRESSURE, PROCESSES, BAT_STATE, CHARGE,
       MINUTES_LEFT, CYCLES, CAPACITY, BAT_TEMP, ADAPTER_W, SYSTEM_MW,
       BAT_DISCHARGE_MW, BAT_CHARGE_MW, SAMPLED_CORES, TICK_HZ, GPU_SEEN, GPU_BUSY, GPU_CORES, GPU_BYTES,
       CORE_BASE = 40, MAX_CORES = 512, EXTENDED = CORE_BASE + 2 * MAX_CORES };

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
    if (!d) return;
    int64_t temp = number(d, CFSTR("Temperature"));
    if (!temp && v[BAT_STATE]) {
        CFDictionaryRef pack = properties("AppleSmartBatteryPack");
        temp = number(pack, CFSTR("Temperature"));
        if (pack) CFRelease(pack);
    }
    if (temp > 0 && temp < 10000) v[BAT_TEMP] = temp;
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

// Inspect only the first accelerator's public metrics. Missing load
// remains distinguishable from a measured idle GPU via the +1 encoding.
static void gpu(uint64_t *v, char *text) {
    io_service_t service = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOAccelerator"));
    if (!service) return;
    v[GPU_SEEN] = 1;
    CFTypeRef model = IORegistryEntryCreateCFProperty(service, CFSTR("model"), NULL, 0);
    if (model) {
        if (CFGetTypeID(model) == CFStringGetTypeID())
            CFStringGetCString(model, text + 832, 128, kCFStringEncodingUTF8);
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
    IOObjectRelease(service);
    if (stats && CFGetTypeID(stats) == CFDictionaryGetTypeID()) {
        CFNumberRef busy = CFDictionaryGetValue(stats, CFSTR("Device Utilization %"));
        int32_t percent = 0;
        if (busy && CFGetTypeID(busy) == CFNumberGetTypeID() &&
            CFNumberGetValue(busy, kCFNumberSInt32Type, &percent) && percent >= 0 && percent <= 100)
            v[GPU_BUSY] = 1 + percent;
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
    // Count processes without exporting command lines or arguments.
    int bytes = proc_listpids(PROC_ALL_PIDS, 0, NULL, 0);
    if (bytes > 0 && bytes < 4 * 1024 * 1024) {
        pid_t *pids = malloc(bytes);
        if (pids) {
            int used = proc_listpids(PROC_ALL_PIDS, 0, pids, bytes);
            if (used > 0) v[PROCESSES] = used / sizeof(pid_t);
            free(pids);
        }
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
    gpu(v, text);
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
    DIR *proc = opendir("/proc");
    if (proc) {
        struct dirent *entry;
        while ((entry = readdir(proc))) if (entry->d_name[0] >= '0' && entry->d_name[0] <= '9') v[PROCESSES]++;
        closedir(proc);
    }
}
#endif

extern int32_t sweep_external_mounted(uint64_t dir);

int32_t sweep_volume_info(uint64_t dir, uint8_t *text, size_t cap) {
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
    return sweep_external_mounted(dir);
#else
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

int32_t sweep_metrics(uint64_t *v, size_t count, uint8_t *text, size_t cap) {
    if (count < COUNTERS || cap < 288) return -1;
    memset(v, 0, count * sizeof *v);
    memset(text, 0, cap);
    long cores = sysconf(_SC_NPROCESSORS_ONLN);
    if (cores <= 0 || counters(v, count) || !v[TOTAL] || v[AVAIL] > v[TOTAL]) return -1;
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
