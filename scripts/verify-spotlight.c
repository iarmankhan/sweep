// SPDX-License-Identifier: GPL-3.0-only
// In-memory Spotlight preference checks. Never open or write live settings.
#include <assert.h>
#include "../audits.c"

int main(void) {
    const void *values[] = {CFSTR("System.iphoneApps"), CFSTR("com.apple.Safari"),
        CFSTR("com.installed.App"), CFSTR("com.lm.william.TwinklingCard"),
        CFSTR("Custom.relatedContents"), CFSTR("")};
    CFArrayRef rules = CFArrayCreate(NULL, values, 6, &kCFTypeArrayCallBacks);
    const uint8_t expected[] = "System.iphoneApps\ncom.apple.Safari\ncom.installed.App\n"
        "com.lm.william.TwinklingCard\nCustom.relatedContents\n\n";
    const uint8_t orphan[] = "com.lm.william.TwinklingCard";
    CFArrayRef next = filtered_rules(rules, expected, sizeof expected - 1, orphan, sizeof orphan - 1);
    assert(next && CFArrayGetCount(next) == 5 && CFArrayGetCount(rules) == 6);
    for (int i = 0; i < 5; i++)
        assert(CFEqual(CFArrayGetValueAtIndex(next, i), values[i < 3 ? i : i + 1]));
    assert(!filtered_rules(next, expected, sizeof expected - 1, orphan, sizeof orphan - 1));
    assert(!filtered_rules(rules, expected, sizeof expected - 2, orphan, sizeof orphan - 1));
    assert(!filtered_rules(rules, expected, sizeof expected - 1, orphan, sizeof orphan - 2));
    CFRelease(next);
    CFRelease(rules);
    return 0;
}
