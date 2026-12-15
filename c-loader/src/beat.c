#include "beat.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

#include "json.h"

void beat_parse(const char *json, heartbeat *d) {
    memset(d, 0, sizeof(*d));
    json_str(json, "kid", d->kid, sizeof(d->kid));
    d->seq = json_int(json, "seq");
    json_str(json, "issued", d->issued, sizeof(d->issued));
    json_str(json, "until", d->until, sizeof(d->until));
    json_str(json, "state", d->state, sizeof(d->state));
    json_str(json, "sig", d->sig, sizeof(d->sig));
    json_str(json, "tool", d->tool, sizeof(d->tool));
    json_str(json, "guard", d->guard, sizeof(d->guard));
}

size_t beat_canonical(const heartbeat *d, char *out, size_t cap) {
    int n = snprintf(out, cap,
                     "yd-hb1\n"
                     "kid:%s\n"
                     "seq:%lld\n"
                     "issued:%s\n"
                     "until:%s\n"
                     "state:%s\n",
                     d->kid, d->seq, d->issued, d->until, d->state);
    if (d->tool[0])
        n += snprintf(out + n, cap - (size_t)n, "tool:%s\n", d->tool);
    if (d->guard[0])
        n += snprintf(out + n, cap - (size_t)n, "guard:%s\n", d->guard);
    return (size_t)n;
}

size_t beat_to_json(const heartbeat *d, char *out, size_t cap) {
    int n = snprintf(out, cap,
                     "{\n"
                     "  \"v\": 1,\n"
                     "  \"kid\": \"%s\",\n"
                     "  \"seq\": %lld,\n"
                     "  \"issued\": \"%s\",\n"
                     "  \"until\": \"%s\",\n"
                     "  \"state\": \"%s\",\n"
                     "  \"sig\": \"%s\"",
                     d->kid, d->seq, d->issued, d->until, d->state, d->sig);
    if (d->tool[0]) n += snprintf(out + n, cap - (size_t)n, ",\n  \"tool\": \"%s\"", d->tool);
    if (d->guard[0]) n += snprintf(out + n, cap - (size_t)n, ",\n  \"guard\": \"%s\"", d->guard);
    n += snprintf(out + n, cap - (size_t)n, "\n}\n");
    return (size_t)n;
}

long long beat_time(const char *s) {
    struct tm tm;
    memset(&tm, 0, sizeof(tm));
    if (sscanf(s, "%d-%d-%dT%d:%d:%d", &tm.tm_year, &tm.tm_mon, &tm.tm_mday,
               &tm.tm_hour, &tm.tm_min, &tm.tm_sec) != 6)
        return 0;
    tm.tm_year -= 1900;
    tm.tm_mon -= 1;
    return (long long)_mkgmtime(&tm);
}

void beat_format_time(long long t, char *out, size_t cap) {
    time_t tt = (time_t)t;
    struct tm tm;
    gmtime_s(&tm, &tt);
    snprintf(out, cap, "%04d-%02d-%02dT%02d:%02d:%02dZ", tm.tm_year + 1900,
             tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);
}
