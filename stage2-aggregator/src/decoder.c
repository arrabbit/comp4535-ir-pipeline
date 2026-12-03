#include "decoder.h"

#include <stdio.h>
#include <string.h>

static bool is_digit_char(char c) {
    return c >= '0' && c <= '9';
}

static bool parse_fixed_uint(const char *s, size_t len, int *out) {
    int val = 0;
    for (size_t i = 0; i < len; i++) {
        if (!is_digit_char(s[i])) {
            return false;
        }
        val = val * 10 + (s[i] - '0');
    }
    *out = val;
    return true;
}

static bool is_leap_year(int y) {
    return (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
}

static int days_in_month(int y, int m) {
    static const int days[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (m == 2 && is_leap_year(y)) {
        return 29;
    }
    return days[m - 1];
}

// Howard Hinnant's civil-to-days algorithm (returns days since 1970-01-01)
static int64_t days_from_civil(int y, unsigned m, unsigned d) {
    y -= (m <= 2) ? 1 : 0;
    int era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned m_adj = (m > 2) ? (m - 3) : (m + 9);
    unsigned doy = (153 * m_adj + 2) / 5 + d - 1;
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return (int64_t)era * 146097 + (int64_t)doe - 719468;
}

bool parse_utc_timestamp(const char *raw, int64_t *out_epoch,
                         char *out_iso, size_t iso_cap) {
    if (!raw || !out_epoch) {
        return false;
    }

    size_t len = strlen(raw);
    if (len < 20) {
        return false;
    }

    // Validate ISO-8601 separators: YYYY-MM-DDTHH:MM:SS
    if (raw[4] != '-' || raw[7] != '-' || raw[10] != 'T' ||
        raw[13] != ':' || raw[16] != ':') {
        return false;
    }

    // Validate UTC timezone suffix ("Z", "+00:00", or "-00:00")
    const char *tz = raw + 19;
    if (strcmp(tz, "Z") != 0 &&
        strcmp(tz, "+00:00") != 0 &&
        strcmp(tz, "-00:00") != 0) {
        return false;
    }

    int year = 0, month = 0, day = 0, hour = 0, min = 0, sec = 0;
    if (!parse_fixed_uint(raw + 0, 4, &year) ||
        !parse_fixed_uint(raw + 5, 2, &month) ||
        !parse_fixed_uint(raw + 8, 2, &day) ||
        !parse_fixed_uint(raw + 11, 2, &hour) ||
        !parse_fixed_uint(raw + 14, 2, &min) ||
        !parse_fixed_uint(raw + 17, 2, &sec)) {
        return false;
    }

    if (year < 1970 || month < 1 || month > 12) {
        return false;
    }
    if (day < 1 || day > days_in_month(year, month)) {
        return false;
    }
    if (hour < 0 || hour > 23 || min < 0 || min > 59 || sec < 0 || sec > 59) {
        return false;
    }

    int64_t days = days_from_civil(year, (unsigned)month, (unsigned)day);
    *out_epoch = days * 86400 + (int64_t)hour * 3600 + (int64_t)min * 60 + sec;

    if (out_iso) {
        if (iso_cap < 21) {
            return false;
        }
        snprintf(out_iso, iso_cap, "%04d-%02d-%02dT%02d:%02d:%02dZ",
                 year, month, day, hour, min, sec);
    }

    return true;
}

static int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool url_decode(const char *src, char *dst, size_t dst_cap, bool *was_encoded) {
    if (was_encoded) {
        *was_encoded = false;
    }
    if (!src || !dst || dst_cap == 0) {
        return false;
    }

    size_t out = 0;
    bool changed = false;
    bool truncated = false;

    while (*src != '\0') {
        if (out + 1 >= dst_cap) {
            truncated = true;
            break;
        }

        if (*src == '+') {
            dst[out++] = ' ';
            changed = true;
            src++;
        } else if (*src == '%' && src[1] != '\0' && src[2] != '\0') {
            int hi = hex_value(src[1]);
            int lo = hex_value(src[2]);
            unsigned char byte = (hi >= 0 && lo >= 0)
                                     ? (unsigned char)((hi << 4) | lo)
                                     : 0;
            if (hi >= 0 && lo >= 0 && byte != 0) {
                dst[out++] = (char)byte;
                changed = true;
                src += 3;
            } else {
                // Invalid hex or %00 null-byte injection: keep '%' literal
                dst[out++] = *src++;
            }
        } else {
            dst[out++] = *src++;
        }
    }

    dst[out] = '\0';
    if (was_encoded) {
        *was_encoded = changed;
    }
    return !truncated;
}