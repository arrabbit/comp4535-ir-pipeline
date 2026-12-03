#include "payload.h"
#include "decoder.h"

#include <ctype.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static void copy_str(char *dst, size_t dst_cap, const char *src) {
    if (!dst || dst_cap == 0) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    snprintf(dst, dst_cap, "%s", src);
}

static void set_payload(NormalizedEvent *ev, const char *hint, const char *payload) {
    ev->has_payload = true;
    copy_str(ev->payload_hint, sizeof(ev->payload_hint), hint);
    copy_str(ev->extracted_payload, sizeof(ev->extracted_payload), payload);
}

static bool is_word_char(char c) {
    unsigned char uc = (unsigned char)c;
    return isalnum(uc) || uc == '_';
}

// Case-insensitive substring search (portable C11 alternative to strcasestr)
static bool contains_ci(const char *haystack, const char *needle) {
    if (!haystack || !needle || needle[0] == '\0') {
        return false;
    }
    size_t nlen = strlen(needle);
    for (const char *h = haystack; *h != '\0'; h++) {
        size_t i = 0;
        while (i < nlen && h[i] != '\0' &&
               tolower((unsigned char)h[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) {
            return true;
        }
    }
    return false;
}

// Case-insensitive whole-word match (avoids matching "or" inside "Sailor"/"Support")
static bool contains_word_ci(const char *haystack, const char *word) {
    if (!haystack || !word || word[0] == '\0') {
        return false;
    }
    size_t wlen = strlen(word);
    for (const char *h = haystack; *h != '\0'; h++) {
        if (h > haystack && is_word_char(*(h - 1))) {
            continue;
        }
        size_t i = 0;
        while (i < wlen && h[i] != '\0' &&
               tolower((unsigned char)h[i]) == tolower((unsigned char)word[i])) {
            i++;
        }
        if (i == wlen && !is_word_char(h[wlen])) {
            return true;
        }
    }
    return false;
}

// Extracts the value of key=<value> from an '&'-delimited query string.
// Returns true if key was found (even if value is empty).
static bool find_query_param(const char *query, const char *key,
                             char *out_val, size_t out_cap) {
    if (!query || !key || key[0] == '\0') {
        return false;
    }
    size_t klen = strlen(key);
    const char *p = query;

    while (*p != '\0') {
        const char *amp = strchr(p, '&');
        size_t seg_len = amp ? (size_t)(amp - p) : strlen(p);

        if (seg_len > klen && strncmp(p, key, klen) == 0 && p[klen] == '=') {
            const char *val_start = p + klen + 1;
            size_t val_len = seg_len - (klen + 1);
            if (out_val && out_cap > 0) {
                if (val_len >= out_cap) {
                    val_len = out_cap - 1;
                }
                memcpy(out_val, val_start, val_len);
                out_val[val_len] = '\0';
            }
            return true;
        }

        if (!amp) {
            break;
        }
        p = amp + 1;
    }

    return false;
}

static bool looks_like_traversal(const char *s) {
    if (!s || s[0] == '\0') {
        return false;
    }
    if (strstr(s, "../") != NULL || strstr(s, "..\\") != NULL ||
        strcmp(s, "..") == 0) {
        return true;
    }
    if (contains_ci(s, "/etc/passwd") || contains_ci(s, "/etc/shadow") ||
        contains_ci(s, "secrets.txt") || contains_ci(s, "app.db")) {
        return true;
    }
    // Check one additional decode pass for double-encoded payloads (e.g. %252e%252e%252f)
    char redecoded[MAX_QUERY_LEN];
    bool changed = false;
    url_decode(s, redecoded, sizeof(redecoded), &changed);
    if (changed) {
        if (strstr(redecoded, "../") != NULL || strstr(redecoded, "..\\") != NULL ||
            contains_ci(redecoded, "/etc/passwd") || contains_ci(redecoded, "secrets.txt")) {
            return true;
        }
    }
    return false;
}

static bool file_escaped_allowed_dir(const char *file_served) {
    if (!file_served || file_served[0] == '\0') {
        return false;
    }
    // Normal downloads live under /app/files/ (Docker) or .../files/ (local)
    if (strstr(file_served, "/files/") == NULL &&
        strstr(file_served, "\\files\\") == NULL) {
        return true;
    }
    return false;
}

static bool looks_like_sqli(const char *val) {
    if (!val || val[0] == '\0') {
        return false;
    }

    // Quotes, SQL comment markers, or statement terminators
    if (strchr(val, '\'') != NULL || strchr(val, '"') != NULL ||
        strstr(val, "--") != NULL || strstr(val, "/*") != NULL ||
        strstr(val, "*/") != NULL || strchr(val, ';') != NULL) {
        return true;
    }

    // SQL clauses / SQLite metadata keywords
    if (contains_word_ci(val, "union") || contains_word_ci(val, "select") ||
        contains_ci(val, "sqlite_master") || contains_ci(val, "sqlite_schema")) {
        return true;
    }

    // Boolean tautologies (e.g. "OR 1=1", "AND 1=1")
    if ((contains_word_ci(val, "or") || contains_word_ci(val, "and")) &&
        strchr(val, '=') != NULL) {
        return true;
    }

    // Check one additional decode pass for double-encoded SQLi
    char redecoded[MAX_QUERY_LEN];
    bool changed = false;
    url_decode(val, redecoded, sizeof(redecoded), &changed);
    if (changed) {
        if (strchr(redecoded, '\'') != NULL || strstr(redecoded, "--") != NULL ||
            contains_word_ci(redecoded, "union") || contains_word_ci(redecoded, "select")) {
            return true;
        }
    }

    return false;
}

static bool is_sql_error(const char *err) {
    if (!err || err[0] == '\0') {
        return false;
    }
    // Exclude expected non-SQL application errors from app.py
    if (strcmp(err, "login_failed") == 0 || strcmp(err, "file_not_found") == 0) {
        return false;
    }
    return true;
}

void extract_event_payload(NormalizedEvent *ev) {
    if (!ev) {
        return;
    }

    ev->has_payload = false;
    ev->payload_hint[0] = '\0';
    ev->extracted_payload[0] = '\0';

    char file_val[MAX_PAYLOAD_LEN] = {0};
    char q_val[MAX_PAYLOAD_LEN] = {0};
    char sid_val[MAX_SID_LEN] = {0};

    bool has_file_param = find_query_param(ev->decoded_query, "file", file_val, sizeof(file_val));
    bool has_q_param    = find_query_param(ev->decoded_query, "q", q_val, sizeof(q_val));
    bool has_sid_param  = find_query_param(ev->decoded_query, "sid", sid_val, sizeof(sid_val));

    // 1. Directory traversal check
    if (has_file_param && looks_like_traversal(file_val)) {
        set_payload(ev, "traversal", file_val);
        return;
    }
    if (looks_like_traversal(ev->path)) {
        set_payload(ev, "traversal", ev->path);
        return;
    }
    if (file_escaped_allowed_dir(ev->file_served)) {
        set_payload(ev, "traversal", ev->file_served);
        return;
    }

    // 2. SQL injection check
    if (has_q_param && looks_like_sqli(q_val)) {
        set_payload(ev, "sqli", q_val);
        return;
    }
    if (is_sql_error(ev->error)) {
        const char *payload = (has_q_param && q_val[0] != '\0') ? q_val : ev->error;
        set_payload(ev, "sqli", payload);
        return;
    }
    // Fallback if SQLi appears in a query parameter other than q=
    if (!has_q_param && ev->decoded_query[0] != '\0') {
        const char *eq = strchr(ev->decoded_query, '=');
        const char *val_part = eq ? (eq + 1) : ev->decoded_query;
        if (looks_like_sqli(val_part)) {
            set_payload(ev, "sqli", val_part);
            return;
        }
    }

    // 3. Session ID passed in URL (?sid=...)
    if (has_sid_param && sid_val[0] != '\0') {
        char sid_payload[MAX_PAYLOAD_LEN];
        snprintf(sid_payload, sizeof(sid_payload), "sid=%s", sid_val);
        set_payload(ev, "sid_in_url", sid_payload);
        return;
    }
}