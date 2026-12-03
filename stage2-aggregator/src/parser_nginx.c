#include "parser_nginx.h"
#include "decoder.h"

#include <limits.h>
#include <stddef.h>
#include <string.h>

static void skip_hspace(const char **p) {
    while (**p == ' ' || **p == '\t') {
        (*p)++;
    }
}

static void skip_all_ws(const char **p) {
    while (**p == ' ' || **p == '\t' || **p == '\r' || **p == '\n') {
        (*p)++;
    }
}

static int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool read_token(const char **p, char *dst, size_t dst_cap) {
    skip_hspace(p);
    if (**p == '\0' || **p == '\r' || **p == '\n') {
        return false;
    }

    size_t out = 0;
    while (**p != '\0' && **p != ' ' && **p != '\t' && **p != '\r' && **p != '\n') {
        if (dst && dst_cap > 0 && (out + 1) < dst_cap) {
            dst[out++] = **p;
        }
        (*p)++;
    }

    if (dst && dst_cap > 0) {
        dst[out] = '\0';
    }
    return true;
}

// Reads a double-quoted nginx field, decoding nginx's \xHH byte escapes (except \x00).
static bool read_quoted_field(const char **p, char *dst, size_t dst_cap) {
    skip_hspace(p);
    if (**p != '"') {
        return false;
    }
    (*p)++; // consume opening '"'

    size_t out = 0;
    while (**p != '\0' && **p != '\r' && **p != '\n') {
        if (**p == '"') {
            (*p)++; // consume closing '"'
            if (dst && dst_cap > 0) {
                dst[out] = '\0';
            }
            return true;
        }

        char ch = **p;
        if (ch == '\\' && (*p)[1] == 'x' && (*p)[2] != '\0' && (*p)[3] != '\0') {
            int hi = hex_digit((*p)[2]);
            int lo = hex_digit((*p)[3]);
            unsigned char byte = (hi >= 0 && lo >= 0)
                                     ? (unsigned char)((hi << 4) | lo)
                                     : 0;
            if (hi >= 0 && lo >= 0 && byte != 0) {
                ch = (char)byte;
                *p += 4;
            } else {
                (*p)++;
            }
        } else {
            (*p)++;
        }

        if (dst && dst_cap > 0 && (out + 1) < dst_cap) {
            dst[out++] = ch;
        }
    }

    return false; // unterminated quote
}

static bool parse_nonneg_int(const char *tok, int *out_val) {
    if (!tok || tok[0] == '\0') {
        return false;
    }

    int64_t acc = 0;
    for (const char *p = tok; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') {
            return false;
        }
        acc = acc * 10 + (*p - '0');
        if (acc > INT_MAX) {
            return false;
        }
    }

    *out_val = (int)acc;
    return true;
}

static void copy_slice(const char *src, size_t len, char *dst, size_t dst_cap) {
    if (!dst || dst_cap == 0) {
        return;
    }
    if (len >= dst_cap) {
        len = dst_cap - 1;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static bool split_request_line(const char *req, NormalizedEvent *out_ev) {
    if (!req || req[0] == '\0') {
        return false;
    }

    // Method is everything before the first space
    const char *first_sp = strchr(req, ' ');
    if (!first_sp || first_sp == req) {
        return false;
    }
    copy_slice(req, (size_t)(first_sp - req), out_ev->method, sizeof(out_ev->method));

    const char *target_start = first_sp + 1;
    while (*target_start == ' ') {
        target_start++;
    }
    if (*target_start == '\0') {
        return false;
    }

    // Strip trailing " HTTP/..." protocol token if present
    const char *target_end = target_start + strlen(target_start);
    const char *last_sp = strrchr(target_start, ' ');
    if (last_sp != NULL && strncmp(last_sp + 1, "HTTP/", 5) == 0) {
        target_end = last_sp;
        while (target_end > target_start && *(target_end - 1) == ' ') {
            target_end--;
        }
    }

    if (target_end <= target_start) {
        return false;
    }

    // Split target on the first '?' into path and raw_query
    size_t target_len = (size_t)(target_end - target_start);
    const char *qmark = memchr(target_start, '?', target_len);

    if (qmark != NULL) {
        size_t path_len = (size_t)(qmark - target_start);
        if (path_len == 0) {
            return false;
        }
        copy_slice(target_start, path_len, out_ev->path, sizeof(out_ev->path));

        const char *q_start = qmark + 1;
        size_t q_len = (size_t)(target_end - q_start);
        copy_slice(q_start, q_len, out_ev->raw_query, sizeof(out_ev->raw_query));
    } else {
        copy_slice(target_start, target_len, out_ev->path, sizeof(out_ev->path));
        out_ev->raw_query[0] = '\0';
    }

    return true;
}

bool parse_nginx_log_line(const char *line, uint64_t seq_id, NormalizedEvent *out_ev) {
    if (!line || !out_ev) {
        return false;
    }

    event_init(out_ev, SRC_NGINX, seq_id);

    const char *p = line;

    // 1. Timestamp
    char raw_ts[MAX_TS_LEN];
    if (!read_token(&p, raw_ts, sizeof(raw_ts))) {
        return false;
    }
    if (!parse_utc_timestamp(raw_ts, &out_ev->ts_epoch,
                             out_ev->ts_iso, sizeof(out_ev->ts_iso))) {
        return false;
    }

    // 2. Client IP
    if (!read_token(&p, out_ev->src_ip, sizeof(out_ev->src_ip)) ||
        out_ev->src_ip[0] == '\0') {
        return false;
    }

    // 3. Quoted request line: "METHOD /path?query HTTP/1.1"
    char req_line[MAX_METHOD_LEN + MAX_PATH_LEN + MAX_QUERY_LEN + 32];
    if (!read_quoted_field(&p, req_line, sizeof(req_line))) {
        return false;
    }
    if (!split_request_line(req_line, out_ev)) {
        return false;
    }

    // 4. HTTP status
    char status_tok[16];
    if (!read_token(&p, status_tok, sizeof(status_tok)) ||
        !parse_nonneg_int(status_tok, &out_ev->status)) {
        return false;
    }

    // 5. Bytes sent (allow "-" -> -1)
    char bytes_tok[32];
    if (!read_token(&p, bytes_tok, sizeof(bytes_tok))) {
        return false;
    }
    if (strcmp(bytes_tok, "-") == 0) {
        out_ev->bytes_sent = -1;
    } else if (!parse_nonneg_int(bytes_tok, &out_ev->bytes_sent)) {
        return false;
    }

    // 6. User-Agent (normalize "-" -> empty string / JSON null)
    if (!read_quoted_field(&p, out_ev->user_agent, sizeof(out_ev->user_agent))) {
        return false;
    }
    if (strcmp(out_ev->user_agent, "-") == 0) {
        out_ev->user_agent[0] = '\0';
    }

    // 7. Session ID field: sid=<value> (normalize "-" -> empty string / JSON null)
    char sid_field[MAX_SID_LEN + 8];
    if (!read_token(&p, sid_field, sizeof(sid_field))) {
        return false;
    }
    if (strncmp(sid_field, "sid=", 4) != 0) {
        return false;
    }
    const char *sid_val = sid_field + 4;
    if (sid_val[0] != '\0' && strcmp(sid_val, "-") != 0) {
        copy_slice(sid_val, strlen(sid_val), out_ev->session_id, sizeof(out_ev->session_id));
    }

    // Reject trailing unexpected tokens
    skip_all_ws(&p);
    if (*p != '\0') {
        return false;
    }

    url_decode(out_ev->raw_query, out_ev->decoded_query,
               sizeof(out_ev->decoded_query), &out_ev->was_encoded);

    return true;
}