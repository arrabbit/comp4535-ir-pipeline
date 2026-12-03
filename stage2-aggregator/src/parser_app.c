#include "parser_app.h"
#include "decoder.h"

#include <limits.h>
#include <stddef.h>
#include <string.h>

#define MAX_SKIP_DEPTH 16

static void skip_ws(const char **p) {
    while (**p == ' ' || **p == '\t' || **p == '\r' || **p == '\n') {
        (*p)++;
    }
}

static bool match_literal(const char **p, const char *lit) {
    size_t len = strlen(lit);
    if (strncmp(*p, lit, len) == 0) {
        *p += len;
        return true;
    }
    return false;
}

static int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void emit_char(char *dst, size_t dst_cap, size_t *out, char c) {
    if (dst && dst_cap > 0 && (*out + 1) < dst_cap) {
        dst[(*out)++] = c;
    }
}

// Parses a JSON string starting at '"'. If dst == NULL, validates and skips it.
static bool parse_json_string(const char **p, char *dst, size_t dst_cap) {
    skip_ws(p);
    if (**p != '"') {
        return false;
    }
    (*p)++; // consume opening '"'

    size_t out = 0;
    while (**p != '\0') {
        unsigned char c = (unsigned char)**p;

        if (c == '"') {
            (*p)++; // consume closing '"'
            if (dst && dst_cap > 0) {
                dst[out] = '\0';
            }
            return true;
        }

        if (c < 0x20) {
            // Unescaped control characters are invalid in JSON strings
            return false;
        }

        if (c == '\\') {
            (*p)++;
            char esc = **p;
            if (esc == '\0') {
                return false;
            }
            (*p)++;

            switch (esc) {
                case '"':  emit_char(dst, dst_cap, &out, '"');  break;
                case '\\': emit_char(dst, dst_cap, &out, '\\'); break;
                case '/':  emit_char(dst, dst_cap, &out, '/');  break;
                case 'b':  emit_char(dst, dst_cap, &out, '\b'); break;
                case 'f':  emit_char(dst, dst_cap, &out, '\f'); break;
                case 'n':  emit_char(dst, dst_cap, &out, '\n'); break;
                case 'r':  emit_char(dst, dst_cap, &out, '\r'); break;
                case 't':  emit_char(dst, dst_cap, &out, '\t'); break;
                case 'u': {
                    int h0 = hex_digit((*p)[0]);
                    int h1 = ((*p)[0] != '\0') ? hex_digit((*p)[1]) : -1;
                    int h2 = (h1 >= 0 && (*p)[1] != '\0') ? hex_digit((*p)[2]) : -1;
                    int h3 = (h2 >= 0 && (*p)[2] != '\0') ? hex_digit((*p)[3]) : -1;
                    if (h0 < 0 || h1 < 0 || h2 < 0 || h3 < 0) {
                        return false;
                    }
                    unsigned int code = ((unsigned int)h0 << 12) |
                                        ((unsigned int)h1 << 8)  |
                                        ((unsigned int)h2 << 4)  |
                                        (unsigned int)h3;
                    *p += 4;
                    if (code > 0 && code <= 0x7F) {
                        emit_char(dst, dst_cap, &out, (char)code);
                    } else {
                        emit_char(dst, dst_cap, &out, '?');
                    }
                    break;
                }
                default:
                    return false;
            }
        } else {
            emit_char(dst, dst_cap, &out, (char)c);
            (*p)++;
        }
    }

    return false; // unterminated string
}

static bool parse_json_string_or_null(const char **p, char *dst, size_t dst_cap) {
    skip_ws(p);
    if (match_literal(p, "null")) {
        if (dst && dst_cap > 0) {
            dst[0] = '\0';
        }
        return true;
    }
    return parse_json_string(p, dst, dst_cap);
}

static bool parse_json_int(const char **p, int *out_val) {
    skip_ws(p);
    bool neg = false;
    if (**p == '-') {
        neg = true;
        (*p)++;
    }
    if (**p < '0' || **p > '9') {
        return false;
    }

    int64_t acc = 0;
    while (**p >= '0' && **p <= '9') {
        acc = acc * 10 + (**p - '0');
        if (acc > (int64_t)INT_MAX + 1) {
            return false;
        }
        (*p)++;
    }

    int64_t signed_val = neg ? -acc : acc;
    if (signed_val < INT_MIN || signed_val > INT_MAX) {
        return false;
    }
    *out_val = (int)signed_val;
    return true;
}

static bool parse_json_int_or_null(const char **p, int *out_val, int null_sentinel) {
    skip_ws(p);
    if (match_literal(p, "null")) {
        *out_val = null_sentinel;
        return true;
    }
    return parse_json_int(p, out_val);
}

static bool skip_json_value(const char **p, int depth) {
    if (depth > MAX_SKIP_DEPTH) {
        return false;
    }
    skip_ws(p);

    if (**p == '"') {
        return parse_json_string(p, NULL, 0);
    }
    if (match_literal(p, "true") || match_literal(p, "false") || match_literal(p, "null")) {
        return true;
    }
    if (**p == '-' || (**p >= '0' && **p <= '9')) {
        if (**p == '-') (*p)++;
        if (**p < '0' || **p > '9') return false;
        while (**p >= '0' && **p <= '9') (*p)++;
        if (**p == '.') {
            (*p)++;
            if (**p < '0' || **p > '9') return false;
            while (**p >= '0' && **p <= '9') (*p)++;
        }
        if (**p == 'e' || **p == 'E') {
            (*p)++;
            if (**p == '+' || **p == '-') (*p)++;
            if (**p < '0' || **p > '9') return false;
            while (**p >= '0' && **p <= '9') (*p)++;
        }
        return true;
    }
    if (**p == '[') {
        (*p)++;
        skip_ws(p);
        if (**p == ']') {
            (*p)++;
            return true;
        }
        for (;;) {
            if (!skip_json_value(p, depth + 1)) return false;
            skip_ws(p);
            if (**p == ',') {
                (*p)++;
            } else if (**p == ']') {
                (*p)++;
                return true;
            } else {
                return false;
            }
        }
    }
    if (**p == '{') {
        (*p)++;
        skip_ws(p);
        if (**p == '}') {
            (*p)++;
            return true;
        }
        for (;;) {
            if (!parse_json_string(p, NULL, 0)) return false;
            skip_ws(p);
            if (**p != ':') return false;
            (*p)++;
            if (!skip_json_value(p, depth + 1)) return false;
            skip_ws(p);
            if (**p == ',') {
                (*p)++;
            } else if (**p == '}') {
                (*p)++;
                return true;
            } else {
                return false;
            }
        }
    }

    return false;
}

bool parse_app_log_line(const char *line, uint64_t seq_id, NormalizedEvent *out_ev) {
    if (!line || !out_ev) {
        return false;
    }

    event_init(out_ev, SRC_APP, seq_id);

    const char *p = line;
    skip_ws(&p);
    if (*p != '{') {
        return false;
    }
    p++;
    skip_ws(&p);
    if (*p == '}') {
        return false; // empty JSON object lacks required fields
    }

    bool has_ts = false;
    bool has_ip = false;
    bool has_method = false;
    bool has_path = false;
    bool has_status = false;

    for (;;) {
        char key[64];
        if (!parse_json_string(&p, key, sizeof(key))) {
            return false;
        }

        skip_ws(&p);
        if (*p != ':') {
            return false;
        }
        p++;

        if (strcmp(key, "ts") == 0) {
            char raw_ts[MAX_TS_LEN];
            if (!parse_json_string(&p, raw_ts, sizeof(raw_ts))) return false;
            if (!parse_utc_timestamp(raw_ts, &out_ev->ts_epoch,
                                     out_ev->ts_iso, sizeof(out_ev->ts_iso))) {
                return false;
            }
            has_ts = true;
        } else if (strcmp(key, "src_ip") == 0) {
            if (!parse_json_string(&p, out_ev->src_ip, sizeof(out_ev->src_ip))) return false;
            has_ip = (out_ev->src_ip[0] != '\0');
        } else if (strcmp(key, "method") == 0) {
            if (!parse_json_string(&p, out_ev->method, sizeof(out_ev->method))) return false;
            has_method = (out_ev->method[0] != '\0');
        } else if (strcmp(key, "path") == 0) {
            if (!parse_json_string(&p, out_ev->path, sizeof(out_ev->path))) return false;
            has_path = (out_ev->path[0] != '\0');
        } else if (strcmp(key, "query") == 0) {
            if (!parse_json_string_or_null(&p, out_ev->raw_query, sizeof(out_ev->raw_query))) {
                return false;
            }
        } else if (strcmp(key, "status") == 0) {
            if (!parse_json_int(&p, &out_ev->status)) return false;
            has_status = true;
        } else if (strcmp(key, "session_id") == 0) {
            if (!parse_json_string_or_null(&p, out_ev->session_id, sizeof(out_ev->session_id))) {
                return false;
            }
        } else if (strcmp(key, "user") == 0) {
            if (!parse_json_string_or_null(&p, out_ev->user, sizeof(out_ev->user))) {
                return false;
            }
        } else if (strcmp(key, "sql") == 0) {
            if (!parse_json_string_or_null(&p, out_ev->sql, sizeof(out_ev->sql))) {
                return false;
            }
        } else if (strcmp(key, "rows_returned") == 0) {
            if (!parse_json_int_or_null(&p, &out_ev->rows_returned, -1)) return false;
        } else if (strcmp(key, "file_served") == 0) {
            if (!parse_json_string_or_null(&p, out_ev->file_served, sizeof(out_ev->file_served))) {
                return false;
            }
        } else if (strcmp(key, "error") == 0) {
            if (!parse_json_string_or_null(&p, out_ev->error, sizeof(out_ev->error))) {
                return false;
            }
        } else {
            // Skip any future/extra fields cleanly
            if (!skip_json_value(&p, 0)) return false;
        }

        skip_ws(&p);
        if (*p == ',') {
            p++;
            continue;
        }
        if (*p == '}') {
            p++;
            break;
        }
        return false;
    }

    skip_ws(&p);
    if (*p != '\0') {
        return false; // trailing garbage after '}'
    }

    if (!has_ts || !has_ip || !has_method || !has_path || !has_status) {
        return false;
    }

    url_decode(out_ev->raw_query, out_ev->decoded_query,
               sizeof(out_ev->decoded_query), &out_ev->was_encoded);

    return true;
}