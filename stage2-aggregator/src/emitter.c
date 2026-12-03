#include "emitter.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static void write_json_string(FILE *fp, const char *s) {
    fputc('"', fp);
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
            switch (*p) {
                case '"':  fputs("\\\"", fp); break;
                case '\\': fputs("\\\\", fp); break;
                case '\b': fputs("\\b", fp);  break;
                case '\f': fputs("\\f", fp);  break;
                case '\n': fputs("\\n", fp);  break;
                case '\r': fputs("\\r", fp);  break;
                case '\t': fputs("\\t", fp);  break;
                default:
                    if (*p < 0x20) {
                        fprintf(fp, "\\u%04x", (unsigned int)*p);
                    } else {
                        fputc((int)*p, fp);
                    }
                    break;
            }
        }
    }
    fputc('"', fp);
}

static void write_json_nullable_string(FILE *fp, const char *s) {
    if (!s || s[0] == '\0') {
        fputs("null", fp);
    } else {
        write_json_string(fp, s);
    }
}

static void write_json_nullable_int(FILE *fp, int val) {
    if (val < 0) {
        fputs("null", fp);
    } else {
        fprintf(fp, "%d", val);
    }
}

static void write_event_line(FILE *fp, size_t event_id, const NormalizedEvent *ev) {
    const char *src_name = (ev->source == SRC_NGINX) ? "nginx" : "app";

    fprintf(fp, "{\"event_id\": %zu, \"source\": \"%s\", \"ts\": ", event_id, src_name);
    write_json_string(fp, ev->ts_iso);

    fprintf(fp, ", \"ts_epoch\": %" PRId64 ", \"src_ip\": ", ev->ts_epoch);
    write_json_string(fp, ev->src_ip);

    fputs(", \"method\": ", fp);
    write_json_string(fp, ev->method);

    fputs(", \"path\": ", fp);
    write_json_string(fp, ev->path);

    fputs(", \"raw_query\": ", fp);
    write_json_string(fp, ev->raw_query);

    fputs(", \"decoded_query\": ", fp);
    write_json_string(fp, ev->decoded_query);

    fprintf(fp, ", \"status\": %d, \"session_id\": ", ev->status);
    write_json_nullable_string(fp, ev->session_id);

    fputs(", \"user\": ", fp);
    write_json_nullable_string(fp, ev->user);

    fputs(", \"sql\": ", fp);
    write_json_nullable_string(fp, ev->sql);

    fputs(", \"rows_returned\": ", fp);
    write_json_nullable_int(fp, ev->rows_returned);

    fputs(", \"file_served\": ", fp);
    write_json_nullable_string(fp, ev->file_served);

    fputs(", \"error\": ", fp);
    write_json_nullable_string(fp, ev->error);

    fputs(", \"bytes_sent\": ", fp);
    write_json_nullable_int(fp, ev->bytes_sent);

    fputs(", \"user_agent\": ", fp);
    write_json_nullable_string(fp, ev->user_agent);

    fprintf(fp, ", \"was_encoded\": %s, \"has_payload\": %s, \"payload_hint\": ",
            ev->was_encoded ? "true" : "false",
            ev->has_payload ? "true" : "false");
    write_json_nullable_string(fp, ev->payload_hint);

    fputs(", \"extracted_payload\": ", fp);
    write_json_nullable_string(fp, ev->extracted_payload);

    fputs("}\n", fp);
}

bool emit_events_jsonl(const EventList *list, const char *out_path) {
    if (!list) {
        return false;
    }

    bool use_stdout = (!out_path || strcmp(out_path, "-") == 0);
    FILE *fp = use_stdout ? stdout : fopen(out_path, "w");
    if (!fp) {
        return false;
    }

    for (size_t i = 0; i < list->count; i++) {
        write_event_line(fp, i + 1, &list->items[i]);
    }

    bool ok = (ferror(fp) == 0);
    if (!use_stdout) {
        if (fclose(fp) != 0) {
            ok = false;
        }
    } else {
        fflush(fp);
    }

    return ok;
}