#include "aggregator.h"
#include "parser_app.h"
#include "parser_nginx.h"
#include "payload.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define INITIAL_CAP 128
#define LINE_BUF_SIZE 16384

void event_list_init(EventList *list) {
    list->items = NULL;
    list->count = 0;
    list->capacity = 0;
}

void event_list_free(EventList *list) {
    free(list->items);
    list->items = NULL;
    list->count = 0;
    list->capacity = 0;
}

bool event_list_push(EventList *list, const NormalizedEvent *ev) {
    if (!list || !ev) {
        return false;
    }
    if (list->count == list->capacity) {
        size_t new_cap = (list->capacity == 0) ? INITIAL_CAP : list->capacity * 2;
        if (new_cap < list->capacity) {
            return false; // overflow guard
        }
        NormalizedEvent *grown = realloc(list->items, new_cap * sizeof(NormalizedEvent));
        if (!grown) {
            return false;
        }
        list->items = grown;
        list->capacity = new_cap;
    }

    list->items[list->count++] = *ev;
    return true;
}

static bool is_blank_line(const char *s) {
    while (*s != '\0') {
        if (*s != ' ' && *s != '\t' && *s != '\r' && *s != '\n') {
            return false;
        }
        s++;
    }
    return true;
}

static void discard_rest_of_line(FILE *fp) {
    int ch;
    while ((ch = fgetc(fp)) != EOF && ch != '\n') {
        // drain oversized line tail
    }
}

bool load_log_file(EventList *list, const char *filepath, LogSource source,
                   size_t *out_loaded, size_t *out_skipped) {
    if (out_loaded)  *out_loaded = 0;
    if (out_skipped) *out_skipped = 0;

    if (!list || !filepath) {
        return false;
    }

    FILE *fp = fopen(filepath, "r");
    if (!fp) {
        return false;
    }

    char line[LINE_BUF_SIZE];
    uint64_t line_no = 0;
    size_t loaded = 0;
    size_t skipped = 0;

    while (fgets(line, sizeof(line), fp) != NULL) {
        line_no++;

        // If the line exceeded LINE_BUF_SIZE - 1, drain the rest so the tail
        // is not treated as a separate malformed record.
        size_t len = strlen(line);
        if (len == sizeof(line) - 1 && line[len - 1] != '\n' && !feof(fp)) {
            discard_rest_of_line(fp);
            skipped++;
            continue;
        }

        if (is_blank_line(line)) {
            continue;
        }

        NormalizedEvent ev;
        bool ok = (source == SRC_APP)
                      ? parse_app_log_line(line, line_no, &ev)
                      : parse_nginx_log_line(line, line_no, &ev);

        if (!ok) {
            skipped++;
            continue;
        }

        extract_event_payload(&ev);

        if (!event_list_push(list, &ev)) {
            fclose(fp);
            return false;
        }
        loaded++;
    }

    fclose(fp);
    if (out_loaded)  *out_loaded = loaded;
    if (out_skipped) *out_skipped = skipped;
    return true;
}

static int compare_events(const void *lhs, const void *rhs) {
    const NormalizedEvent *a = (const NormalizedEvent *)lhs;
    const NormalizedEvent *b = (const NormalizedEvent *)rhs;

    if (a->ts_epoch < b->ts_epoch) return -1;
    if (a->ts_epoch > b->ts_epoch) return 1;

    if (a->source < b->source) return -1;
    if (a->source > b->source) return 1;

    if (a->seq_id < b->seq_id) return -1;
    if (a->seq_id > b->seq_id) return 1;

    return 0;
}

void event_list_sort(EventList *list) {
    if (!list || list->count < 2) {
        return;
    }
    qsort(list->items, list->count, sizeof(NormalizedEvent), compare_events);
}