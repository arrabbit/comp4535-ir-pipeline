#ifndef AGGREGATOR_H
#define AGGREGATOR_H

#include "event.h"

#include <stdbool.h>
#include <stddef.h>

typedef struct {
    NormalizedEvent *items;
    size_t           count;
    size_t           capacity;
} EventList;

void event_list_init(EventList *list);
void event_list_free(EventList *list);
bool event_list_push(EventList *list, const NormalizedEvent *ev);

// Reads a log file line-by-line, parses each non-empty line, extracts payload
// hints, and appends valid events to list.
// Returns false only on file-open or memory allocation errors.
bool load_log_file(EventList *list, const char *filepath, LogSource source,
                   size_t *out_loaded, size_t *out_skipped);

// Sorts events chronologically by ts_epoch, breaking ties by source
// (SRC_NGINX before SRC_APP) and then original seq_id.
void event_list_sort(EventList *list);

#endif // AGGREGATOR_H