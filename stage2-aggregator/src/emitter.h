#ifndef EMITTER_H
#define EMITTER_H

#include "aggregator.h"

#include <stdbool.h>

// Writes all events in list as JSON Lines (one 22-key JSON object per line)
// with 1-based sequential event_id values.
// Pass NULL or "-" as out_path to write to stdout.
bool emit_events_jsonl(const EventList *list, const char *out_path);

#endif // EMITTER_H