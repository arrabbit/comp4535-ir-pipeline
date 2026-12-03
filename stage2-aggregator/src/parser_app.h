#ifndef PARSER_APP_H
#define PARSER_APP_H

#include "event.h"

#include <stdbool.h>
#include <stdint.h>

// Parses a single JSONL line from app.log into out_ev.
// Populates normalized UTC timestamp, URL-decoded query, and all app fields.
// Returns true on valid app.log JSON object with required fields, false otherwise.
bool parse_app_log_line(const char *line, uint64_t seq_id, NormalizedEvent *out_ev);

#endif // PARSER_APP_H