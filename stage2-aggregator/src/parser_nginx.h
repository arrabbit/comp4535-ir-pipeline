#ifndef PARSER_NGINX_H
#define PARSER_NGINX_H

#include "event.h"

#include <stdbool.h>
#include <stdint.h>

// Parses a single line from nginx_access.log into out_ev:
//   <ts> <src_ip> "<method> <path[?query]> <proto>" <status> <bytes> "<ua>" sid=<sid>
// Returns true on valid line with all required fields, false otherwise.
bool parse_nginx_log_line(const char *line, uint64_t seq_id, NormalizedEvent *out_ev);

#endif // PARSER_NGINX_H