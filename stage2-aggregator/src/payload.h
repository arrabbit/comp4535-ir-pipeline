#ifndef PAYLOAD_H
#define PAYLOAD_H

#include "event.h"

// Inspects a parsed NormalizedEvent and populates:
//   - ev->has_payload
//   - ev->payload_hint ("traversal", "sqli", "sid_in_url", or "")
//   - ev->extracted_payload
void extract_event_payload(NormalizedEvent *ev);

#endif // PAYLOAD_H