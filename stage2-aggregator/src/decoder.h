#ifndef DECODER_H
#define DECODER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Parses "YYYY-MM-DDTHH:MM:SSZ" or "YYYY-MM-DDTHH:MM:SS+00:00" into Unix epoch
// seconds and canonical "YYYY-MM-DDTHH:MM:SSZ" string.
// Returns true on valid UTC timestamp, false otherwise.
bool parse_utc_timestamp(const char *raw, int64_t *out_epoch,
                         char *out_iso, size_t iso_cap);

// Decodes '+' -> ' ' and '%XX' -> ASCII byte into dst (always NUL-terminated).
// Malformed '%' sequences and '%00' are preserved literally.
// Sets *was_encoded to true if any '+' or valid '%XX' was decoded.
// Returns true if the entire decoded string fit in dst_cap, false if truncated or invalid args.
bool url_decode(const char *src, char *dst, size_t dst_cap, bool *was_encoded);

#endif // DECODER_H