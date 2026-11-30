#ifndef EVENT_H
#define EVENT_H

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#define MAX_TS_LEN      32
#define MAX_IP_LEN      64
#define MAX_METHOD_LEN  16
#define MAX_PATH_LEN    512
#define MAX_QUERY_LEN   1024
#define MAX_SID_LEN     128
#define MAX_USER_LEN    64
#define MAX_SQL_LEN     2048
#define MAX_FILE_LEN    512
#define MAX_ERR_LEN     512
#define MAX_UA_LEN      512
#define MAX_HINT_LEN    32
#define MAX_PAYLOAD_LEN 1024

typedef enum {
    SRC_NGINX = 0, // ordered before SRC_APP on identical timestamps
    SRC_APP   = 1
} LogSource;

typedef struct {
    LogSource source;
    uint64_t  seq_id;                  // original line index for stable tie-breaking

    // Normalized UTC timestamp
    int64_t   ts_epoch;
    char      ts_iso[MAX_TS_LEN];      // canonical "YYYY-MM-DDTHH:MM:SSZ"

    // Shared HTTP fields
    char      src_ip[MAX_IP_LEN];
    char      method[MAX_METHOD_LEN];
    char      path[MAX_PATH_LEN];
    char      raw_query[MAX_QUERY_LEN];
    char      decoded_query[MAX_QUERY_LEN];
    int       status;
    char      session_id[MAX_SID_LEN];

    // App-specific fields (empty / -1 for nginx events)
    char      user[MAX_USER_LEN];
    char      sql[MAX_SQL_LEN];
    int       rows_returned;           // -1 means JSON null
    char      file_served[MAX_FILE_LEN];
    char      error[MAX_ERR_LEN];

    // Nginx-specific fields (empty / -1 for app events)
    int       bytes_sent;              // -1 means JSON null
    char      user_agent[MAX_UA_LEN];

    // Stage 2 payload metadata (for Stage 3)
    bool      was_encoded;
    bool      has_payload;
    char      payload_hint[MAX_HINT_LEN];
    char      extracted_payload[MAX_PAYLOAD_LEN];
} NormalizedEvent;

static inline void event_init(NormalizedEvent *ev, LogSource source, uint64_t seq_id) {
    memset(ev, 0, sizeof(*ev));
    ev->source = source;
    ev->seq_id = seq_id;
    ev->rows_returned = -1;
    ev->bytes_sent = -1;
}

#endif // EVENT_H