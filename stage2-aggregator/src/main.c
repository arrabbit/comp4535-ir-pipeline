#include "aggregator.h"
#include "emitter.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_INPUT_FILES 32

typedef struct {
    const char *path;
    LogSource   source;
} InputSpec;

static void print_usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s [--app <app.log>] [--nginx <nginx_access.log>] [--out <output.jsonl>]\n"
            "\n"
            "Options:\n"
            "  --app <path>    Input JSONL application log (repeatable)\n"
            "  --nginx <path>  Input nginx access log (repeatable)\n"
            "  --out <path>    Output JSONL path (defaults to stdout; use '-' for stdout)\n"
            "  -h, --help      Show this help message\n",
            prog);
}

int main(int argc, char *argv[]) {
    InputSpec inputs[MAX_INPUT_FILES];
    size_t input_count = 0;
    const char *out_path = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return EXIT_SUCCESS;
        } else if (strcmp(argv[i], "--app") == 0 && i + 1 < argc) {
            if (input_count >= MAX_INPUT_FILES) {
                fprintf(stderr, "Error: too many input files (max %d)\n", MAX_INPUT_FILES);
                return EXIT_FAILURE;
            }
            inputs[input_count++] = (InputSpec){argv[++i], SRC_APP};
        } else if (strcmp(argv[i], "--nginx") == 0 && i + 1 < argc) {
            if (input_count >= MAX_INPUT_FILES) {
                fprintf(stderr, "Error: too many input files (max %d)\n", MAX_INPUT_FILES);
                return EXIT_FAILURE;
            }
            inputs[input_count++] = (InputSpec){argv[++i], SRC_NGINX};
        } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            out_path = argv[++i];
        } else {
            fprintf(stderr, "Error: unknown or incomplete argument '%s'\n", argv[i]);
            print_usage(argv[0]);
            return EXIT_FAILURE;
        }
    }

    if (input_count == 0) {
        fprintf(stderr, "Error: provide at least one --app or --nginx log file.\n");
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }

    EventList events;
    event_list_init(&events);

    size_t total_skipped = 0;
    for (size_t i = 0; i < input_count; i++) {
        size_t loaded = 0, skipped = 0;
        if (!load_log_file(&events, inputs[i].path, inputs[i].source, &loaded, &skipped)) {
            fprintf(stderr, "Error: failed to read '%s'\n", inputs[i].path);
            event_list_free(&events);
            return EXIT_FAILURE;
        }
        total_skipped += skipped;
        fprintf(stderr, "Loaded %zu events from %s (skipped %zu malformed lines)\n",
                loaded, inputs[i].path, skipped);
    }

    event_list_sort(&events);

    if (!emit_events_jsonl(&events, out_path)) {
        fprintf(stderr, "Error: failed to write output to '%s'\n",
                out_path ? out_path : "stdout");
        event_list_free(&events);
        return EXIT_FAILURE;
    }

    size_t sqli_count = 0, trav_count = 0, sid_count = 0;
    for (size_t i = 0; i < events.count; i++) {
        if (!events.items[i].has_payload) continue;
        if (strcmp(events.items[i].payload_hint, "sqli") == 0) sqli_count++;
        else if (strcmp(events.items[i].payload_hint, "traversal") == 0) trav_count++;
        else if (strcmp(events.items[i].payload_hint, "sid_in_url") == 0) sid_count++;
    }

    fprintf(stderr,
            "Wrote %zu normalized events to %s (skipped=%zu | payloads: sqli=%zu, traversal=%zu, sid_in_url=%zu)\n",
            events.count,
            (out_path && strcmp(out_path, "-") != 0) ? out_path : "stdout",
            total_skipped, sqli_count, trav_count, sid_count);

    event_list_free(&events);
    return EXIT_SUCCESS;
}