#include "../src/parser_nginx.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_sqli_line(void) {
    const char *line =
        "2026-11-30T21:19:06+00:00 10.0.0.12 \"GET /search?q=%27+OR+1%3D1-- HTTP/1.1\" "
        "200 1632 \"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)\" "
        "sid=3c575b4a3306e20ee26990bb6e8c25b1\n";

    NormalizedEvent ev;
    assert(parse_nginx_log_line(line, 10, &ev));
    assert(ev.source == SRC_NGINX);
    assert(ev.seq_id == 10);
    assert(ev.ts_epoch == 1796073546);
    assert(strcmp(ev.ts_iso, "2026-11-30T21:19:06Z") == 0);
    assert(strcmp(ev.src_ip, "10.0.0.12") == 0);
    assert(strcmp(ev.method, "GET") == 0);
    assert(strcmp(ev.path, "/search") == 0);
    assert(strcmp(ev.raw_query, "q=%27+OR+1%3D1--") == 0);
    assert(strcmp(ev.decoded_query, "q=' OR 1=1--") == 0);
    assert(ev.was_encoded == true);
    assert(ev.status == 200);
    assert(ev.bytes_sent == 1632);
    assert(ev.rows_returned == -1); // app-only field
    assert(strcmp(ev.user_agent, "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)") == 0);
    assert(strcmp(ev.session_id, "3c575b4a3306e20ee26990bb6e8c25b1") == 0);
    assert(ev.user[0] == '\0');
    assert(ev.sql[0] == '\0');
}

static void test_missing_sid_and_weird_path(void) {
    const char *line =
        "2026-11-30T21:09:31+00:00 172.28.0.1 \"GET /](http://127.0.0.1:8080/) HTTP/1.1\" "
        "404 207 \"-\" sid=-";

    NormalizedEvent ev;
    assert(parse_nginx_log_line(line, 2, &ev));
    assert(strcmp(ev.method, "GET") == 0);
    assert(strcmp(ev.path, "/](http://127.0.0.1:8080/)") == 0);
    assert(ev.raw_query[0] == '\0');
    assert(ev.decoded_query[0] == '\0');
    assert(ev.was_encoded == false);
    assert(ev.status == 404);
    assert(ev.bytes_sent == 207);
    assert(ev.user_agent[0] == '\0'); // "-" normalized to empty
    assert(ev.session_id[0] == '\0'); // "sid=-" normalized to empty
}

static void test_traversal_and_hex_escape(void) {
    const char *line =
        "2026-11-30T21:19:37+00:00 10.0.0.16 "
        "\"GET /download?file=..%2fconfig%2fsecrets.txt&note=\\x22test\\x22 HTTP/1.1\" "
        "200 335 \"curl/8.4.0\" sid=-";

    NormalizedEvent ev;
    assert(parse_nginx_log_line(line, 3, &ev));
    assert(strcmp(ev.path, "/download") == 0);
    assert(strcmp(ev.raw_query, "file=..%2fconfig%2fsecrets.txt&note=\"test\"") == 0);
    assert(strcmp(ev.decoded_query, "file=../config/secrets.txt&note=\"test\"") == 0);
    assert(ev.was_encoded == true);
}

static void test_invalid_lines(void) {
    NormalizedEvent ev;
    assert(!parse_nginx_log_line("", 1, &ev));
    assert(!parse_nginx_log_line("bad-ts 10.0.0.11 \"GET / HTTP/1.1\" 200 10 \"ua\" sid=-", 2, &ev));
    assert(!parse_nginx_log_line("2026-11-30T21:19:06+00:00 10.0.0.11 \"GET / HTTP/1.1\" abc 10 \"ua\" sid=-", 3, &ev));
    assert(!parse_nginx_log_line("2026-11-30T21:19:06+00:00 10.0.0.11 \"GET / HTTP/1.1\" 200 10 \"ua\" bad=123", 4, &ev));
    assert(!parse_nginx_log_line("2026-11-30T21:19:06+00:00 10.0.0.11 \"unterminated 200 10 \"ua\" sid=-", 5, &ev));
}

static void test_real_nginx_log_file(void) {
    FILE *fp = fopen("test_data/nginx_access.log", "r");
    assert(fp != NULL);

    char line[8192];
    uint64_t count = 0;
    while (fgets(line, sizeof(line), fp) != NULL) {
        if (line[0] == '\n' || line[0] == '\r' || line[0] == '\0') {
            continue;
        }
        NormalizedEvent ev;
        if (!parse_nginx_log_line(line, count, &ev)) {
            fprintf(stderr, "Failed to parse nginx line %llu: %s\n",
                    (unsigned long long)(count + 1), line);
            assert(false);
        }
        assert(ev.source == SRC_NGINX);
        assert(ev.ts_epoch > 0);
        count++;
    }
    fclose(fp);

    assert(count > 0);
    printf("Parsed %llu real lines from test_data/nginx_access.log successfully.\n",
           (unsigned long long)count);
}

int main(void) {
    test_sqli_line();
    test_missing_sid_and_weird_path();
    test_traversal_and_hex_escape();
    test_invalid_lines();
    test_real_nginx_log_file();
    printf("All parser_nginx tests passed!\n");
    return 0;
}