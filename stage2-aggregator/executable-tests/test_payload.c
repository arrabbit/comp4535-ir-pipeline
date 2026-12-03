#include "../src/parser_app.h"
#include "../src/parser_nginx.h"
#include "../src/payload.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_normal_traffic_no_false_positives(void) {
    NormalizedEvent ev;

    // Normal search with "Sailor" (must NOT match SQL "OR")
    const char *search_ok =
        "{\"ts\": \"2026-11-30T21:17:25Z\", \"src_ip\": \"10.0.0.11\", "
        "\"method\": \"GET\", \"path\": \"/search\", \"query\": \"q=Sailor+Support\", "
        "\"status\": 200, \"session_id\": null, \"user\": null, \"sql\": \"SELECT ...\", "
        "\"rows_returned\": 3, \"file_served\": null, \"error\": null}";
    assert(parse_app_log_line(search_ok, 1, &ev));
    extract_event_payload(&ev);
    assert(!ev.has_payload);
    assert(ev.payload_hint[0] == '\0');

    // Normal file download inside /app/files/
    const char *dl_ok =
        "{\"ts\": \"2026-11-30T21:17:14Z\", \"src_ip\": \"10.0.0.11\", "
        "\"method\": \"GET\", \"path\": \"/download\", "
        "\"query\": \"file=kitty_feeding_schedule.txt\", \"status\": 200, "
        "\"session_id\": null, \"user\": null, \"sql\": null, \"rows_returned\": null, "
        "\"file_served\": \"/app/files/kitty_feeding_schedule.txt\", \"error\": null}";
    assert(parse_app_log_line(dl_ok, 2, &ev));
    extract_event_payload(&ev);
    assert(!ev.has_payload);

    // Failed login (must NOT trigger SQLi on error="login_failed")
    const char *bad_login =
        "{\"ts\": \"2026-11-30T21:18:13Z\", \"src_ip\": \"10.0.0.11\", "
        "\"method\": \"POST\", \"path\": \"/login\", \"query\": \"\", \"status\": 401, "
        "\"session_id\": null, \"user\": null, \"sql\": \"SELECT ...\", "
        "\"rows_returned\": 0, \"file_served\": null, \"error\": \"login_failed\"}";
    assert(parse_app_log_line(bad_login, 3, &ev));
    extract_event_payload(&ev);
    assert(!ev.has_payload);

    // Normal missing file 404 (no traversal sequence)
    const char *missing_file =
        "{\"ts\": \"2026-11-30T21:18:15Z\", \"src_ip\": \"10.0.0.11\", "
        "\"method\": \"GET\", \"path\": \"/download\", \"query\": \"file=notes.txt\", "
        "\"status\": 404, \"session_id\": null, \"user\": null, \"sql\": null, "
        "\"rows_returned\": null, \"file_served\": null, \"error\": \"file_not_found\"}";
    assert(parse_app_log_line(missing_file, 4, &ev));
    extract_event_payload(&ev);
    assert(!ev.has_payload);
}

static void test_sqli_cases(void) {
    NormalizedEvent ev;

    // 1. Tautology SQLi
    const char *tautology =
        "2026-11-30T21:19:06+00:00 10.0.0.12 \"GET /search?q=%27+OR+1%3D1-- HTTP/1.1\" "
        "200 1632 \"Mozilla/5.0\" sid=abc123";
    assert(parse_nginx_log_line(tautology, 1, &ev));
    extract_event_payload(&ev);
    assert(ev.has_payload);
    assert(strcmp(ev.payload_hint, "sqli") == 0);
    assert(strcmp(ev.extracted_payload, "' OR 1=1--") == 0);

    // 2. UNION SQLi
    const char *union_sqli =
        "2026-11-30T21:19:10+00:00 10.0.0.13 "
        "\"GET /search?q=%27+UNION+SELECT+username,password_md5,email+FROM+users-- HTTP/1.1\" "
        "200 2400 \"Mozilla/5.0\" sid=-";
    assert(parse_nginx_log_line(union_sqli, 2, &ev));
    extract_event_payload(&ev);
    assert(ev.has_payload);
    assert(strcmp(ev.payload_hint, "sqli") == 0);
    assert(strcmp(ev.extracted_payload, "' UNION SELECT username,password_md5,email FROM users--") == 0);

    // 3. Syntax error SQLi (status 200 with SQLite error)
    const char *err_sqli =
        "{\"ts\": \"2026-11-30T21:18:35Z\", \"src_ip\": \"10.0.0.12\", "
        "\"method\": \"GET\", \"path\": \"/search\", \"query\": \"q=x%27\", "
        "\"status\": 200, \"session_id\": null, \"user\": null, \"sql\": \"SELECT ...\", "
        "\"rows_returned\": null, \"file_served\": null, "
        "\"error\": \"unrecognized token: \\\"x'%'\\\"\"}";
    assert(parse_app_log_line(err_sqli, 3, &ev));
    extract_event_payload(&ev);
    assert(ev.has_payload);
    assert(strcmp(ev.payload_hint, "sqli") == 0);
    assert(strcmp(ev.extracted_payload, "x'") == 0);
}

static void test_traversal_cases(void) {
    NormalizedEvent ev;

    // 1. Plain ../config/secrets.txt
    const char *plain =
        "{\"ts\": \"2026-11-30T21:19:37Z\", \"src_ip\": \"10.0.0.15\", "
        "\"method\": \"GET\", \"path\": \"/download\", \"query\": \"file=../config/secrets.txt\", "
        "\"status\": 200, \"session_id\": null, \"user\": null, \"sql\": null, "
        "\"rows_returned\": null, \"file_served\": \"/app/config/secrets.txt\", \"error\": null}";
    assert(parse_app_log_line(plain, 1, &ev));
    extract_event_payload(&ev);
    assert(ev.has_payload);
    assert(strcmp(ev.payload_hint, "traversal") == 0);
    assert(strcmp(ev.extracted_payload, "../config/secrets.txt") == 0);

    // 2. Encoded traversal + /etc/passwd + failed 404 attempt
    const char *encoded_404 =
        "{\"ts\": \"2026-11-30T21:19:40Z\", \"src_ip\": \"10.0.0.16\", "
        "\"method\": \"GET\", \"path\": \"/download\", "
        "\"query\": \"file=%2e%2e%2f%2e%2e%2fetc%2fpasswd\", \"status\": 404, "
        "\"session_id\": null, \"user\": null, \"sql\": null, "
        "\"rows_returned\": null, \"file_served\": null, \"error\": \"file_not_found\"}";
    assert(parse_app_log_line(encoded_404, 2, &ev));
    extract_event_payload(&ev);
    assert(ev.has_payload);
    assert(strcmp(ev.payload_hint, "traversal") == 0);
    assert(strcmp(ev.extracted_payload, "../../etc/passwd") == 0);

    // 3. Double-encoded traversal
    const char *double_enc =
        "2026-11-30T21:19:42+00:00 10.0.0.16 "
        "\"GET /download?file=%252e%252e%252fconfig%252fsecrets.txt HTTP/1.1\" "
        "404 200 \"curl/8.4.0\" sid=-";
    assert(parse_nginx_log_line(double_enc, 3, &ev));
    extract_event_payload(&ev);
    assert(ev.has_payload);
    assert(strcmp(ev.payload_hint, "traversal") == 0);
}

static void test_sid_in_url(void) {
    NormalizedEvent ev;
    const char *line =
        "2026-11-30T21:20:00+00:00 10.0.0.18 "
        "\"GET /profile?sid=3c575b4a3306e20ee26990bb6e8c25b1 HTTP/1.1\" "
        "200 613 \"Mozilla/5.0\" sid=-";
    assert(parse_nginx_log_line(line, 1, &ev));
    extract_event_payload(&ev);
    assert(ev.has_payload);
    assert(strcmp(ev.payload_hint, "sid_in_url") == 0);
    assert(strcmp(ev.extracted_payload, "sid=3c575b4a3306e20ee26990bb6e8c25b1") == 0);
}

static void scan_real_dataset(const char *path, bool is_app) {
    FILE *fp = fopen(path, "r");
    assert(fp != NULL);

    char line[8192];
    int total = 0, sqli = 0, trav = 0, sid = 0;

    while (fgets(line, sizeof(line), fp) != NULL) {
        if (line[0] == '\n' || line[0] == '\r' || line[0] == '\0') {
            continue;
        }
        NormalizedEvent ev;
        bool ok = is_app ? parse_app_log_line(line, (uint64_t)total, &ev)
                         : parse_nginx_log_line(line, (uint64_t)total, &ev);
        assert(ok);
        extract_event_payload(&ev);
        total++;

        if (ev.has_payload) {
            if (strcmp(ev.payload_hint, "sqli") == 0) sqli++;
            else if (strcmp(ev.payload_hint, "traversal") == 0) trav++;
            else if (strcmp(ev.payload_hint, "sid_in_url") == 0) sid++;
        }
    }
    fclose(fp);

    printf("%s: total=%d | sqli=%d, traversal=%d, sid_in_url=%d\n",
           path, total, sqli, trav, sid);
    assert(total > 0);
}

int main(void) {
    test_normal_traffic_no_false_positives();
    test_sqli_cases();
    test_traversal_cases();
    test_sid_in_url();
    scan_real_dataset("test_data/app.log", true);
    scan_real_dataset("test_data/nginx_access.log", false);
    printf("All payload tests passed!\n");
    return 0;
}