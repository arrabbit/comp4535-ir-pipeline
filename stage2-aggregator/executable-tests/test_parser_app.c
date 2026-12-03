#include "../src/parser_app.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_sqli_error_and_escaped_quotes(void) {
    const char *line =
        "{\"ts\": \"2026-11-30T21:18:35Z\", \"src_ip\": \"172.28.0.1\", "
        "\"method\": \"GET\", \"path\": \"/search\", \"query\": \"q=x%27\", "
        "\"status\": 200, \"session_id\": \"3c575b4a3306e20ee26990bb6e8c25b1\", "
        "\"user\": \"s.moon\", \"sql\": \"SELECT full_name, username, email FROM users "
        "WHERE full_name LIKE '%x'%' OR username LIKE '%x'%'\", "
        "\"rows_returned\": null, \"file_served\": null, "
        "\"error\": \"unrecognized token: \\\"x'%'\\\"\"}";

    NormalizedEvent ev;
    assert(parse_app_log_line(line, 21, &ev));
    assert(ev.source == SRC_APP);
    assert(ev.seq_id == 21);
    assert(ev.ts_epoch == 1796073515);
    assert(strcmp(ev.ts_iso, "2026-11-30T21:18:35Z") == 0);
    assert(strcmp(ev.src_ip, "172.28.0.1") == 0);
    assert(strcmp(ev.method, "GET") == 0);
    assert(strcmp(ev.path, "/search") == 0);
    assert(strcmp(ev.raw_query, "q=x%27") == 0);
    assert(strcmp(ev.decoded_query, "q=x'") == 0);
    assert(ev.was_encoded == true);
    assert(ev.status == 200);
    assert(strcmp(ev.session_id, "3c575b4a3306e20ee26990bb6e8c25b1") == 0);
    assert(strcmp(ev.user, "s.moon") == 0);
    assert(ev.rows_returned == -1); // JSON null -> -1
    assert(ev.bytes_sent == -1);    // nginx-only -> -1
    assert(ev.file_served[0] == '\0');
    assert(strcmp(ev.error, "unrecognized token: \"x'%'\"") == 0);
}

static void test_login_zero_vs_null_rows(void) {
    // Successful POST /login: session_id is null, user is populated, rows_returned is 1
    const char *ok_login =
        "{\"ts\": \"2026-11-30T21:17:55Z\", \"src_ip\": \"172.28.0.1\", "
        "\"method\": \"POST\", \"path\": \"/login\", \"query\": \"\", \"status\": 302, "
        "\"session_id\": null, \"user\": \"s.moon\", "
        "\"sql\": \"SELECT username FROM users WHERE username = ? AND password_md5 = ?\", "
        "\"rows_returned\": 1, \"file_served\": null, \"error\": null}";

    NormalizedEvent ev;
    assert(parse_app_log_line(ok_login, 1, &ev));
    assert(ev.status == 302);
    assert(ev.session_id[0] == '\0');
    assert(strcmp(ev.user, "s.moon") == 0);
    assert(ev.rows_returned == 1);
    assert(ev.error[0] == '\0');

    // Failed POST /login: rows_returned is 0 (must NOT become -1)
    const char *bad_login =
        "{\"ts\": \"2026-11-30T21:18:13Z\", \"src_ip\": \"172.28.0.1\", "
        "\"method\": \"POST\", \"path\": \"/login\", \"query\": \"\", \"status\": 401, "
        "\"session_id\": \"3c575b4a3306e20ee26990bb6e8c25b1\", \"user\": \"s.moon\", "
        "\"sql\": \"SELECT username FROM users WHERE username = ? AND password_md5 = ?\", "
        "\"rows_returned\": 0, \"file_served\": null, \"error\": \"login_failed\"}";

    assert(parse_app_log_line(bad_login, 2, &ev));
    assert(ev.status == 401);
    assert(ev.rows_returned == 0);
    assert(strcmp(ev.error, "login_failed") == 0);
}

static void test_sqli_bypass_and_traversal(void) {
    const char *sqli =
        "{\"ts\": \"2026-11-30T21:19:06Z\", \"src_ip\": \"172.28.0.1\", "
        "\"method\": \"GET\", \"path\": \"/search\", \"query\": \"q=%27+OR+1%3D1--\", "
        "\"status\": 200, \"session_id\": \"3c575b4a3306e20ee26990bb6e8c25b1\", "
        "\"user\": \"s.moon\", \"sql\": \"SELECT ...\", \"rows_returned\": 20, "
        "\"file_served\": null, \"error\": null}";

    NormalizedEvent ev;
    assert(parse_app_log_line(sqli, 3, &ev));
    assert(strcmp(ev.decoded_query, "q=' OR 1=1--") == 0);
    assert(ev.was_encoded == true);
    assert(ev.rows_returned == 20);

    const char *traversal =
        "{\"ts\": \"2026-11-30T21:19:37Z\", \"src_ip\": \"172.28.0.1\", "
        "\"method\": \"GET\", \"path\": \"/download\", \"query\": \"file=../config/secrets.txt\", "
        "\"status\": 200, \"session_id\": \"3c575b4a3306e20ee26990bb6e8c25b1\", "
        "\"user\": \"s.moon\", \"sql\": null, \"rows_returned\": null, "
        "\"file_served\": \"/app/config/secrets.txt\", \"error\": null}";

    assert(parse_app_log_line(traversal, 4, &ev));
    assert(strcmp(ev.decoded_query, "file=../config/secrets.txt") == 0);
    assert(ev.was_encoded == false);
    assert(strcmp(ev.file_served, "/app/config/secrets.txt") == 0);
}

static void test_extra_keys_and_invalid_lines(void) {
    const char *with_extra =
        "{\"ts\": \"2026-11-30T21:15:05Z\", \"src_ip\": \"172.28.0.1\", "
        "\"method\": \"GET\", \"path\": \"/\", \"status\": 200, "
        "\"extra_obj\": {\"a\": [1, true, null]}}";

    NormalizedEvent ev;
    assert(parse_app_log_line(with_extra, 5, &ev));
    assert(strcmp(ev.path, "/") == 0);

    // Malformed / incomplete lines must return false
    assert(!parse_app_log_line("", 6, &ev));
    assert(!parse_app_log_line("{}", 7, &ev));
    assert(!parse_app_log_line("{\"ts\": \"bad\", \"src_ip\": \"1.2.3.4\", \"method\": \"GET\", \"path\": \"/\", \"status\": 200}", 8, &ev));
    assert(!parse_app_log_line("{\"ts\": \"2026-11-30T21:15:05Z\", \"method\": \"GET\"}", 9, &ev));
    assert(!parse_app_log_line("not json at all", 10, &ev));
}

static void test_real_app_log_file(void) {
    FILE *fp = fopen("test_data/app.log", "r");
    assert(fp != NULL);

    char line[8192];
    uint64_t count = 0;
    while (fgets(line, sizeof(line), fp) != NULL) {
        // Skip blank lines if any
        if (line[0] == '\n' || line[0] == '\r' || line[0] == '\0') {
            continue;
        }
        NormalizedEvent ev;
        assert(parse_app_log_line(line, count, &ev));
        assert(ev.source == SRC_APP);
        assert(ev.ts_epoch > 0);
        count++;
    }
    fclose(fp);

    assert(count > 0);
    printf("Parsed %llu real lines from test_data/app.log successfully.\n",
           (unsigned long long)count);
}

int main(void) {
    test_sqli_error_and_escaped_quotes();
    test_login_zero_vs_null_rows();
    test_sqli_bypass_and_traversal();
    test_extra_keys_and_invalid_lines();
    test_real_app_log_file();
    printf("All parser_app tests passed!\n");
    return 0;
}