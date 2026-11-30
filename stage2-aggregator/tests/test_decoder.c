#include "../src/decoder.h"
#include "../src/event.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_timestamps(void) {
    int64_t ep_app = 0, ep_nginx = 0;
    char iso_app[MAX_TS_LEN] = {0};
    char iso_nginx[MAX_TS_LEN] = {0};

    // Real timestamps from app.log (Z) and nginx_access.log (+00:00)
    assert(parse_utc_timestamp("2026-11-30T21:19:06Z", &ep_app, iso_app, sizeof(iso_app)));
    assert(parse_utc_timestamp("2026-11-30T21:19:06+00:00", &ep_nginx, iso_nginx, sizeof(iso_nginx)));

    assert(ep_app == 1796073546);
    assert(ep_app == ep_nginx);
    assert(strcmp(iso_app, "2026-11-30T21:19:06Z") == 0);
    assert(strcmp(iso_nginx, "2026-11-30T21:19:06Z") == 0);

    // Invalid dates & bad suffixes
    int64_t bad = 0;
    assert(!parse_utc_timestamp("2026-02-29T00:00:00Z", &bad, NULL, 0));      // 2026 not leap year
    assert(parse_utc_timestamp("2024-02-29T23:59:59Z", &bad, NULL, 0));       // 2024 is leap year
    assert(!parse_utc_timestamp("2026-11-30T21:19:06-07:00", &bad, NULL, 0)); // non-UTC rejected
    assert(!parse_utc_timestamp("not-a-timestamp", &bad, NULL, 0));
}

static void test_url_decode(void) {
    char buf[MAX_QUERY_LEN];
    bool encoded = false;

    // Real SQLi query from app.log
    assert(url_decode("q=%27+OR+1%3D1--", buf, sizeof(buf), &encoded));
    assert(strcmp(buf, "q=' OR 1=1--") == 0);
    assert(encoded == true);

    // Real syntax-error SQLi query
    assert(url_decode("q=x%27", buf, sizeof(buf), &encoded));
    assert(strcmp(buf, "q=x'") == 0);
    assert(encoded == true);

    // Plain directory traversal (unencoded)
    assert(url_decode("file=../config/secrets.txt", buf, sizeof(buf), &encoded));
    assert(strcmp(buf, "file=../config/secrets.txt") == 0);
    assert(encoded == false);

    // Encoded traversal (%2e%2e%2f)
    assert(url_decode("file=%2e%2e%2fconfig%2fsecrets.txt", buf, sizeof(buf), &encoded));
    assert(strcmp(buf, "file=../config/secrets.txt") == 0);
    assert(encoded == true);

    // Edge cases: malformed trailing '%', invalid hex, and '%00' null byte injection
    assert(url_decode("q=abc%2", buf, sizeof(buf), &encoded));
    assert(strcmp(buf, "q=abc%2") == 0);
    assert(encoded == false);

    assert(url_decode("q=abc%ZZdef", buf, sizeof(buf), &encoded));
    assert(strcmp(buf, "q=abc%ZZdef") == 0);
    assert(encoded == false);

    assert(url_decode("file=../../etc/passwd%00.txt", buf, sizeof(buf), &encoded));
    assert(strcmp(buf, "file=../../etc/passwd%00.txt") == 0);

    // Buffer truncation guard
    char tiny[5];
    assert(!url_decode("q=Usagi", tiny, sizeof(tiny), &encoded));
    assert(strcmp(tiny, "q=Us") == 0);
}

static void test_event_init(void) {
    NormalizedEvent ev;
    event_init(&ev, SRC_APP, 42);
    assert(ev.source == SRC_APP);
    assert(ev.seq_id == 42);
    assert(ev.rows_returned == -1);
    assert(ev.bytes_sent == -1);
    assert(ev.ts_epoch == 0);
    assert(ev.path[0] == '\0');
}

int main(void) {
    test_timestamps();
    test_url_decode();
    test_event_init();
    printf("All decoder tests passed!\n");
    return 0;
}