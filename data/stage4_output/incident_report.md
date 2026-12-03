# Incident report

Requests reviewed: 63. Suspicious requests: 15.

Rule matches support suspicion, not proof of successful compromise. LLM-only findings require review. No confirmed exposure is asserted automatically.

## Rule-supported findings

### Request "34a6c2e9ad5f"
- Time: "2026-12-02T16:42:15Z"; source: "10.0.0.12"; path: "/search". Evidence: 26.
- Suspected type: "sqli"; detector reason (unverified): "SQLI_QUOTE_PROBE: Parameter ending in an unmatched quote (classic first probe, e.g. x'); SQLI_DB_ERROR: Database error - the input broke the SQL query". Evidence: 26.
- Suspected type: "sqli"; detector reason (unverified): "SQLI_QUOTE_PROBE: Parameter ending in an unmatched quote (classic first probe, e.g. x')". Evidence: 25.
- Exposure: not observed in available response fields. Evidence: 26, 25.

### Request "12e8a09e9b15"
- Time: "2026-12-02T16:42:43Z"; source: "10.0.0.12"; path: "/search". Evidence: 28.
- Suspected type: "sqli"; detector reason (unverified): "SQLI_QUOTE_PROBE: Parameter ending in an unmatched quote (classic first probe, e.g. x')". Evidence: 28.
- Suspected type: "sqli"; detector reason (unverified): "SQLI_QUOTE_PROBE: Parameter ending in an unmatched quote (classic first probe, e.g. x')". Evidence: 27.
- Exposure: not observed in available response fields. Evidence: 28, 27.

### Request "dd6db495f141"
- Time: "2026-12-02T16:42:54Z"; source: "10.0.0.12"; path: "/search". Evidence: 30.
- Suspected type: "sqli"; detector reason (unverified): "SQLI_TAUTOLOGY: Always-true condition such as ' OR 1=1; SQLI_BLIND: Boolean/time-based blind probing or ORDER BY column counting". Evidence: 30.
- Suspected type: "sqli"; detector reason (unverified): "SQLI_TAUTOLOGY: Always-true condition such as ' OR 1=1; SQLI_BLIND: Boolean/time-based blind probing or ORDER BY column counting". Evidence: 29.
- Exposure: possible; review returned data and authorization. Evidence: 30.
  - Logged response fields: {"rows_returned": 20, "file_served": null, "user": null}. Evidence: 30.

### Request "a428b8e2a413"
- Time: "2026-12-02T16:51:14Z"; source: "10.0.0.13"; path: "/search". Evidence: 32.
- Suspected type: "sqli"; detector reason (unverified): "SQLI_TAUTOLOGY: Always-true condition such as ' OR 1=1; SQLI_BLIND: Boolean/time-based blind probing or ORDER BY column counting". Evidence: 32.
- Suspected type: "sqli"; detector reason (unverified): "SQLI_TAUTOLOGY: Always-true condition such as ' OR 1=1; SQLI_BLIND: Boolean/time-based blind probing or ORDER BY column counting". Evidence: 31.
- Exposure: possible; review returned data and authorization. Evidence: 32.
  - Logged response fields: {"rows_returned": 20, "file_served": null, "user": null}. Evidence: 32.

### Request "ba8f1005b8e6"
- Time: "2026-12-02T16:52:27Z"; source: "10.0.0.13"; path: "/search". Evidence: 40.
- Suspected type: "sqli"; detector reason (unverified): "SQLI_UNION: UNION SELECT used to pull extra rows". Evidence: 40.
- Suspected type: "sqli"; detector reason (unverified): "SQLI_UNION: UNION SELECT used to pull extra rows". Evidence: 39.
- Exposure: possible; review returned data and authorization. Evidence: 40.
  - Logged response fields: {"rows_returned": 40, "file_served": null, "user": null}. Evidence: 40.

### Request "d66ea5567761"
- Time: "2026-12-02T17:05:38Z"; source: "10.0.0.15"; path: "/download". Evidence: 60.
- Suspected type: "traversal"; detector reason (unverified): "TRAVERSAL_DOTDOT: ../ sequences climbing out of the documents folder; TRAVERSAL_SENSITIVE_FILE: Request names a system, config, source or database file; TRAVERSAL_FILE_OUTSIDE: A file outside the documents folder was actually served". Evidence: 60.
- Suspected type: "traversal"; detector reason (unverified): "TRAVERSAL_DOTDOT: ../ sequences climbing out of the documents folder; TRAVERSAL_SENSITIVE_FILE: Request names a system, config, source or database file". Evidence: 59.
- Exposure: possible; review returned data and authorization. Evidence: 60.
  - Logged response fields: {"rows_returned": null, "file_served": "/app/config/secrets.txt", "user": null}. Evidence: 60.

### Request "196178385881"
- Time: "2026-12-02T17:12:18Z"; source: "10.0.0.16"; path: "/download". Evidence: 66.
- Suspected type: "traversal"; detector reason (unverified): "TRAVERSAL_DOTDOT: ../ sequences climbing out of the documents folder; TRAVERSAL_SENSITIVE_FILE: Request names a system, config, source or database file". Evidence: 66.
- Suspected type: "traversal"; detector reason (unverified): "TRAVERSAL_DOTDOT: ../ sequences climbing out of the documents folder; TRAVERSAL_SENSITIVE_FILE: Request names a system, config, source or database file". Evidence: 65.
- Exposure: not observed in available response fields. Evidence: 66, 65.

### Request "35ff579b309f"
- Time: "2026-12-02T17:12:37Z"; source: "10.0.0.16"; path: "/download". Evidence: 68.
- Suspected type: "traversal"; detector reason (unverified): "TRAVERSAL_DOTDOT: ../ sequences climbing out of the documents folder; TRAVERSAL_SENSITIVE_FILE: Request names a system, config, source or database file". Evidence: 68.
- Suspected type: "traversal"; detector reason (unverified): "TRAVERSAL_DOTDOT: ../ sequences climbing out of the documents folder; TRAVERSAL_SENSITIVE_FILE: Request names a system, config, source or database file". Evidence: 67.
- Exposure: not observed in available response fields. Evidence: 68, 67.

### Request "b1d6cb7b8c97"
- Time: "2026-12-02T17:12:51Z"; source: "10.0.0.16"; path: "/download". Evidence: 70.
- Suspected type: "traversal"; detector reason (unverified): "TRAVERSAL_SENSITIVE_FILE: Request names a system, config, source or database file; TRAVERSAL_ABSOLUTE_PATH: File parameter given an absolute path; TRAVERSAL_FILE_OUTSIDE: A file outside the documents folder was actually served". Evidence: 70.
- Suspected type: "traversal"; detector reason (unverified): "TRAVERSAL_SENSITIVE_FILE: Request names a system, config, source or database file; TRAVERSAL_ABSOLUTE_PATH: File parameter given an absolute path". Evidence: 69.
- Exposure: possible; review returned data and authorization. Evidence: 70.
  - Logged response fields: {"rows_returned": null, "file_served": "/etc/passwd", "user": null}. Evidence: 70.

### Request "866e5604c056"
- Time: "2026-12-02T17:18:04Z"; source: "10.0.0.16"; path: "/download". Evidence: 72.
- Suspected type: "traversal"; detector reason (unverified): "TRAVERSAL_DOTDOT: ../ sequences climbing out of the documents folder; TRAVERSAL_SENSITIVE_FILE: Request names a system, config, source or database file; TRAVERSAL_FILE_OUTSIDE: A file outside the documents folder was actually served". Evidence: 72.
- Suspected type: "traversal"; detector reason (unverified): "TRAVERSAL_DOTDOT: ../ sequences climbing out of the documents folder; TRAVERSAL_SENSITIVE_FILE: Request names a system, config, source or database file". Evidence: 71.
- Exposure: possible; review returned data and authorization. Evidence: 72.
  - Logged response fields: {"rows_returned": null, "file_served": "/app/config/secrets.txt", "user": null}. Evidence: 72.

### Request "1a9cb523a04a"
- Time: "2026-12-02T17:28:17Z"; source: "10.0.0.18"; path: "/profile". Evidence: 92.
- Suspected type: "session"; detector reason (unverified): "SESSION_ID_IN_URL: Session ID passed in the URL (the app never does this itself); SESSION_USER_IP_MISMATCH: Requests act as a user from an IP that never logged in as that user". Evidence: 92.
- Suspected type: "session"; detector reason (unverified): "SESSION_ID_IN_URL: Session ID passed in the URL (the app never does this itself)". Evidence: 91.
- Exposure: possible; review returned data and authorization. Evidence: 92.
  - Logged response fields: {"rows_returned": 1, "file_served": null, "user": "s.mars"}. Evidence: 92.

### Request "f16564a58f8f"
- Time: "2026-12-02T17:28:24Z"; source: "10.0.0.18"; path: "/profile". Evidence: 94.
- Suspected type: "session"; detector reason (unverified): "SESSION_ID_IN_URL: Session ID passed in the URL (the app never does this itself); SESSION_USER_IP_MISMATCH: Requests act as a user from an IP that never logged in as that user". Evidence: 94.
- Suspected type: "session"; detector reason (unverified): "SESSION_ID_IN_URL: Session ID passed in the URL (the app never does this itself)". Evidence: 93.
- Exposure: possible; review returned data and authorization. Evidence: 94.
  - Logged response fields: {"rows_returned": 1, "file_served": null, "user": "s.mars"}. Evidence: 94.

### Request "26509fc55031"
- Time: "2026-12-02T17:29:19Z"; source: "10.0.0.18"; path: "/profile". Evidence: 100.
- Suspected type: "session"; detector reason (unverified): "SESSION_ID_IN_URL: Session ID passed in the URL (the app never does this itself); SESSION_USER_IP_MISMATCH: Requests act as a user from an IP that never logged in as that user". Evidence: 100.
- Suspected type: "session"; detector reason (unverified): "SESSION_ID_IN_URL: Session ID passed in the URL (the app never does this itself)". Evidence: 99.
- Exposure: possible; review returned data and authorization. Evidence: 100.
  - Logged response fields: {"rows_returned": 1, "file_served": null, "user": "s.mars"}. Evidence: 100.

### Request "f0a165c52847"
- Time: "2026-12-02T17:34:59Z"; source: "10.0.0.19"; path: "/profile". Evidence: 108.
- Suspected type: "session"; detector reason (unverified): "SESSION_ID_IN_URL: Session ID passed in the URL (the app never does this itself); SESSION_USER_IP_MISMATCH: Requests act as a user from an IP that never logged in as that user". Evidence: 108.
- Suspected type: "session"; detector reason (unverified): "SESSION_ID_IN_URL: Session ID passed in the URL (the app never does this itself)". Evidence: 107.
- Exposure: possible; review returned data and authorization. Evidence: 108.
  - Logged response fields: {"rows_returned": 1, "file_served": null, "user": "s.moon"}. Evidence: 108.

## Needs review (LLM-only)

### Request "88309eb15024"
- Time: "2026-12-02T16:59:49Z"; source: "10.0.0.14"; path: "/search". Evidence: 48.
- Suspected type: "sqli"; detector reason (unverified): "LLM (llama3.1:8b): The query contains a parameter passed safely, but the input is a keyword.". Evidence: 48.
- Suspected type: "sqli"; detector reason (unverified): "LLM (llama3.1:8b): Unusual query parameter". Evidence: 47.
- Exposure: possible; review returned data and authorization. Evidence: 48.
  - Logged response fields: {"rows_returned": 1, "file_served": null, "user": null}. Evidence: 48.
