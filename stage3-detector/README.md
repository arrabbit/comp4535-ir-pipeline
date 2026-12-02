# stage3-detector

Stage 3 reads Stage 2's events and labels every event `normal` or `suspicious`. Rules go first (SQL injection, path traversal, session hijacking). A local LLM is asked only about events with no rule hit that carry user input, and it can never overrule a rule hit.

## Requirements

Python 3.10+, `pip install -r stage3-detector/requirements.txt` (`requests`), and [Ollama](https://ollama.com) with the model pulled: `ollama pull llama3.1:8b`.

## Run

From the repo root:

```
python stage3-detector/detect.py
```

This uses hybrid mode with `llama3.1:8b`, reads `data/events.jsonl` and writes `data/detections.jsonl`.

## Input

`data/events.jsonl` from Stage 2. One JSON object per line, two lines per request (`source` = `nginx` and `app`), with fields such as `event_id`, `ts_epoch`, `src_ip`, `method`, `path`, `raw_query`, `decoded_query`, `status`, `session_id`, `user`, `sql`, `rows_returned`, `file_served`, `error`, `user_agent`.

Note: Paul's Stage 2 aggregator isn't finished yet, so the current `data/events.jsonl` comes from a stand-in that builds the same format from Anna's capture. The input handling may need adjusting once Paul's aggregator is done.

## Output

`data/detections.jsonl`. Every input line, unchanged, plus:

| field | value |
|---|---|
| `request_id` | same on the nginx and app lines of one request; merge on it to count requests (a request is suspicious if either line is) |
| `rule_hits` | names of the rules that matched (`[]` if none) |
| `llm_label`, `llm_attack_type`, `llm_reason` | the model's verdict, or `null` if it wasn't asked |
| `final_label` | `normal` or `suspicious` |
| `final_attack_type` | `sqli`, `traversal`, `session`, `other`, or `null` when normal |
| `final_reason` | one line: the rule descriptions or `LLM (<model>): <reason>`; `null` when normal |
| `latency_ms` | time to decide this event |
| `detector` | e.g. `hybrid:llama3.1:8b` |
| `llm_model`, `llm_error`, `llm_prompt_tokens`, `llm_output_tokens` | model used, error text if the call failed (the event is then marked suspicious), token counts |
