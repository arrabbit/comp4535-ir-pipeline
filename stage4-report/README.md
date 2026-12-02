# Stage 4
Python 3 standard library only. From repository root:

    python stage4-report/stage4.py --detections data/detections.jsonl --truth data/ground_truth.csv

Run separately for each detector configuration, using a different --out directory. Sample input is data/detections_sample.jsonl; sample outputs are in data/stage4_sample_output. Sample is not the labelled capture and accuracy is deliberately withheld. Session metrics require all labelled windows to have coverage. Request findings group by request_id. Exposure is conservative and requires human verification against ground truth; no automatic confirmed claims. Latency is per event, not wall-clock runtime or RAM. Claim precision/recall and timeline verification require manual review. Pipeline integration awaits stages 2 and 3.
