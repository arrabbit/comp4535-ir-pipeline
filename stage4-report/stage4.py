import argparse,csv,json,statistics,math
from pathlib import Path
from datetime import datetime
from collections import defaultdict,Counter

def timestamp(s):
    d=datetime.fromisoformat(s.replace('Z','+00:00'))
    if d.utcoffset() is None: raise ValueError('Timestamp must include timezone')
    return d

def safe(v):
    return json.dumps(v,ensure_ascii=True).replace('|','\\|').replace('<','\\u003c').replace('>','\\u003e').replace('`','\\u0060')

def groups(events):
    g=defaultdict(list)
    for e in events: g[e.get('request_id') or ('event',e['event_id'])].append(e)
    return sorted(g.values(),key=lambda r:min(timestamp(e['ts']) for e in r))

def suspicious(e): return e.get('final_label')=='suspicious'
def ids(es): return ', '.join(safe(e['event_id']) for e in es)
def report(requests):
    out=['# Incident report','',f'Requests reviewed: {len(requests)}. Suspicious requests: {sum(any(map(suspicious,r)) for r in requests)}.','', 'Rule matches support suspicion, not proof of successful compromise. LLM-only findings require review. No confirmed exposure is asserted automatically.','']
    for rule in (True,False):
        out += ['## '+('Rule-supported findings' if rule else 'Needs review (LLM-only)'), '']
        for r in requests:
            hits=[e for e in r if suspicious(e)]
            if not hits or any(e.get('rule_hits') for e in hits)!=rule: continue
            e=hits[0]; out += [f'### Request {safe(e.get("request_id"))}',f'- Time: {safe(e["ts"])}; source: {safe(e.get("src_ip"))}; path: {safe(e.get("path"))}. Evidence: {ids([e])}.']
            for h in hits: out.append(f'- Suspected type: {safe(h.get("final_attack_type"))}; detector reason (unverified): {safe(h.get("final_reason"))}. Evidence: {ids([h])}.')
            evidence=[a for a in r if (a.get('rows_returned') or a.get('file_served') or (a.get('user') and a.get('session_id'))) and a.get('status')==200 and not a.get('error')]
            out.append('- Exposure: '+('possible; review returned data and authorization.' if evidence else 'not observed in available response fields.')+f' Evidence: {ids(evidence or r)}.')
            for a in evidence: out.append(f'  - Logged response fields: {safe({k:a.get(k) for k in ("rows_returned","file_served","user")})}. Evidence: {ids([a])}.')
            out.append('')
    return '\n'.join(out)

def scores(tp,fp,fn,tn):
    p=tp/(tp+fp) if tp+fp else 0; r=tp/(tp+fn) if tp+fn else 0
    return dict(tp=tp,fp=fp,fn=fn,tn=tn,precision=p,recall=r,f1=2*p*r/(p+r) if p+r else 0)

def evaluate(events,truth):
    runs=[]; matched=set()
    for t in truth:
        es=[e for e in events if e.get('src_ip')==t['src_ip'] and timestamp(t['start_utc'])<=timestamp(e['ts'])<=timestamp(t['end_utc'])]
        matched.update(e['event_id'] for e in es)
        hits=[e for e in es if suspicious(e)]
        runs.append(dict(run_id=t['run_id'],actual=t['label']=='attack',attack_type=t['attack_type'],observed=bool(es),predicted=bool(hits),predicted_types=sorted({e['final_attack_type'] for e in hits if e.get('final_attack_type')}),delay_s=(min(timestamp(e['ts']) for e in hits)-timestamp(t['start_utc'])).total_seconds() if hits and t['label']=='attack' else None))
    result=dict(runs=runs,matched_events=len(matched),unmatched_events=len(events)-len(matched),covered_runs=sum(r['observed'] for r in runs),total_runs=len(runs))
    if not runs or not all(r['observed'] for r in runs):
        result['status']='incomplete coverage: accuracy withheld'; return result
    result['status']='evaluated'; result['overall']=scores(sum(r['actual'] and r['predicted'] for r in runs),sum(not r['actual'] and r['predicted'] for r in runs),sum(r['actual'] and not r['predicted'] for r in runs),sum(not r['actual'] and not r['predicted'] for r in runs))
    result['per_type']={k:scores(sum(r['attack_type']==k and k in r['predicted_types'] for r in runs),sum(r['attack_type']!=k and k in r['predicted_types'] for r in runs),sum(r['attack_type']==k and k not in r['predicted_types'] for r in runs),sum(r['attack_type']!=k and k not in r['predicted_types'] for r in runs)) for k in sorted({r['attack_type'] for r in runs if r['attack_type']})}
    return result

def main():
    p=argparse.ArgumentParser(); p.add_argument('--detections',required=True); p.add_argument('--truth',required=True); p.add_argument('--out',default='data/stage4_output'); a=p.parse_args()
    events=[json.loads(l) for l in Path(a.detections).read_text().splitlines() if l.strip()]; truth=list(csv.DictReader(Path(a.truth).read_text().splitlines())); req=groups(events); out=Path(a.out); out.mkdir(parents=True,exist_ok=True)
    latency=sorted(float(e['latency_ms']) for e in events if e.get('latency_ms') is not None); metrics=evaluate(events,truth); metrics.update(events=len(events),requests=len(req),suspicious_requests=sum(any(map(suspicious,r)) for r in req),rule_supported_requests=sum(any(suspicious(e) and e.get('rule_hits') for e in r) for r in req),mean_latency_ms=statistics.mean(latency) if latency else None,p95_latency_ms=latency[math.ceil(.95*len(latency))-1] if latency else None,detectors=dict(Counter(e.get('detector','unknown') for e in events)))
    (out/'incident_report.md').write_text(report(req)); (out/'metrics.json').write_text(json.dumps(metrics,indent=2)); print(json.dumps({k:v for k,v in metrics.items() if k!='runs'},indent=2))
if __name__=='__main__': main()
