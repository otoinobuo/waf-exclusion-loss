#!/usr/bin/env python3
"""GitHub code search collector with size-bisection (1000-hit cap per query).
Output: data/hits/<qid>.jsonl (repo,path,sha,size_range) ; data/query_log.jsonl (counts)."""
import json, subprocess, sys, time, os
OUT = os.path.join(os.path.dirname(__file__), '..', 'data'); os.makedirs(OUT + '/hits', exist_ok=True)
QUERIES = {
 'rm_id':   'SecRuleRemoveById',
 'rm_tag':  'SecRuleRemoveByTag',
 'rm_msg':  'SecRuleRemoveByMsg',
 'upd_id':  'SecRuleUpdateTargetById',
 'upd_tag': 'SecRuleUpdateTargetByTag',
 'upd_msg': 'SecRuleUpdateTargetByMsg',
 'ctl_id':  '"ctl:ruleRemoveById"',
 'ctl_tag': '"ctl:ruleRemoveByTag"',
 'ctl_tid': '"ctl:ruleRemoveTargetById"',
 'ctl_ttag':'"ctl:ruleRemoveTargetByTag"',
 'crs_before': 'filename:REQUEST-900-EXCLUSION-RULES-BEFORE-CRS',
 'crs_after':  'filename:RESPONSE-999-EXCLUSION-RULES-AFTER-CRS',
 'ing_snip':   '"modsecurity-snippet"',
 'ing_snip2':  '"nginx.ingress.kubernetes.io/modsecurity-snippet"',
}
def search(q, page):
    for attempt in range(8):
        time.sleep(6.5)
        r = subprocess.run(['gh','api','-X','GET','search/code','-f','q='+q,'-f','per_page=100','-f',f'page={page}'],
                           capture_output=True, text=True)
        if r.returncode == 0:
            return json.loads(r.stdout)
        err = r.stderr + r.stdout
        if 'rate limit' in err.lower() or '403' in err or '429' in err:
            time.sleep(65); continue
        if '422' in err: return {'total_count': 0, 'items': [], 'err422': True}
        time.sleep(10)
    raise RuntimeError('search failed: ' + q)
def log(d):
    open(OUT + '/query_log.jsonl', 'a').write(json.dumps(d) + '\n')
def run_range(qid, base, lo, hi, fh, depth=0):
    q = f'{base} size:{lo}..{hi}' if hi is not None else f'{base} size:>{lo}'
    d = search(q, 1); tot = d['total_count']
    log({'qid': qid, 'lo': lo, 'hi': hi, 'total': tot, 'incomplete': d.get('incomplete_results')})
    if tot == 0: return
    if tot > 1000 and hi is not None and hi > lo:
        mid = (lo + hi) // 2
        run_range(qid, base, lo, mid, fh, depth+1); run_range(qid, base, mid+1, hi, fh, depth+1); return
    if tot > 1000 and hi is None:   # open-ended top bucket: split at fixed bound
        run_range(qid, base, lo+1, 200000, fh); run_range(qid, base, 200001, 2000000, fh); return
    pages = (min(tot, 1000) + 99) // 100
    for p in range(1, pages + 1):
        d = d if p == 1 else search(q, p)
        for it in d['items']:
            fh.write(json.dumps({'repo': it['repository']['full_name'], 'path': it['path'], 'sha': it['sha'],
                                 'range': [lo, hi], 'total_in_range': tot}) + '\n')
    fh.flush()
    if tot > 1000: log({'qid': qid, 'lo': lo, 'hi': hi, 'saturated': True})
if __name__ == '__main__':
    ids = sys.argv[1:] or list(QUERIES)
    for qid in ids:
        path = f'{OUT}/hits/{qid}.jsonl'
        if os.path.exists(path + '.done'): continue
        with open(path, 'w') as fh:
            run_range(qid, QUERIES[qid], 0, 1000000, fh)
        open(path + '.done', 'w').close()
