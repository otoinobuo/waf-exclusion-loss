#!/usr/bin/env python3
"""Fetch unique blobs and repo metadata. data/blobs/<sha> (raw), data/repos.json."""
import json, glob, subprocess, os, time, base64
D = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'data'); os.makedirs(D + '/blobs', exist_ok=True)
def gh(args):
    for _ in range(6):
        r = subprocess.run(['gh', 'api'] + args, capture_output=True, text=True)
        if r.returncode == 0: return json.loads(r.stdout)
        e = r.stderr.lower()
        if 'rate limit' in e or '403' in e:
            rl = json.loads(subprocess.run(['gh','api','rate_limit'],capture_output=True,text=True).stdout)['resources']['core']
            time.sleep(max(5, rl['reset'] - time.time() + 2) if rl['remaining'] < 5 else 30); continue
        if '404' in e or '451' in e or '409' in e: return None
        time.sleep(5)
    return None
hits = [json.loads(l) for f in glob.glob(D + '/hits/*.jsonl') for l in open(f)]
shas = {}
for h in hits: shas.setdefault(h['sha'], (h['repo'], h['path']))
for i, (sha, (repo, _)) in enumerate(sorted(shas.items())):
    p = f'{D}/blobs/{sha}'
    if os.path.exists(p): continue
    d = gh([f'repos/{repo}/git/blobs/{sha}'])
    open(p, 'wb').write(base64.b64decode(d['content']) if d and d.get('encoding') == 'base64' else b'')
    time.sleep(0.15)
mp = D + '/repos.json'; meta = json.load(open(mp)) if os.path.exists(mp) else {}
for repo in sorted({h['repo'] for h in hits}):
    if repo in meta: continue
    d = gh([f'repos/{repo}'])
    meta[repo] = {'fork': d.get('fork'), 'archived': d.get('archived'), 'owner': d['owner']['login'], 'default_branch': d.get('default_branch')} if d else None
    time.sleep(0.15)
    if len(meta) % 100 == 0: json.dump(meta, open(mp, 'w'))
json.dump(meta, open(mp, 'w'))
