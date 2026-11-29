#!/usr/bin/env python3.10
"""R2: CRS v4.18.0 公式回帰テスト (tests/regression/tests/REQUEST-9xx) を、エンジン用の TSV 要求に変換する。
出力: data/r2/tests.tsv (method, uri_b64, version, headers_b64, body_b64)、data/r2/tests_meta.jsonl (行ごとに rule_id, test_id, stage, expect_ids, no_expect_ids)。
攻撃入力は公式回帰テストのものだけ。ここで新しい入力は作らない。出力ファイルは commit しない (data/ 配下)。"""
import base64, glob, json, os, sys, yaml
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
D = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
T = os.path.join(D, "crs", "coreruleset-4.18.0", "tests", "regression", "tests")
b = lambda s: base64.b64encode(s if isinstance(s, bytes) else s.encode("latin1", "replace")).decode()


def parse_raw(raw):
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    m, uri, ver = (lines[0].split(b" ", 2) + [b"HTTP/1.1"])[:3]
    hs = []
    for l in lines[1:]:
        if b":" in l:
            k, v = l.split(b":", 1); hs.append((k.strip(), v.strip()))
    return m.decode(), uri, ver.decode(), hs, body


def main():
    n = 0; skipped = 0
    with open(os.path.join(D, "r2", "tests.tsv"), "w") as f, open(os.path.join(D, "r2", "tests_meta.jsonl"), "w") as g:
        for p in sorted(glob.glob(T + "/REQUEST-9*/*.yaml")):
            y = yaml.safe_load(open(p, encoding="utf-8"))
            for t in y.get("tests", []):
                for si, st in enumerate(t.get("stages", [])):
                    i = st.get("input", {}); o = (st.get("output") or {}).get("log") or {}
                    try:
                        if "encoded_request" in i:
                            m, uri, ver, hs, body = parse_raw(base64.b64decode(i["encoded_request"]))
                        elif "raw_request" in i:
                            r = i["raw_request"]; r = r.encode("latin1", "replace") if isinstance(r, str) else r
                            m, uri, ver, hs, body = parse_raw(r)
                        else:
                            m = i.get("method", "GET"); uri = (i.get("uri") or "/").encode("latin1", "replace"); ver = i.get("version", "HTTP/1.1")
                            hs = [(k.encode("latin1", "replace"), str(v).encode("latin1", "replace")) for k, v in (i.get("headers") or {}).items()]
                            d = i.get("data")
                            if isinstance(d, list): d = "".join(d)
                            body = (d or "").encode("latin1", "replace") if isinstance(d, str) else (d or b"")
                    except Exception:
                        skipped += 1; continue
                    names = {k.lower() for k, _ in hs}
                    if body and b"content-length" not in names and b"transfer-encoding" not in names:
                        hs.append((b"Content-Length", str(len(body)).encode()))
                    hb = b"\x01".join(k + b"\x00" + v for k, v in hs)
                    f.write("\t".join([m, b(uri), ver, b(hb), b(body)]) + "\n")
                    g.write(json.dumps(dict(idx=n, rule=y.get("rule_id"), file=os.path.basename(p), test=t.get("test_id"), stage=si,
                                            expect=o.get("expect_ids") or [], no_expect=o.get("no_expect_ids") or [])) + "\n")
                    n += 1
    print("requests", n, "skipped", skipped)


if __name__ == "__main__":
    main()
