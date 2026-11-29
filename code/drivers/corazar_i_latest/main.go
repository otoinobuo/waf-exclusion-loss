// R2 driver (Coraza): stdin 各行 = method \t uri_b64 \t version \t headers_b64 \t body_b64
// headers_b64 = base64("name\x00value\x01name\x00value...")。stdout: "idx\tid,id,...\n"。
// usage: corazar <main.conf> < reqs.tsv
package main

import (
	"bufio"
	"encoding/json"
	"encoding/base64"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

func dec(s string) string {
	b, _ := base64.StdEncoding.DecodeString(s)
	return string(b)
}

func main() {
	cfg := coraza.NewWAFConfig().WithDirectivesFromFile(os.Args[1])
	waf, err := coraza.NewWAF(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "WAF error:", err)
		os.Exit(2)
	}
	// 詳細モード (argv[2] == "-v"): 発火ごとの (ルール ID, 変数名) と ARGS (名前, 値) を列 3 に JSON で足す。既定の出力は変えない。
	verbose := len(os.Args) > 2 && os.Args[2] == "-v"
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 1<<20), 1<<26)
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	i := 0
	for sc.Scan() {
		line := sc.Text()
		func() {
		// 1 要求の処理が実行時に失敗しても全体を落とさず、CRASH 行 (int=9) を出して続ける。
		defer func() {
			if r := recover(); r != nil {
				fmt.Fprintf(out, "%d\tCRASH\t{\"int\":9}\n", i)
			}
		}()
		f := strings.Split(line, "\t")
		tx := waf.NewTransaction()
		tx.ProcessConnection("127.0.0.1", 50000, "127.0.0.1", 80)
		tx.ProcessURI(dec(f[1]), f[0], f[2])
		hs := dec(f[3])
		if hs != "" {
			for _, p := range strings.Split(hs, "\x01") {
				kv := strings.SplitN(p, "\x00", 2)
				if len(kv) == 2 {
					tx.AddRequestHeader(kv[0], kv[1])
				}
			}
		}
		it1 := tx.ProcessRequestHeaders()
		body := dec(f[4])
		if body != "" {
			tx.WriteRequestBody([]byte(body))
		}
		it2, err := tx.ProcessRequestBody()
		if err != nil {
			fmt.Fprintln(os.Stderr, "body err", i, err)
		}
		set := map[int]bool{}
		for _, mr := range tx.MatchedRules() {
			set[mr.Rule().ID()] = true
		}
		type fv struct {
			id int
			v  string
		}
		fired := [][]interface{}{}
		seen := map[fv]bool{}
		if verbose {
			for _, mr := range tx.MatchedRules() {
				v := ""
				if md := mr.MatchedDatas(); len(md) > 0 {
					v = md[0].Variable().Name()
					if k := md[0].Key(); k != "" {
						v += ":" + k
					}
				}
				x := fv{mr.Rule().ID(), v}
				if !seen[x] {
					seen[x] = true
					fired = append(fired, []interface{}{x.id, x.v})
				}
			}
			sort.Slice(fired, func(a, b int) bool {
				if fired[a][0].(int) != fired[b][0].(int) {
					return fired[a][0].(int) < fired[b][0].(int)
				}
				return fired[a][1].(string) < fired[b][1].(string)
			})
		}
		ids := []int{}
		for k := range set {
			ids = append(ids, k)
		}
		sort.Ints(ids)
		ss := make([]string, len(ids))
		for j, k := range ids {
			ss[j] = strconv.Itoa(k)
		}
		if verbose {
			args := [][]string{}
			for _, m := range tx.(plugintypes.TransactionState).Variables().Args().FindAll() {
				args = append(args, []string{m.Key(), m.Value()})
			}
			blk := 0
			if it1 != nil || it2 != nil {
				blk = 1
			}
			j, _ := json.Marshal(map[string]interface{}{"fired": fired, "args": args, "int": blk})
			fmt.Fprintf(out, "%d\t%s\t%s\n", i, strings.Join(ss, ","), j)
		} else {
			fmt.Fprintf(out, "%d\t%s\n", i, strings.Join(ss, ","))
		}
		tx.ProcessLogging()
		tx.Close()
		}()
		i++
	}
}
