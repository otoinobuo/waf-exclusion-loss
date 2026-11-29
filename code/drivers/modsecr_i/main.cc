// R2 driver (ModSecurity v3): stdin 各行 = method \t uri_b64 \t version \t headers_b64 \t body_b64 (corazar と同じ形式)
#include <modsecurity/modsecurity.h>
#include <modsecurity/rules_set.h>
#include <modsecurity/transaction.h>
#include <modsecurity/rule_message.h>
#include <iostream>
#include <set>
#include <string>
#include <vector>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <vector>
#include <modsecurity/variable_value.h>
#include <modsecurity/intervention.h>

static std::set<int> *cur = nullptr;
// 詳細モード (argv[2] == "-v"): 発火ごとの (ルール ID, 変数名) も記録する。変数名は ModSecurity が logdata に入れる
// "found within <VAR>: <値>" から取る (ログデータの無い規則は変数名が空)。既定の出力形式は変えない。
static std::set<std::pair<int, std::string>> *curv = nullptr;
static void cb(void *, const void *data) {
    auto m = reinterpret_cast<const modsecurity::RuleMessage *>(data);
    if (cur && m) cur->insert(m->m_rule.m_ruleId);
    if (curv && m) {
        std::string v; size_t p = m->m_data.find("found within ");
        if (p != std::string::npos) { p += 13; size_t q = m->m_data.find(": ", p); v = m->m_data.substr(p, q == std::string::npos ? std::string::npos : q - p); }
        curv->insert({m->m_rule.m_ruleId, v});
    }
}
static std::string js(const std::string &s) {
    std::string o = "\"";
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') { o += '\\'; o += c; }
        else if (c < 0x20) { char b[8]; std::snprintf(b, sizeof b, "\\u%04x", c); o += b; }
        else o += c;
    }
    return o + "\"";
}
static std::string b64(const std::string &s) {
    static int T[256]; static bool init = false;
    if (!init) { for (int i = 0; i < 256; i++) T[i] = -1; const char *A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"; for (int i = 0; i < 64; i++) T[(unsigned char)A[i]] = i; init = true; }
    std::string out; int val = 0, valb = -8;
    for (unsigned char c : s) { if (T[c] == -1) continue; val = (val << 6) + T[c]; valb += 6; if (valb >= 0) { out.push_back(char((val >> valb) & 0xFF)); valb -= 8; } }
    return out;
}
static std::vector<std::string> split(const std::string &s, char d) {
    std::vector<std::string> r; size_t p = 0;
    while (true) { size_t q = s.find(d, p); if (q == std::string::npos) { r.push_back(s.substr(p)); break; } r.push_back(s.substr(p, q - p)); p = q + 1; }
    return r;
}

int main(int argc, char **argv) {
    modsecurity::ModSecurity ms;
    ms.setServerLogCb(cb, modsecurity::RuleMessageLogProperty);
    modsecurity::RulesSet rules;
    int nl = rules.loadFromUri(argv[1]); std::cerr << "loaded " << nl << "\n"; if (nl < 0) { std::cerr << "load error: " << rules.getParserError() << "\n"; return 2; }
    bool verbose = argc > 2 && std::strcmp(argv[2], "-v") == 0;
    std::string line; long i = 0;
    while (std::getline(std::cin, line)) {
        auto f = split(line, '\t');
        std::set<int> ids; cur = &ids;
        std::set<std::pair<int, std::string>> idv; if (verbose) curv = &idv;
        modsecurity::Transaction tx(&ms, &rules, nullptr);
        std::string uri = b64(f[1]), hs = b64(f[3]), body = b64(f[4]);
        tx.processConnection("127.0.0.1", 50000, "127.0.0.1", 80);
        tx.processURI(uri.c_str(), f[0].c_str(), f[2].substr(f[2].find('/') + 1).c_str());
        if (!hs.empty()) for (auto &p : split(hs, '\x01')) { size_t q = p.find('\0'); if (q != std::string::npos) tx.addRequestHeader(p.substr(0, q), p.substr(q + 1)); }
        tx.processRequestHeaders();
        if (!body.empty()) tx.appendRequestBody(reinterpret_cast<const unsigned char *>(body.data()), body.size());
        tx.processRequestBody();
        modsecurity::ModSecurityIntervention itv; itv.status = 200; itv.pause = 0; itv.url = NULL; itv.log = NULL; itv.disruptive = 0;
        int blocked = tx.intervention(&itv) ? (itv.disruptive ? 1 : 0) : 0;
        tx.processLogging();
        std::printf("%ld\t", i++);
        bool first = true;
        for (int id : ids) { std::printf(first ? "%d" : ",%d", id); first = false; }
        if (verbose) {
            // 列 3 = JSON {"fired":[[id,"var"],..],"args":[["ARGS_NAMES の名前","値"],..]}
            std::string o = "{\"fired\":[";
            bool f1 = true;
            for (auto &pr : idv) { if (!f1) o += ","; f1 = false; o += "[" + std::to_string(pr.first) + "," + js(pr.second) + "]"; }
            o += "],\"args\":[";
            std::vector<const modsecurity::VariableValue *> l;
            tx.m_variableArgs.resolve(&l);
            bool f2 = true;
            for (auto *vv : l) { if (!f2) o += ","; f2 = false; o += "[" + js(vv->getKey()) + "," + js(vv->getValue()) + "]"; }
            for (auto *vv : l) delete vv;
            o += "],\"int\":" + std::to_string(blocked) + "}";
            std::printf("\t%s", o.c_str());
        }
        std::printf("\n");
        cur = nullptr; curv = nullptr;
    }
    return 0;
}
