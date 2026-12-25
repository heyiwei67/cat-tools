# -*- coding: utf-8 -*-
"""
抓免费节点 → TCP 粗筛 → 可选 ISP 探测（住宅优先） → 生成 proxy-config.yaml

用法:
    python update_nodes.py            # 只做 TCP 筛选
    python update_nodes.py --probe    # 额外探测出口 ISP，住宅节点优先入选
环境变量:
    MIHOMO_BIN   内核路径（CI 里指向 ./mihomo）
"""
import base64
import concurrent.futures as cf
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

SOURCES = [
    "https://raw.githubusercontent.com/ripaojiedian/freenode/main/sub",
    "https://raw.githubusercontent.com/freefq/free/master/v2",
    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt",
    "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list.txt",
    "https://raw.githubusercontent.com/mahdibland/ShadowsocksAggregator/master/Eternity.txt",
    "https://raw.githubusercontent.com/aiboboxx/v2rayfree/main/v2",
    "https://raw.githubusercontent.com/mfuu/v2ray/master/v2ray",
]
UA = {"User-Agent": "Mozilla/5.0 Chrome/131"}

TCP_LIMIT = 200       # 最多对多少个候选做 TCP 探测（控制耗时）
PROBE_LIMIT = 60      # 最多探测多少个可用节点
MAX_RESI = 10         # 住宅节点最多占多少名额
MAX_NODES = 25        # 最终节点数
MAX_PER_HOST = 2      # 同一服务器 IP 最多留几个端口
PROBE_PORT = 7895
PROBE_API = 7896
PROBE_URL = "http://ip-api.com/json/?fields=status,countryCode,isp,org,as"
# 访问本机 API 必须绕过系统代理
NOPROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))

RESI = re.compile(r"(?i)(hinet|chunghwa|中华电信|cht|so-net|ocn|biglobe|plala|ntt|kddi|softbank|au one|nuro|"
                  r"kt corp|korea telecom|sk broadband|lg u\+|hkt|hkbn|pccw|netvigator|singtel|starhub|m1 limited|"
                  r"comcast|verizon|at&t|spectrum|cox|centurylink|vodafone|telecom italia|fastweb|orange s\.a|"
                  r"deutsche telekom|1&1|free sas|proxad|ziggo|kpn|telenor|telstra|optus)")
DC = re.compile(r"(?i)(gthost|vultr|digitalocean|linode|ovh|hetzner|contabo|aliyun|tencent|amazon|aws|google llc|"
                r"microsoft|azure|cloud|hosting|server|datacenter|data center|m247|choopa|leaseweb|oracle|"
                r"colocrossing|psychz|quadranet)")

HEAD = """mixed-port: 7897
allow-lan: false
mode: rule
log-level: warning
ipv6: false
tcp-concurrent: true
unified-delay: true
sniffer:
  enable: true
  sniff:
    HTTP:
      ports: [80, 8080-8880]
      override-destination: true
    TLS:
      ports: [443, 8443]
external-controller: 127.0.0.1:9097

dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter: ["*.lan", "*.local", "+.msftconnecttest.com", "+.msftncsi.com"]
  nameserver: [223.5.5.5, 119.29.29.29]
  fallback: [https://doh.pub/dns-query, https://dns.alidns.com/dns-query]
  fallback-filter:
    geoip: true
    geoip-code: CN
    ipcidr: [240.0.0.0/4, 0.0.0.0/8]

proxies:
"""

TAIL_RULES = """rules:
  - DOMAIN-SUFFIX,google.com,PROXY
  - DOMAIN-SUFFIX,youtube.com,PROXY
  - DOMAIN-SUFFIX,x.com,PROXY
  - DOMAIN-SUFFIX,openai.com,PROXY
  - DOMAIN-SUFFIX,chatgpt.com,PROXY
  - DOMAIN-SUFFIX,telegram.org,PROXY
  - DOMAIN-SUFFIX,github.com,PROXY
  - GEOIP,CN,DIRECT
  - MATCH,PROXY
"""


def fetch(u):
    # GitHub raw 国内常被墙：依次尝试 直连 raw -> jsdelivr 镜像 -> ghfast 镜像
    urls = [u]
    m = re.match(r"https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/([^/]+)/(.+)", u)
    if m:
        user, repo, br, path = m.groups()
        urls.append("https://cdn.jsdelivr.net/gh/%s/%s@%s/%s" % (user, repo, br, path))
        urls.append("https://ghfast.top/" + u)
    for url in urls:
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=25) as r:
                data = r.read()
                if data:
                    return data
        except Exception as e:
            print("源失败 %s: %s" % (url[-46:], type(e).__name__))
    return b""


def decode(raw):
    if not raw:
        return []
    if b"://" in raw[:800]:
        txt = raw.decode("utf-8", "ignore")
    else:
        try:
            txt = base64.b64decode(raw + b"=" * (-len(raw) % 4)).decode("utf-8", "ignore")
        except Exception:
            return []
    out = []
    for line in txt.splitlines():
        line = line.strip()
        if line.startswith(("ss://", "vless://", "trojan://", "hysteria2://", "hy2://", "vmess://")):
            out.append(line)
    return out


def hostport(link):
    try:
        if link.startswith("vmess://"):
            d = json.loads(base64.b64decode(link[8:] + "=" * (-len(link[8:]) % 4)).decode("utf-8", "ignore"))
            return d.get("add"), int(d.get("port") or 0)
        body = link.split("://", 1)[1].split("#")[0]
        hp = body.split("@")[-1]
        h, _, p = hp.partition(":")
        p = re.sub(r"\D", "", p.split("?")[0].split("/")[0])
        return h, int(p or 0)
    except Exception:
        return None, 0


def tcp_ok(hp):
    h, p = hp
    if not h or not p or p > 65535:
        return False
    try:
        s = socket.socket()
        s.settimeout(3)
        ok = s.connect_ex((h, p)) == 0
        s.close()
        return ok
    except Exception:
        return False


def trim(s, n=30):
    return re.sub(r'["\\\r\n]', "", s)[:n].strip()


def to_yaml(link, name):
    """把订阅链接转成 Clash 节点定义；解析失败返回 None"""
    link = link.split("#")[0]
    try:
        # ---------- ss ----------
        if link.startswith("ss://"):
            raw = link[5:]
            query = ""
            if "?" in raw:
                raw, _, query = raw.partition("?")
            # SIP002: ss://base64(method:pass)@host:port 或 ss://base64(method:pass@host:port)
            if "@" in raw:
                userinfo, _, hostport_part = raw.rpartition("@")
                try:
                    dec = base64.b64decode(userinfo + "=" * (-len(userinfo) % 4)).decode()
                except Exception:
                    dec = urllib.parse.unquote(userinfo)
            else:
                dec_all = base64.b64decode(raw + "=" * (-len(raw) % 4)).decode()
                userinfo, _, hostport_part = dec_all.rpartition("@")
                dec = userinfo
            method, _, pw = dec.partition(":")
            h, _, p = hostport_part.partition(":")
            y = ('  - name: "%s"\n    type: ss\n    server: "%s"\n    port: %s\n    cipher: "%s"\n'
                 '    password: "%s"\n    udp: true\n') % (name, h, re.sub(r"\D", "", p), method, pw.replace('"', "'"))
            params = dict(urllib.parse.parse_qsl(query))
            plugin = params.get("plugin", "")
            if plugin.startswith("obfs"):
                parts = plugin.split(";")
                opt = {}
                for kv in parts[1:]:
                    k, _, v = kv.partition("=")
                    opt[k] = v
                y += '    plugin: obfs\n    plugin-opts:\n      mode: %s\n      host: "%s"\n' % (
                    opt.get("obfs", "http"), opt.get("obfs-host", "www.bing.com"))
            return y

        # ---------- vless ----------
        if link.startswith("vless://"):
            u = urllib.parse.urlsplit("//" + link[8:])
            q = dict(urllib.parse.parse_qsl(u.query))
            sec = q.get("security", "none")
            net = q.get("type", "tcp")
            tls = sec in ("tls", "reality")
            out = ('  - name: "%s"\n    type: vless\n    server: "%s"\n    port: %s\n    uuid: "%s"\n'
                   '    network: "%s"\n    tls: %s\n    udp: true\n') % (
                name, u.hostname, u.port or 443, u.username, net, "true" if tls else "false")
            if q.get("flow"):
                out += '    flow: "%s"\n' % q["flow"]
            if tls:
                out += '    servername: "%s"\n    client-fingerprint: %s\n' % (
                    q.get("sni") or u.hostname, q.get("fp") or "chrome")
                if sec == "reality":
                    pbk = q.get("pbk") or ""
                    sid = q.get("sid") or ""
                    if not pbk:
                        return None          # 没有公钥的 reality 一定连不上，直接丢弃
                    out += '    reality-opts:\n      public-key: "%s"\n      short-id: "%s"\n' % (pbk, sid)
            if net == "ws":
                out += '    ws-opts:\n      path: "%s"\n      headers:\n        Host: "%s"\n' % (
                    q.get("path", "/"), q.get("host") or u.hostname)
            elif net == "grpc":
                out += '    grpc-opts:\n      grpc-service-name: "%s"\n' % q.get("serviceName", "")
            return out

        # ---------- trojan ----------
        if link.startswith("trojan://"):
            u = urllib.parse.urlsplit("//" + link[9:])
            q = dict(urllib.parse.parse_qsl(u.query))
            return ('  - name: "%s"\n    type: trojan\n    server: "%s"\n    port: %s\n    password: "%s"\n'
                    '    sni: "%s"\n    udp: true\n') % (
                name, u.hostname, u.port or 443, u.username, q.get("sni") or u.hostname)

        # ---------- hysteria2 ----------
        if link.startswith(("hysteria2://", "hy2://")):
            body = link.split("://", 1)[1]
            u = urllib.parse.urlsplit("//" + body)
            q = dict(urllib.parse.parse_qsl(u.query))
            return ('  - name: "%s"\n    type: hysteria2\n    server: "%s"\n    port: %s\n    password: "%s"\n'
                    '    sni: "%s"\n    skip-cert-verify: true\n    udp: true\n') % (
                name, u.hostname, u.port or 443, u.username or (u.password or ""), q.get("sni") or u.hostname)

        # ---------- vmess ----------
        if link.startswith("vmess://"):
            d = json.loads(base64.b64decode(link[8:] + "=" * (-len(link[8:]) % 4)).decode("utf-8", "ignore"))
            tls = str(d.get("tls", "")).lower() == "tls"
            net = d.get("net", "tcp")
            out = ('  - name: "%s"\n    type: vmess\n    server: "%s"\n    port: %s\n    uuid: "%s"\n'
                   '    alterId: %s\n    cipher: auto\n    network: "%s"\n    tls: %s\n    udp: true\n') % (
                name, d.get("add"), int(d.get("port") or 443), d.get("id"), int(d.get("aid") or 0), net,
                "true" if tls else "false")
            if tls:
                out += '    servername: "%s"\n' % (d.get("sni") or d.get("host") or d.get("add"))
            if net == "ws":
                out += '    ws-opts:\n      path: "%s"\n      headers:\n        Host: "%s"\n' % (
                    d.get("path", "/"), d.get("host") or d.get("add"))
            return out
    except Exception:
        return None
    return None


SERVICE_TESTS = [
    ("cloudflare", "https://www.gstatic.com/generate_204"),
    ("google", "https://www.google.com/generate_204"),
    ("youtube", "https://www.youtube.com/"),
    ("github", "https://github.com/"),
    ("chatgpt", "https://chatgpt.com/"),
    ("x", "https://x.com/"),
]
SERVICE_GROUP = {"chatgpt": "AI组", "youtube": "视频组", "x": "社交组", "github": "GitHub组"}
MAX_PER_PREFIX = 4


def http_via(op, url, timeout=5):
    t0 = time.monotonic()
    try:
        r = op.open(urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 Chrome/131"}), timeout=timeout)
        code = r.status
        r.read(1024)
        ok = 200 <= code < 400
        return (time.monotonic() - t0) * 1000, ok, code
    except urllib.error.HTTPError as e:
        ok = 200 <= e.code < 400
        return (time.monotonic() - t0) * 1000, ok, e.code
    except Exception:
        return None


def probe_nodes(pairs, workdir):
    """真实验证：测速/稳定性/分服务可用性/出口 ISP，返回 {name: record}"""
    mihomo = os.environ.get("MIHOMO_BIN", r"D:\Clash Verge\verge-mihomo.exe")
    if not os.path.exists(mihomo):
        print("探测跳过：找不到内核 " + mihomo)
        return {}
    blocks, names = [], []
    for nm, l in pairs:
        y = to_yaml(l, nm)
        if y:
            blocks.append(y); names.append(nm)
    if not blocks:
        return {}
    cfg = ("mixed-port: %d\nexternal-controller: 127.0.0.1:%d\nmode: rule\nlog-level: error\n"
           "dns:\n  enable: false\n\nproxies:\n%s\n\nproxy-groups:\n  - name: P\n    type: select\n"
           "    proxies: [%s]\n\nrules:\n  - MATCH,P\n") % (
        PROBE_PORT, PROBE_API, "\n".join(blocks), ", ".join('"%s"' % n for n in names))
    pth = os.path.join(workdir, "probe.yaml")
    with open(pth, "w", encoding="utf-8", newline="\n") as f:
        f.write(cfg)
    proc = subprocess.Popen([mihomo, "-d", workdir, "-f", pth], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    api = "http://127.0.0.1:%d" % PROBE_API
    started = False
    for _ in range(30):
        time.sleep(0.5)
        try:
            NOPROXY.open(api + "/version", timeout=3).read(); started = True; break
        except Exception:
            pass
    if not started:
        print("探测跳过：内核没起来")
        try: proc.terminate()
        except Exception: pass
        return {}
    for k in ("NO_PROXY", "no_proxy"):
        os.environ.pop(k, None)
    pp = "http://127.0.0.1:%d" % PROBE_PORT
    proxy_op = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": pp, "https": pp}),
        urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
    tests = dict(SERVICE_TESTS)
    out = {}
    for nm in names:
        rec = {"ok": False, "lat": None, "services": {}, "speed": 0.0, "stable": False,
               "cc": "", "isp": "", "resi": False}
        try:
            req = urllib.request.Request(api + "/proxies/P", data=json.dumps({"name": nm}).encode(),
                                         method="PUT", headers={"Content-Type": "application/json"})
            NOPROXY.open(req, timeout=5).read()
            time.sleep(0.15)
            # ① 快速门：cloudflare + google，全失败就跳过，不浪费时间
            for svc in ("cloudflare", "google"):
                res = http_via(proxy_op, tests[svc], timeout=5)
                if res and res[1]:
                    rec["services"][svc] = int(res[0])
            if not rec["services"]:
                out[nm] = rec
                print("   %-7s FAIL" % nm)
                continue
            rec["ok"] = True
            rec["lat"] = int(min(rec["services"].values()))
            # ② 其余服务逐项测
            for svc in ("youtube", "github", "chatgpt", "x"):
                res = http_via(proxy_op, tests[svc], timeout=6)
                if res and res[1]:
                    rec["services"][svc] = int(res[0])
            # ③ 稳定性：再测一轮 cloudflare
            res2 = http_via(proxy_op, tests["cloudflare"], timeout=5)
            rec["stable"] = bool(res2 and res2[1])
            # ④ 吞吐：从 Cloudflare 拉 256KB
            try:
                t0 = time.monotonic(); total = 0
                rr = proxy_op.open(urllib.request.Request("https://speed.cloudflare.com/__down?bytes=262144",
                                                          headers={"User-Agent": "Mozilla/5.0"}), timeout=8)
                while time.monotonic() - t0 < 6:
                    b = rr.read(65536)
                    if not b: break
                    total += len(b)
                dt = max(time.monotonic() - t0, 0.001)
                rec["speed"] = round(total / 1e6 / dt, 2)
            except Exception:
                pass
            # ⑤ 出口信息（只对可用节点查，省 ip-api 配额）
            try:
                j = json.loads(proxy_op.open(PROBE_URL, timeout=6).read())
                if j.get("status") == "success":
                    isp = " ".join(filter(None, [j.get("isp"), j.get("org"), j.get("as")]))
                    rec["cc"] = j.get("countryCode", "") or ""
                    rec["isp"] = isp.strip()
                    rec["resi"] = bool(RESI.search(isp)) and not bool(DC.search(isp))
            except Exception:
                pass
        except Exception:
            pass
        out[nm] = rec
        if rec["ok"]:
            svcs = ",".join(rec["services"].keys())
            print("   %-7s OK %5dms %5.2fMB/s %-30s %-3s %-30s %s %s" % (
                nm, rec["lat"], rec["speed"], svcs[:30], rec["cc"], rec["isp"][:30],
                "住宅" if rec["resi"] else "", "稳定" if rec["stable"] else "不稳"))
        else:
            print("   %-7s FAIL" % nm)
    try:
        proc.terminate()
    except Exception:
        pass
    return out


def _prefix(host):
    parts = (host or "").split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return ".".join(parts[:3]) + ".0/24"
    return host or ""


def main():
    use_probe = "--probe" in sys.argv
    out_path = "proxy-config.yaml"
    if "--out" in sys.argv:
        i = sys.argv.index("--out")
        if i + 1 < len(sys.argv):
            out_path = sys.argv[i + 1]
    cands = []
    for u in SOURCES:
        got = decode(fetch(u))
        print("源 %-58s %d 条" % (u.split("githubusercontent.com/")[-1][:58], len(got)))
        cands += got
    seen, uniq = set(), []
    for l in cands:
        k = l.split("#")[0]
        if k not in seen:
            seen.add(k); uniq.append(l)
    seen_hp, uniq2 = set(), []
    for l in uniq:
        hp = hostport(l)
        if not hp[0] or not hp[1] or hp in seen_hp:
            continue
        seen_hp.add(hp); uniq2.append(l)
    uniq = uniq2
    print("去重: 链接 %d -> 服务器 %d" % (len(seen), len(uniq)))
    with cf.ThreadPoolExecutor(max_workers=100) as ex:
        flags = list(ex.map(lambda l: tcp_ok(hostport(l)), uniq))
    alive = [l for l, ok in zip(uniq, flags) if ok][:TCP_LIMIT]
    print("TCP 存活（截断到 %d）: %d" % (TCP_LIMIT, len(alive)))
    pairs = []
    for i, l in enumerate(alive):
        nm = "n%03d" % i
        if to_yaml(l, nm) is not None:
            pairs.append((nm, l))
    print("可解析节点:", len(pairs))
    geo = {}
    if use_probe and pairs:
        workdir = tempfile.mkdtemp(prefix="probe-")
        geo = probe_nodes(pairs[:PROBE_LIMIT], workdir)
        try:
            with open(os.path.join(os.path.dirname(os.path.abspath(out_path)), "nodes-report.json"), "w", encoding="utf-8") as f:
                json.dump(geo, f, ensure_ascii=False, indent=1)
        except Exception:
            pass
        print("探测完成:", len(geo), "个")
    resi, normal = [], []
    if use_probe:
        for n, l in pairs:
            r = geo.get(n)
            if not r or not r["ok"] or r.get("cc") == "CN":
                continue
            ns = len(r["services"]) - (1 if "cloudflare" in r["services"] else 0)
            if not r.get("stable") and ns < 2:
                continue   # 不稳定且服务覆盖少 → 不要
            score = ns * 10 + min(r.get("speed", 0), 30) * 2 - (r.get("lat") or 2000) / 200.0 + (5 if r.get("resi") else 0)
            item = (score, r, n, l)
            (resi if r.get("resi") else normal).append(item)
        resi.sort(key=lambda x: -x[0]); normal.sort(key=lambda x: -x[0])
    else:
        normal = [(0, {}, n, l) for n, l in pairs]
    picked, pref_count = [], {}

    def take(src, limit):
        added = 0
        for score, r, n, l in src:
            if added >= limit:
                break
            h = hostport(l)[0]
            pf = _prefix(h)
            if pref_count.get(pf, 0) >= MAX_PER_PREFIX:
                continue
            pref_count[pf] = pref_count.get(pf, 0) + 1
            picked.append((score, r, n, l)); added += 1
        return added

    r_added = take(resi, MAX_RESI)
    n_added = take(normal, MAX_NODES - len(picked))
    picked = picked[:MAX_NODES]
    print("住宅 %d 个，普通 %d 个，入选 %d 个" % (r_added, n_added, len(picked)))
    for score, r, n, l in picked:
        if r:
            print("   ★ %-5s 分数%5.1f 延迟%5dms 速度%5.2fMB/s 服务[%s] %s %s" % (
                n, score, r.get("lat") or 0, r.get("speed", 0),
                ",".join(r.get("services", {}).keys()), r.get("cc", ""), "住宅" if r.get("resi") else ""))
    if not picked:
        print("没有可用节点，保持旧配置")
        return 1
    blocks, names, recs = [], [], []
    for idx, (_, r, _, l) in enumerate(picked):
        nm = "n%03d" % idx
        y = to_yaml(l, nm)
        if y:
            blocks.append(y); names.append(nm); recs.append(r)
    if not blocks:
        return 1
    def members_for(svc):
        ms = [name for name, r in zip(names, recs) if svc in (r.get("services") or {})]
        return ms
    groups = ["\nproxy-groups:"]
    all_names = ", ".join('"%s"' % n for n in names)
    groups.append('  - name: PROXY\n    type: fallback\n    url: https://www.gstatic.com/generate_204\n    expected-status: "204"\n    interval: 300\n    proxies: [%s]' % all_names)
    service_groups = {}
    for svc, gname in SERVICE_GROUP.items():
        ms = members_for(svc)
        if ms:
            service_groups[gname] = ms
            groups.append('  - name: %s\n    type: fallback\n    url: https://www.gstatic.com/generate_204\n    expected-status: "204"\n    interval: 300\n    proxies: [%s]' % (gname, ", ".join('"%s"' % m for m in ms)))
    groups.append('  - name: 手动\n    type: select\n    proxies: [%s]' % all_names)
    groups.append("")
    rules = ["rules:"]
    if "AI组" in service_groups:
        for d in ("openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com"):
            rules.append("  - DOMAIN-SUFFIX,%s,AI组" % d)
    if "视频组" in service_groups:
        for d in ("youtube.com", "googlevideo.com", "ytimg.com", "youtu.be"):
            rules.append("  - DOMAIN-SUFFIX,%s,视频组" % d)
    if "社交组" in service_groups:
        for d in ("x.com", "twitter.com", "twimg.com", "t.co"):
            rules.append("  - DOMAIN-SUFFIX,%s,社交组" % d)
    if "GitHub组" in service_groups:
        for d in ("github.com", "githubusercontent.com", "githubassets.com", "github.io"):
            rules.append("  - DOMAIN-SUFFIX,%s,GitHub组" % d)
    for d in ("google.com", "gstatic.com", "googleapis.com", "telegram.org", "t.me"):
        rules.append("  - DOMAIN-SUFFIX,%s,PROXY" % d)
    rules.append("  - GEOIP,CN,DIRECT")
    rules.append("  - MATCH,PROXY")
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(HEAD + "\n".join(blocks) + "\n".join(groups) + "\n" + "\n".join(rules) + "\n")
    print("已生成 %s，节点 %d（住宅 %d）" % (out_path, len(names), r_added if use_probe else 0))
    return 0


if __name__ == "__main__":
    sys.exit(main())
