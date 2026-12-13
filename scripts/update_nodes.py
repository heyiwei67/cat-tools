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
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request

SOURCES = [
    "https://raw.githubusercontent.com/ripaojiedian/freenode/main/sub",
    "https://raw.githubusercontent.com/freefq/free/master/v2",
    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt",
    "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list.txt",
    "https://raw.githubusercontent.com/mahdibland/ShadowsocksAggregator/master/Eternity.txt",
]
UA = {"User-Agent": "Mozilla/5.0 Chrome/131"}

TCP_LIMIT = 120       # 最多对多少个候选做 TCP 探测（控制耗时）
PROBE_LIMIT = 40      # 最多探测多少个节点出口 ISP
MAX_RESI = 10         # 住宅节点最多占多少名额
MAX_NODES = 25        # 最终节点数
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
    try:
        with urllib.request.urlopen(urllib.request.Request(u, headers=UA), timeout=40) as r:
            return r.read()
    except Exception as e:
        print("源失败 %s: %s" % (u[-40:], e))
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


def probe_isp(pairs, workdir):
    """pairs: [(name, link)]；返回 {name: (isp, is_resi, cc)}"""
    mihomo = os.environ.get("MIHOMO_BIN", r"D:\Clash Verge\verge-mihomo.exe")
    if not os.path.exists(mihomo):
        print("探测跳过：找不到内核 " + mihomo)
        return {}

    blocks = []
    for nm, l in pairs:
        y = to_yaml(l, nm)
        if y:
            blocks.append(y)
    if not blocks:
        return {}

    names = [nm for nm, _ in pairs]
    cfg = ("mixed-port: %d\nexternal-controller: 127.0.0.1:%d\nmode: rule\nlog-level: error\n"
           "dns:\n  enable: false\n\nproxies:\n%s\n\nproxy-groups:\n  - name: P\n    type: select\n"
           "    proxies: [%s]\n\nrules:\n  - MATCH,P\n") % (
        PROBE_PORT, PROBE_API, "\n".join(blocks), ", ".join('"%s"' % n for n in names))
    p = os.path.join(workdir, "probe.yaml")
    with open(p, "w", encoding="utf-8", newline="\n") as f:
        f.write(cfg)

    proc = subprocess.Popen([mihomo, "-d", workdir, "-f", p],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(12)
    api = "http://127.0.0.1:%d" % PROBE_API
    try:
        NOPROXY.open(api + "/version", timeout=5).read()
    except Exception as e:
        print("探测跳过：内核没起来", type(e).__name__)
        try:
            err = open(os.path.join(workdir, "err.log"), "rb").read()[:300]
        except Exception:
            err = b""
        proc.terminate()
        return {}

    op = urllib.request.build_opener(urllib.request.ProxyHandler({"http": "http://127.0.0.1:%d" % PROBE_PORT}))
    out = {}
    for nm in names:
        try:
            req = urllib.request.Request(api + "/proxies/P", data=json.dumps({"name": nm}).encode(),
                                         method="PUT", headers={"Content-Type": "application/json"})
            NOPROXY.open(req, timeout=6).read()
            time.sleep(0.3)
            # 同时做一次真实 HTTP 探测（通不通）
            working = False
            try:
                hr = urllib.request.build_opener(
                    urllib.request.ProxyHandler({"https": "http://127.0.0.1:%d" % PROBE_PORT}),
                    urllib.request.HTTPSHandler(context=__import__("ssl")._create_unverified_context()))
                rr = hr.open(urllib.request.Request("https://cp.cloudflare.com/generate_204",
                             headers={"User-Agent": "Mozilla/5.0"}), timeout=8)
                working = rr.status in (200, 204)
            except urllib.error.HTTPError as e:
                working = e.code in (200, 204)
            except Exception:
                working = False
            j = json.loads(op.open(PROBE_URL, timeout=12).read())
            if j.get("status") != "success":
                working = working
                out[nm] = ("unknown", False, "", working)
                continue
            isp = " ".join(filter(None, [j.get("isp"), j.get("org"), j.get("as")]))
            resi = bool(RESI.search(isp)) and not bool(DC.search(isp))
            out[nm] = (isp.strip(), resi, j.get("countryCode", ""), working)
            print("   %-8s %-4s %-42s %s" % (nm, j.get("countryCode", ""), isp.strip()[:42],
                                            "住宅" if resi else "机房"))
        except Exception:
            continue
    try:
        proc.terminate()
    except Exception:
        pass
    return out


def main():
    use_probe = "--probe" in sys.argv
    cands = []
    for u in SOURCES:
        cands += decode(fetch(u))
    seen, uniq = set(), []
    for l in cands:
        k = l.split("#")[0]
        if k not in seen:
            seen.add(k)
            uniq.append(l)
    print("去重:", len(uniq))

    with cf.ThreadPoolExecutor(max_workers=80) as ex:
        flags = list(ex.map(lambda l: tcp_ok(hostport(l)), uniq))
    alive = [l for l, ok in zip(uniq, flags) if ok][:TCP_LIMIT]
    print("TCP 存活（截断到 %d）: %d" % (TCP_LIMIT, len(alive)))

    # 生成 (name, link) 时同步过滤，避免名称与链接错位
    pairs, seen_names = [], set()
    for i, l in enumerate(alive):
        nm = "n%03d" % i
        if to_yaml(l, nm) is None:
            continue
        pairs.append((nm, l))
        seen_names.add(nm)
    print("可解析节点:", len(pairs))

    geo = {}
    if use_probe and pairs:
        workdir = tempfile.mkdtemp(prefix="probe-")
        geo = probe_isp(pairs[:PROBE_LIMIT], workdir)
        print("探测完成:", len(geo), "个")

    usable = [(n, l) for n, l in pairs if geo.get(n, (None, False, None, False))[3] or not geo]
    resi = [(n, l) for n, l in usable if geo.get(n, (None, False, None, False))[1]]
    others = [(n, l) for n, l in usable if not geo.get(n, (None, False, None, False))[1]]
    picked = resi[:MAX_RESI] + others[:max(0, MAX_NODES - min(len(resi), MAX_RESI))]
    picked = picked[:MAX_NODES]
    print("住宅 %d 个，入选合计 %d 个" % (min(len(resi), MAX_RESI), len(picked)))

    if not picked:
        print("没有可用节点，保持旧配置")
        return 1

    blocks, names = [], []
    for idx, (_, l) in enumerate(picked):
        nm = "n%03d" % idx
        y = to_yaml(l, nm)
        if y:
            blocks.append(y)
            names.append(nm)
    if not blocks:
        return 1

    groups = ('\nproxy-groups:\n  - name: PROXY\n    type: url-test\n'
              '    url: https://cp.cloudflare.com/generate_204\n    expected-status: "204"\n'
              '    interval: 300\n    tolerance: 100\n    lazy: true\n    max-fail: 3\n'
              '    proxies: [' + ", ".join('"%s"' % n for n in names) + ']\n'
              '  - name: 手动\n    type: select\n    proxies: ['
              + ", ".join('"%s"' % n for n in names) + ']\n\n')
    with open("proxy-config.yaml", "w", encoding="utf-8", newline="\n") as f:
        f.write(HEAD + "\n".join(blocks) + groups + TAIL_RULES)
    print("已生成 proxy-config.yaml，节点 %d（住宅 %d）" % (len(names), min(len(resi), MAX_RESI)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
