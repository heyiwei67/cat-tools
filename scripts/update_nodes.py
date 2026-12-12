# -*- coding: utf-8 -*-
"""
抓免费节点 -> TCP 粗筛 -> 【可选】经 mihomo 逐个探测出口 ISP -> 住宅 IP 优先 -> 生成 proxy-config.yaml
用法:
  python update_nodes.py            # 只做 TCP 筛选
  python update_nodes.py --probe    # 额外探测 ISP，住宅优先
环境变量:
  MIHOMO_BIN   内核路径（默认 D:\\Clash Verge\\verge-mihomo.exe）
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
    "https://gh-proxy.com/https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt",
    "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list.txt",
    "https://raw.githubusercontent.com/mahdibland/ShadowsocksAggregator/master/Eternity.txt",
]
UA = {"User-Agent": "Mozilla/5.0 Chrome/131"}
MAX_NODES = 25
MAX_RESI = 10
PROBE_PORT = 7895
PROBE_API = 7896

RESI = re.compile(r"(?i)(hinet|chunghwa|中华电信|cht|so-net|ocn|biglobe|plala|ntt|kddi|softbank|au one|nuro|"
                  r"kt corp|korea telecom|sk broadband|lg u\+|hkt|hkbn|pccw|netvigator|singtel|starhub|"
                  r"comcast|verizon|at&t|spectrum|cox|centurylink|vodafone|telecom italia|fastinfo|"
                  r"deutsche telekom|1&1|ziggo|kpn|telenor|telstra|optus|chinanet|unicom|cmcc)")
DC = re.compile(r"(?i)(gthost|vultr|digitalocean|linode|ovh|hetzner|contabo|阿里云|腾讯云|aliyun|tencent|"
                r"amazon|aws|google|azure|cloud|hosting|server|datacenter|data center|m247|choopa|leaseweb)")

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
    return [l.strip() for l in txt.splitlines()
            if l.strip().startswith(("ss://", "vless://", "trojan://"))]


def hostport(link):
    try:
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


def to_yaml(link, name):
    link = link.split("#")[0]
    try:
        if link.startswith("ss://"):
            ui, _, hp = link[5:].rpartition("@")
            try:
                dec = base64.b64decode(ui + "=" * (-len(ui) % 4)).decode()
            except Exception:
                dec = urllib.parse.unquote(ui)
            m, _, pw = dec.partition(":")
            h, _, p = hp.partition(":")
            return ('  - name: "%s"\n    type: ss\n    server: "%s"\n    port: %s\n    cipher: "%s"\n'
                    '    password: "%s"\n    udp: true\n') % (name, h, p, m, pw.replace('"', "'"))
        if link.startswith("vless://"):
            u = urllib.parse.urlsplit("//" + link[8:])
            q = dict(urllib.parse.parse_qsl(u.query))
            tls = q.get("security", "none")
            net = q.get("type", "tcp")
            out = ('  - name: "%s"\n    type: vless\n    server: "%s"\n    port: %s\n    uuid: "%s"\n'
                   '    network: "%s"\n    tls: %s\n    udp: true\n') % (
                name, u.hostname, u.port or 443, u.username, net,
                "true" if tls in ("tls", "reality") else "false")
            if tls in ("tls", "reality"):
                out += '    servername: "%s"\n    client-fingerprint: chrome\n' % (q.get("sni") or u.hostname)
            if net == "ws":
                out += '    ws-opts:\n      path: "%s"\n      headers:\n        Host: "%s"\n' % (
                    q.get("path", "/"), q.get("host") or u.hostname)
            return out
        if link.startswith("trojan://"):
            u = urllib.parse.urlsplit("//" + link[9:])
            q = dict(urllib.parse.parse_qsl(u.query))
            return ('  - name: "%s"\n    type: trojan\n    server: "%s"\n    port: %s\n    password: "%s"\n'
                    '    sni: "%s"\n    udp: true\n') % (name, u.hostname, u.port or 443, u.username,
                                                       q.get("sni") or u.hostname)
    except Exception:
        return None
    return None


def probe_isp(links, workdir):
    """经 mihomo 逐个节点查出口 ISP，返回 {link: (isp, is_residential)}"""
    mihomo = os.environ.get("MIHOMO_BIN", r"D:\Clash Verge\verge-mihomo.exe")
    if not os.path.exists(mihomo):
        print("探测跳过：找不到内核 " + mihomo)
        return {}

    blocks, names = [], []
    for i, l in enumerate(links[:30]):
        nm = "p%02d" % i
        y = to_yaml(l, nm)
        if y:
            blocks.append(y)
            names.append(nm)
    if not blocks:
        return {}

    cfg = ("mixed-port: %d\nexternal-controller: 127.0.0.1:%d\nmode: rule\nlog-level: error\n"
           "dns:\n  enable: false\n\nproxies:\n%s\n\nproxy-groups:\n  - name: P\n    type: select\n"
           "    proxies: [%s]\n\nrules:\n  - MATCH,P\n") % (
        PROBE_PORT, PROBE_API, "\n".join(blocks), ", ".join('"%s"' % n for n in names))
    cfg_path = os.path.join(workdir, "probe.yaml")
    with open(cfg_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(cfg)

    proc = subprocess.Popen([mihomo, "-d", workdir, "-f", cfg_path],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(6)
    api = "http://127.0.0.1:%d" % PROBE_API
    try:
        urllib.request.urlopen(api + "/version", timeout=5).read()
    except Exception:
        print("探测跳过：内核没起来")
        proc.terminate()
        return {}

    op = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": "http://127.0.0.1:%d" % PROBE_PORT}))
    out = {}
    for n, l in zip(names, links[:30]):
        try:
            req = urllib.request.Request(api + "/proxies/P", data=json.dumps({"name": n}).encode(),
                                         method="PUT", headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=6).read()
            time.sleep(0.3)
            r = op.open("http://ip-api.com/json/?fields=status,countryCode,isp,org,as", timeout=12)
            j = json.loads(r.read())
            isp = (j.get("isp") or "") + " " + (j.get("org") or "") + " " + (j.get("as") or "")
            if j.get("status") != "success":
                continue
            resi = bool(RESI.search(isp)) and not bool(DC.search(isp))
            out[l] = (isp.strip(), resi, j.get("countryCode", ""))
            print("   %s %-6s %-40s %s" % (n, j.get("countryCode", ""), isp.strip()[:40],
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
    alive = [l for l, ok in zip(uniq, flags) if ok]
    print("TCP 存活:", len(alive))

    geo = {}
    if use_probe and alive:
        workdir = tempfile.mkdtemp(prefix="probe-")
        geo = probe_isp(alive, workdir)
        resi = [l for l in alive if geo.get(l, (None, False))[1]]
        print("住宅节点:", len(resi))

    # 排序：住宅优先，其次原顺序
    def rank(l):
        g = geo.get(l)
        if not g:
            return 2
        return 0 if g[1] else 1
    ordered = sorted(alive, key=rank)
    resi_count = sum(1 for l in ordered if geo.get(l, (None, False))[1])
    picked = ordered[:max(MAX_NODES, min(len(ordered), MAX_RESI + MAX_NODES))]
    picked = picked[:MAX_NODES]

    blocks, names = [], []
    for i, l in enumerate(picked):
        nm = "n%03d" % i
        y = to_yaml(l, nm)
        if y:
            blocks.append(y)
            names.append(nm)
    if not blocks:
        print("没有可用节点，保持旧配置")
        return 1

    groups = ('\nproxy-groups:\n  - name: PROXY\n    type: url-test\n'
              '    url: https://cp.cloudflare.com/generate_204\n    expected-status: "204"\n'
              '    interval: 300\n    tolerance: 60\n    lazy: true\n    max-fail: 3\n'
              '    proxies: [' + ", ".join('"%s"' % n for n in names) + ']\n'
              '  - name: 手动\n    type: select\n    proxies: ['
              + ", ".join('"%s"' % n for n in names) + ']\n\n')
    out = HEAD + "\n".join(blocks) + groups + TAIL_RULES
    with open("proxy-config.yaml", "w", encoding="utf-8", newline="\n") as f:
        f.write(out)
    print("已生成 proxy-config.yaml，节点 %d（其中住宅 %d）" % (len(names), min(resi_count, len(names))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
