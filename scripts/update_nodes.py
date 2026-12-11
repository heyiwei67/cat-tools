# -*- coding: utf-8 -*-
"""
CI 用：抓免费节点 -> TCP 粗筛 -> 生成 proxy-config.yaml
在 GitHub Actions（境外网络）上运行，筛掉明显死掉的服务器。
"""
import base64
import concurrent.futures as cf
import json
import os
import re
import socket
import ssl
import sys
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
        ctx = ssl.create_default_context()
        with urllib.request.urlopen(urllib.request.Request(u, headers=UA), timeout=40, context=ctx) as r:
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


def main():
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

    blocks, names = [], []
    for i, l in enumerate(alive[:MAX_NODES]):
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
    print("已生成 proxy-config.yaml，节点:", len(names))
    return 0


if __name__ == "__main__":
    sys.exit(main())
