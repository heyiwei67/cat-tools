# cat-tools

一个自用的免费节点抓取/验证/发布工具集，以及 Windows 一键代理开关。

> ⚠️ 本仓库中的 `proxy-config.yaml` 含可用的节点凭据（服务器地址、UUID/密码）。仓库为公开状态时，任何拿到链接的人都能直接使用这些节点。若你不想被白嫖，请把仓库转为私有，或把节点配置放到独立私有仓库。

## 目录

| 路径 | 说明 |
|---|---|
| `scripts/update_nodes.py` | 抓取 → 去重 → TCP 粗筛 → 出口 ISP 探测（住宅优先）→ 真实可用性过滤 → 生成 `proxy-config.yaml` |
| `.github/workflows/update-nodes.yml` | 每 8 小时自动跑一次，配置变化则提交 |
| `proxy-config.yaml` | 生成的 Clash / mihomo 配置（供客户端订阅） |
| `phone.yaml` | 手机端订阅（多源 + 自动测速） |
| `cm.yaml` | 精简版配置（朋友用，节点少、启动快） |
| `v2.txt` | base64 编码的 v2rayNG 订阅 |
| `proxy-config.yaml` 的消费方 | Windows「网络开关」exe 的「检查更新」按钮会拉取该文件 |

## 脚本用法

```bash
# 只做 TCP 筛选（快）
python scripts/update_nodes.py

# 额外探测出口 ISP 并做真实 HTTP 可用性验证（慢，CI 用这个）
python scripts/update_nodes.py --probe
```

环境变量：

- `MIHOMO_BIN`：mihomo 内核路径，`--probe` 时必需（CI 里指向 `./mihomo`）

## 设计要点

- **零第三方依赖**：只用 Python 标准库，CI 不需要 `pip install`。
- **真实可用性优先**：TCP 通不代表能用，脚本会经每个节点真实请求
  `https://cp.cloudflare.com/generate_204`，只有拿到 200/204 的才入选。
- **住宅优先**：探测出口 ISP/ASN，命中 HiNet、KT、SoftBank 等家宽关键词的节点
  最多占 `MAX_RESI`（默认 10）个名额，其余用普通节点补满。
- **reality 完整性**：vless + reality 必须带 `pbk`（公钥）/`sid`，缺失直接丢弃，
  避免产出「看着有、实际连不上」的节点。
- **协议覆盖**：ss（含 SIP002 与 obfs 插件）、vless（ws/grpc/reality）、vmess、
  trojan、hysteria2。
- **失败即红**：配置校验失败会让 CI job 失败，不会把坏配置提交上去。

## 已知限制

- 免费节点池质量波动极大，某些时段「全部候选都不可用」，属正常现象。
- ip-api.com 免费额度有限（约 45 次/分钟），探测数量已在脚本里限制。
- 境外 runner 的可用性判断与国内网络环境存在差异，最终以本地验证为准。

## Windows 客户端

`网络开关.exe`（另一个仓库/发布包里）读取本仓库的 `proxy-config.yaml`：

- 点「检查更新」→ 拉取最新配置 → 自动重启内核
- 出问题先看 `http://127.0.0.1:9097/ui/` 的「代理」页
