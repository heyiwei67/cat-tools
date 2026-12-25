# cat-tools（公开部分）

这里只放**不含凭据**的公开内容：工具脚本与说明。

> 节点订阅配置（`proxy-config.yaml` / `phone.yaml` / `cm.yaml` / `v2.txt`）含节点登录凭据，已移到**私有仓库** `heyiwei67/cat-tools-private` 保存，不再在本仓库公开。

## 目录

| 路径 | 说明 |
|---|---|
| `scripts/update_nodes.py` | 抓取免费公开订阅源 → 去重 → TCP 粗筛 → 出口 ISP/延迟探测（住宅优先）→ 生成 Clash/mihomo 配置 |
| `README.md` | 本说明 |

## 脚本用法

```bash
# 只做 TCP 筛选（快）
python scripts/update_nodes.py --out proxy-config.yaml

# 额外做真实 HTTP 可用性验证 + 住宅优先（慢，需 mihomo 内核）
MIHOMO_BIN=./mihomo python scripts/update_nodes.py --probe --out proxy-config.yaml
```

环境变量：

- `MIHOMO_BIN`：mihomo 内核路径（`--probe` 时使用）

## 说明

- 脚本只依赖 Python 标准库；需要 Python 3.10+。
- 仅使用公开分享的免费订阅源；节点质量/可用性波动大，请自行判断使用场景。
- 历史版本、自动化 Workflow、Windows「网络开关」客户端与节点配置都保留在私有仓库。