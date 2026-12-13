# jp-gateway — Render 免费容器日本家宽网关

基于 [vpngate-auto-sub](../vpngate-auto-sub)（形态二网关 + HTTPS 入口变体）
适配 Render 免费 web service：512MB、闲置休眠、只暴露 HTTPS/WebSocket、
无 TUN/NET_ADMIN、无 root 保证、文件系统不持久。

## 链路

```
Loon ──VLESS+WS+TLS──▶ Render 边缘 (域名:443, TLS 终止)
     ──明文 WS──▶ front.py ($PORT, 按 path 分流)
       ├─ /auto   ──▶ Mihomo listener 127.0.0.1:18081 ──▶ 自动切换组
       └─ /pinned ──▶ Mihomo listener 127.0.0.1:18082 ──▶ 钉死组 (fail-closed)
     ──OpenVPN 出站 (用户态 IP 栈)──▶ VPN Gate 日本家宽节点 ──▶ 网站
```

- 两个入口同域名同 443，靠 WS path + 不同 UUID 区分。
- 自动池：优选（收割实测存活、hosting=false）→ 备胎组（public-vpn 段）
  → REJECT，url-test/fallback 自动换班，IP 会漂移。
- 钉死：单节点 + REJECT 尾，节点死了直接断，绝不跳 IP；只在判死/
  下线/出口校验失败时换钉，日志打 `PINNED SWITCH`。
- DNS 经自动切换组解析（DoH `#自动切换`），与出口同国。

## 为什么不用 TUN

原版 harvest.py 用 openvpn 二进制测活，参考客户端要建内核隧道，所以
形态五要求 `NET_ADMIN` + `/dev/net/tun`。Mihomo 的 OpenVPN 出站走
用户态 IP 栈（`ip-stack.mode: auto` → MIPS，见 Mihomo 官方文档
config/proxies/openvpn），生产路径本来就不需要 TUN。本适配把测活也
换成 Mihomo 本身：候选节点全部放进一个临时 Mihomo 实例，逐个调
external-controller 的 delay API（强制真实 OpenVPN 握手 + 隧道内
HTTPS 请求），并发上限 4 护住 512MB；钉死候选再做一遍出口 IP
实测（api.ipify.org + ip-api 国家/hosting 校验），与原版一致。

安全纪律保留：节点配置按不可信输入处理，危险 OpenVPN 指令
（script-security/up/plugin/management 等）在字段提取前剔除；
只提取 server/port/cipher/auth/ca/cert/key 且逐个白名单校验后才进
YAML；清单只走 HTTPS；空收割不覆盖旧配置；新配置先 `mihomo -t`
校验再热重载（controller `PUT /configs?force=true`），重载失败由
supervisor 重启 Mihomo。VLESS listener 的 `allow-insecure: true`
是 Mihomo 官方为「上游有 nginx/caddy 做 TLS 终止」准备的开关——
这里上游是 Render 边缘，容器内只听 loopback 明文 WS。

## 文件

| 文件 | 作用 |
|---|---|
| `Dockerfile` | debian-slim + python3 + Mihomo v1.19.34（SHA-256 钉死校验），非 root 运行 |
| `entrypoint.sh` | exec supervisor |
| `app/supervisor.py` | PID 1：先起 Mihomo+front 开端口，后台收割，30 分钟一轮，崩溃自愈 |
| `app/front.py` | 单端口按 WS path 分流到两个 loopback 入口；`/healthz` 本地答 200 |
| `app/harvest_render.py` | 无 TUN 收割器（改编自仓库 harvest.py，单国 JP） |
| `app/build_clash.py` | 仓库脚本原样 vendored（仅缓存路径改到 `$DATA_DIR`） |
| `render.yaml` | Render Blueprint（free plan, Docker, healthCheckPath=/healthz） |
| `loon-nodes.example.txt` | Loon 节点行示例（官方语法，占位符） |

## 部署（Render）

1. 把本目录推到一个 GitHub 仓库（公开/私有均可，Render 能拉就行；
   仓库里没有任何密钥，UUID 只走环境变量）。
2. Render 控制台 New → Web Service → 选该仓库，Runtime 选 Docker，
   Plan 选 Free，区域选离日本近的（有 Singapore 选它，没有选
   Oregon/Frankfurt；出口是日本节点，区域只影响一跳延迟）。
   或用 Blueprint 直接导入 `render.yaml`。
3. 环境变量（必填两个，其余有默认值）：

   | 变量 | 说明 |
   |---|---|
   | `VLESS_UUID_AUTO` | 自动池入口 UUID，自己生成一个（`uuidgen`），当密码保管 |
   | `VLESS_UUID_PIN` | 钉死入口 UUID，另一个 |
   | `WS_PATH_AUTO` / `WS_PATH_PIN` | 默认 `/auto`、`/pinned`；改成随机路径可降低被扫概率，Loon 侧同步改 |
   | `HARVEST_INTERVAL_SEC` | 收割间隔，默认 1800 |
   | `TOP_N` / `CAND_MAX` | 优选池大小 8 / 每轮测活候选上限 24 |
   | `CONTROLLER_SECRET` | Mihomo controller 密钥（只听 loopback，可留空） |

   不设 UUID 也能跑：每 boot 随机生成并打进日志，但休眠唤醒后
   UUID 就变了，Loon 要重填——务必设。
4. 部署后看日志：`harvest done: ... pool=N pinned=<IP>` 和两条
   `client entry`（vless:// 链接）出现即池子就绪。
5. Loon 按 `loon-nodes.example.txt` 填节点（域名换 Render 域名、
   UUID 换上面两个），或直接导入日志里的 vless:// 链接
   （Loon 订阅支持 vless:// URI 一行一个）。

## 免费档的固有代价（先说清）

- **休眠**：闲置约 15 分钟休眠，唤醒约 1 分钟；唤醒后先用
  bootstrap/旧配置开端口，后台立刻收割，池子就绪前入口 REJECT，
  Loon 里重试一次即可。文件系统不持久：判活账本和钉死记录每次
  冷启动清零，钉死 IP 冷启动后可能换人——注册/登录类活开工前
  先连一次确认出口，活没干完别让它睡（保持连接即不睡）。
- **流量**：免费档每月带宽有限（以 Render 当期政策为准），全部
  流量都过它，别拿它刷视频。
- **出站端口**：VPN Gate 节点端口五花八门（多为高位 TCP/UDP）。
  若 Render 出站对高位端口有限制，池子会整轮判死——日志里
  `tested alive: 0/N` 连续出现就是这个信号，届时此路不通，
  回形态四（Worker 前置 + FlClash）或找真 VPS。
- **纪律**（与原项目一致）：重要账号/密码/支付永不走这条线；
  节点是陌生人家的电脑，只配侦察、比价、地区情报、注册前线
  这类短活；public-vpn 备胎 IP 被上万人共用，落到备胎组时
  出口质量按最差预期。

## 本地验证记录（2026-12-13）

- Mihomo v1.19.34 linux-amd64-compatible 官方 release 下载成功，
  SHA-256 `2763f5b4…efe06` 已钉进 Dockerfile。
- `py_compile` 全部脚本通过；危险指令剔除单测通过。
- bootstrap 与完整池配置（合成节点）均过 `mihomo -t`。
- supervisor 本地整链启动：`/healthz` 200，`/auto`、`/pinned`
  WS upgrade 均 101，未知 path 404；controller 热重载 204。
  （首测发现 VLESS 明文 listener 必须加 `allow-insecure: true`，
  已修。）
- batch delay 测活对不可达假节点正确判死不挂死。
- 本机出口拉不到 vpngate.net 清单（连接被重置），真实收割与
  日本出口未在本地验证——部署后以 Render 日志 `harvest done`
  和 Loon 连上后查出口 IP 为准。
- 本机无 Docker，镜像构建未本地验证；Dockerfile 步骤均为
  标准写法，Render 构建日志是最终判据。
