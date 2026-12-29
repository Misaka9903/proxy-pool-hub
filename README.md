# Proxy Pool Hub（代理池中枢）

> 当前版本：**`v0.2.0`**

轻量、可自托管的代理池采集、校验、桥接与多端口出口调度工作台（除解析 YAML 的 `pyyaml` 外，前后端均为**零第三方依赖**），支持：

- **公开代理池治理**：多源定时采集、纯 `asyncio` 高并发**双重校验**（拦截 `HTTP 501` 伪造蜜罐与 TLS/MITM 劫持）、匿名度与出口归属（ISP / 移动 / 机房）识别。
- **订阅解析与 Mihomo 边车桥接**：支持 Clash / Mihomo YAML、Base64 与逐行 URI（含 `vmess` / `vless` / `trojan` / `ss` / `hysteria2` / `tuic` / `anytls` 及标准 HTTP/SOCKS），内置公告节点过滤、多订阅隔离去重、失败保留旧节点不覆盖及定期测速/更新。
- **自动自带 `mihomo`（`v1.19.35`）**：GHCR 多架构 Docker 镜像已内置 `mihomo`（`linux/amd64-compatible` 与 `linux/arm64`）；本机直跑或零构建模式缺失 `mihomo` 时也会自动从官方 Release 下载到 `data/bin/`（可通过 `RPP_AUTO_DOWNLOAD_MIHOMO=0` 关闭）。
- **双队列并行调度**：`public`（公开池）与 `sub`（订阅）独立队列并行测速，公开池 45 分钟 TTL，订阅节点不自动过期且支持一键「清理失效」防误删保护。
- **热生效多端口 HTTP/SOCKS5 网关**：每个端口自适应 `HTTP/HTTPS CONNECT` 与 `SOCKS5`，支持 `rotate` / `fastest` / `sticky` / `session` / `pinned`（可视化点选与详情一键「设为出口」），动态提供局域网 / 内网 / 容器名三行复制入口。
- **拉取前置代理（Scoped Fetch Proxy）**：独立全宽设置页，仅作用于拉取公开源与订阅链接，支持**失败自动回退**（指定节点 → 同订阅备用 → 其他订阅 → 直连）。
- **Pinned 主备故障转移**：锁定单节点的出口网关可勾选「主节点故障时自动备援」，主节点故障冷却时自动切至同来源/同地区最快节点，恢复后自动切回。
- **shadcn/ui 风格 Data Table**：左侧可折叠导航控制台、自然自适应列宽与按需拖拽（无回弹、带纵向分割线）、8 列漏斗多值/延迟上限筛选、表头排序、显示列开关、行操作下拉菜单及服务端分页。
- **异常告警与可选鉴权**：内置「通知与安全」页面，支持飞书 / 钉钉 / 企业微信 / Discord / 通用 Webhook 及 Telegram 告警（含连续失败阈值与冷却防刷屏）；可选开启 Web 面板登录密码（PBKDF2-SHA256 + HttpOnly Cookie）与出口端口 HTTP Basic / SOCKS5 账密鉴权（默认均关闭）。
- **一键清理失效/过期**：默认仅清理公开池的 `failed` + `expired` 僵尸节点并展示明细条数，保护用户订阅节点。

## 文档

- 完整架构与方案说明：[ARCHITECTURE.md](ARCHITECTURE.md)
- Docker 双网卡与 GHCR 部署说明：[DOCKER_DEPLOY.md](DOCKER_DEPLOY.md)

## 快速启动

### 方式 1：Docker（GHCR 成品镜像 · 推荐）

```bash
# 拉取并启动（内置 mihomo v1.19.35 与 pyyaml，支持 amd64 / arm64）
docker pull ghcr.io/niyouqianma/proxy-pool-hub:0.2.0
docker compose up -d
```

更多双网卡 / 零构建 / 环境变量说明见 [DOCKER_DEPLOY.md](DOCKER_DEPLOY.md)。

### 方式 2：本机直跑

双击 `启动代理池.bat`，或在终端执行：

```powershell
cd proxy-pool-hub
python main.py
```

常用参数：
- `--port 9000`：指定端口
- `--no-browser`：启动时不自动打开浏览器
- `--auto-run`：启动后立即运行一轮采集与探测

## 安全与质量提示

- 免费公开代理存活率较低且绝大多数为机房 IP，真正的住宅出口占比通常很少；如需稳定住宅 IP，请在 `sources.toml` 中接入合规的自有/付费源。
- 免费公开代理节点由第三方运营，**请勿用来传输账号密码、Cookie 或明文敏感数据**。
