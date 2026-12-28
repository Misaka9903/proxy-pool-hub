# Proxy Pool Hub（代理池中枢）

轻量、可自托管的代理池采集、校验、桥接与多端口出口调度工作台（除解析 YAML 的 `pyyaml` 外，前后端均为**零第三方依赖**），支持：

- **公开代理池治理**：多源定时采集、纯 `asyncio` 高并发**双重校验**（拦截 `HTTP 501` 伪造蜜罐与 TLS/MITM 劫持）、匿名度与出口归属（ISP / 移动 / 机房）识别。
- **订阅解析与 Mihomo 边车桥接**：支持 Clash / Mihomo YAML、Base64 与逐行 URI（含 `vmess` / `vless` / `trojan` / `ss` / `hysteria2` / `tuic` / `anytls` 及标准 HTTP/SOCKS），内置公告节点过滤、多订阅隔离去重、失败保留旧节点不覆盖及定期测速/更新。
- **双队列并行调度**：`public`（公开池）与 `sub`（订阅）独立队列并行测速，公开池 45 分钟 TTL，订阅节点不自动过期且支持一键「清理失效」防误删保护。
- **热生效多端口 HTTP/SOCKS5 网关**：每个端口自适应 `HTTP/HTTPS CONNECT` 与 `SOCKS5`，支持 `rotate` / `fastest` / `sticky` / `session` / `pinned`（可视化点选与详情一键「设为出口」），动态提供局域网 / 内网 / 容器名三行复制入口。
- **拉取前置代理（Scoped Fetch Proxy）**：仅作用于拉取公开源与订阅链接，不影响探测与出口网关。

## 文档

- 完整架构与方案说明：[ARCHITECTURE.md](ARCHITECTURE.md)
- Docker 双网卡部署说明：[DOCKER_DEPLOY.md](DOCKER_DEPLOY.md)

## 启动方式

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
