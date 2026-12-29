# 住宅代理池（Residential Proxy Pool）架构与方案文档

> **脱敏说明**：本文档仅包含程序架构、技术方案、接口契约与通用配置示例，**不包含任何真实订阅链接、Token、UUID、节点密码或私有鉴权信息**。示例中使用 `<SUBSCRIPTION_URL>`、`<PASSWORD>`、`<LAN_IP>`、`<INTERNAL_IP>` 等占位符替代。

---

## 1. 项目定位与设计目标

**Residential Proxy Pool** 是一个轻量、可自托管的代理池采集、校验、桥接与多端口出口调度工作台，面向以下场景：

1. **公开代理池治理**：从公开 JSON / CSV / TXT 源定时采集，经**双重校验**拦截蜜罐与中间人（MITM）节点，并识别出口 IP 的住宅 / ISP / 移动 / 机房属性。
2. **加密订阅统一接入**：解析 Clash / Mihomo YAML、Base64 与逐行 URI（含 `vmess` / `vless` / `trojan` / `ss` / `hysteria2` / `tuic` / `anytls` 及标准 HTTP/SOCKS），通过内置 `mihomo` 边车转为统一的本地混合代理口。
3. **隔离与精细化出口**：公开池与订阅节点在存储和默认网关上严格隔离；支持无限**热生效**新增/编辑/启停/锁定多个本地代理端口，每个端口同时自适应 `HTTP/HTTPS CONNECT` 与 `SOCKS5`。
4. **零重依赖、低维护成本**：除解析 YAML 所需的 `pyyaml` 外，前后端均为零第三方依赖（Python 标准库 + 原生 HTML/CSS/JS），可在 Windows 本机或 Linux Docker（含无 AVX2 老 CPU）直接运行。

---

## 2. 总体架构

```mermaid
flowchart TB
  subgraph Client["外部调用方"]
    LAN["局域网设备 / macvlan 容器\n(<LAN_IP>:1808x)"]
    INT["同网桥内部容器\n(<INTERNAL_IP>:1808x / <CONTAINER_NAME>:1808x)"]
    WEB["浏览器管理端\nhttp://<HOST>:8765"]
  end

  subgraph App["Residential Proxy Pool (Python 3.11+)"]
    HTTP["Web / REST Server\n(ThreadingHTTPServer · server.py)"]
    MGR["双队列调度中心\n(PoolManager · scheduler.py)"]
    LANE_PUB["公开池队列 (public)"]
    LANE_SUB["订阅队列 (sub)"]
    FP["前置代理路由\n(Scoped Fetch Proxy)"]
    SRC["公开源采集器\n(sources.py)"]
    SUB["订阅解析器\n(subscriptions.py)"]
    PROBE["异步双重校验探测引擎\n(asyncio · prober.py)"]
    GW["热生效多端口网关\n(asyncio · gateways.py)"]
    DB[("SQLite WAL\n(db.py)")]
  end

  subgraph Sidecar["Mihomo 边车进程"]
    MH["mihomo\n(127.0.0.1:29000+ mixed)"]
    CTRL["热重载控制口\n(127.0.0.1:28990+)"]
  end

  subgraph Upstream["外部上游"]
    FEEDS["公开代理源 / 订阅 URL"]
    ENC["加密节点\n(vmess/vless/trojan/ss/hy2/tuic/anytls)"]
    PLAIN["明文代理节点\n(http/https/socks4/socks5)"]
  end

  WEB --> HTTP
  HTTP --> MGR
  HTTP --> DB
  HTTP --> GW

  MGR --> LANE_PUB
  MGR --> LANE_SUB
  LANE_PUB --> SRC
  LANE_PUB --> PROBE
  LANE_SUB --> SUB
  LANE_SUB --> PROBE

  SRC --> FP --> FEEDS
  SUB --> FP
  SUB --> MH
  MGR --> CTRL
  MH --> ENC

  PROBE --> PLAIN
  PROBE --> MH
  PROBE --> DB

  LAN --> GW
  INT --> GW
  GW --> DB
  GW --> PLAIN
  GW --> MH
```

---

## 3. 目录结构与模块职责

```text
residential-proxy-pool/
├── main.py                  # 启动入口：CLI 参数解析、环境变量读取、启动 Web/调度/网关
├── sources.toml             # 统一配置：并发/超时/双重校验参数 + 25 个来源定义（12 个默认启用）
├── 启动代理池.bat            # Windows 一键启动脚本
├── Dockerfile               # 生产镜像（内置 mihomo linux-amd64-compatible）
├── docker-compose.yml       # 零构建 Compose 部署（双网卡 macvlan + proxy_internal）
├── entrypoint.sh            # 容器启动脚本（自动授权 mihomo、按需安装 pyyaml 到持久目录）
├── DOCKER_DEPLOY.md         # Docker 部署说明
├── ARCHITECTURE.md          # 本文档（脱敏架构与方案说明）
├── proxy_pool/
│   ├── models.py            # 数据模型与协议白名单（PLAIN_PROTOCOLS / ENCRYPTED_PROTOCOLS）
│   ├── config.py            # sources.toml 加载、校验、热重载与来源启用状态回写
│   ├── db.py                # SQLite WAL 存储、Schema 迁移、部分唯一索引、筛选/统计/清理
│   ├── sources.py           # 公开代理源采集器（json / csv / text / file_json）
│   ├── subscriptions.py     # 订阅解析器（Clash YAML / Base64 / URI，含公告节点过滤）
│   ├── mihomo_bridge.py     # mihomo 边车生命周期管理、端口分配、配置生成与热重载
│   ├── prober.py            # 纯 asyncio 三阶段探测器 + 批量 IP 归属/住宅属性识别
│   ├── gateways.py          # 热生效多端口 HTTP/SOCKS5 自适应转发网关
│   ├── scheduler.py         # 双队列任务调度、订阅自动维护、前置代理、回滚保护与导出
│   └── server.py            # ThreadingHTTPServer REST API + 静态资源 + 网卡地址自动发现
└── web/
    ├── index.html           # 三栏工作台与三标签页结构（代理池 / 出口网关 / 订阅管理）
    ├── styles.css           # 浅色/深色主题、自适应网格卡片、列宽拖拽与状态色系统
    └── app.js               # 原生 JS 状态同步、一键筛选、双队列进度、弹窗选择器、剪贴板兜底
```

运行期数据位于 `data/`（默认被 `.dockerignore` 排除）：
- `data/pool.sqlite3`：代理库、历史探测、订阅、网关、KV 设置、日志
- `data/exports/`：自动导出的 `proxies.txt` / `proxies.json` / `proxies.csv`
- `data/mihomo/`：`mihomo` 动态生成的 `config.yaml` 与 `mihomo.log`
- `data/bin/`：可选本地 `mihomo` / `mihomo.exe` 二进制放置目录
- `data/pydeps/`：Docker 零构建模式下持久化的 `pyyaml` 依赖

---

## 4. 核心技术方案详解

### 4.1 协议与来源统一建模

在 `proxy_pool/models.py` 中集中定义协议分类，所有模块（解析、探测、桥接、网关、前置代理）动态引用同一份白名单：

- **明文协议（`PLAIN_PROTOCOLS`）**：`http`、`https`、`socks4`、`socks5`（可直连探测与转发）。
- **加密协议（`ENCRYPTED_PROTOCOLS`）**：`vmess`、`vless`、`trojan`、`ss`、`hysteria2`、`tuic`、`anytls`（需经 `mihomo` 边车桥接）。

### 4.2 公开源采集与订阅解析

1. **公开源采集（`sources.py`）**：
   - 默认内置 25 个配置项（12 个公开免费源默认启用，13 个备用/模板/本地夹具默认停用）。
   - 兼容 `json`、`csv`、`text`、`file_json` 四种格式，支持 GeoNode `protocols` 数组、`ip:port:Country` 后缀以及 `"HTTP/HTTPS"` 斜杠合并协议字段。
   - 按来源配置 `min_interval_seconds`、`max_requests_per_round`、`max_per_source`，避免单源淹没探测队列。
2. **订阅解析（`subscriptions.py`）**：
   - 支持 **Clash / Mihomo YAML**、**Base64 通用订阅**、**逐行 URI 列表**，也支持一次粘贴多条订阅 URL 批量导入。
   - 订阅名可留空：单条自动按域名或 Clash 首个 `proxy-groups` 名称命名。
   - 自动识别并跳过机场公告/提示节点（如包含「剩余流量」「距离下次重置」「套餐到期」「官网」「建议：」「公告」等关键字）。
   - **支持订阅失败回滚保护（防覆盖）**：刷新已有订阅时，若拉取超时、返回 5xx/HTML 错误页或解析出 `0` 条有效节点：
     - **不删除、不清空原有节点**，也不覆盖原有的订阅 URL；
     - 若全部订阅更新失败，**不触发 `mihomo` 重载**，保障线上转发不中断；
     - 在订阅状态与返回值中明确标记 `已保留原有 N 个节点不覆盖`（`preserved_count`）。

### 4.3 三阶段「双重校验」与住宅/ISP 识别

免费公开代理中存在大量伪造 `httpbin.org` 返回 `200 OK`、实则对真实目标返回 `HTTP 501` 的蜜罐节点，以及劫持证书的 MITM 节点。探测器（`prober.py`）采用 `asyncio` 高并发（默认 `concurrency = 60`）三阶段校验：

```mermaid
sequenceDiagram
  participant P as 探测器 (prober.py)
  participant X as 候选代理 (或 mihomo 桥接口)
  participant S1 as ip-api.com (HTTP)
  participant S2 as cloudflare.com/cdn-cgi/trace (HTTPS)
  participant S3 as httpbin.org/get?show_env=1 (HTTP)

  P->>X: 第 1 关：探测连通性
  X->>S1: 请求出口 IP / 地区 / ISP / ASN / hosting / mobile
  alt 超时或 HTTP 501 / 409 / 无有效 IP
    S1-->>P: 判定 failed
  else 通过
    S1-->>P: 记录出口 IP 与归属元数据
    P->>X: 第 2 关：建立 HTTPS CONNECT 隧道
    X->>S2: 严格 TLS 证书校验（禁止 skip-verify）
    alt 证书错误 (MITM) / 断连 / 超时
      S2-->>P: 判定 failed (dual-check error)
    else 通过
      S2-->>P: 以真实 HTTPS RTT 作为延迟，判定 valid
      opt 第 3 关（可选、非阻塞）
        P->>X: 匿名度头检查
        X->>S3: 比对本机出口 IP 与代理转发头
        S3-->>P: 标记 elite / anonymous / transparent（失败不影响 valid）
      end
    end
  end
```

- **住宅 / ISP / 移动 / 机房分类**：综合 `ip-api.com` 的 `mobile`、`hosting` 字段与常见云厂商/机房关键字（AWS、GCP、Azure、DigitalOcean、Hetzner、OVH、Vultr、Cloudflare 等）进行启发式归类。
- **批量归属补全**：针对缺失归属信息的有效出口 IP，通过 `ip-api.com/batch`（每批 100 IP）查询并写入 `ip_cache` 持久化缓存。

### 4.4 双队列并行调度与差异化生命周期

为解决「公开池流水线执行期间无法同时测速订阅节点」的问题，`scheduler.py` 采用**双独立任务队列**（`public` + `sub`）配合独立的单节点测试通道：

| 队列 / 通道 | 承担任务 | 互斥范围 |
|---|---|---|
| **`public` 队列** | 自动流水线、验证全部、公开池定时调度、选中公开节点验证 | 仅与 `public` 队列互斥；运行流水线时**仅当存在加密源才同步 `mihomo`**，不打断 `sub` 测速 |
| **`sub` 队列** | 立即测速全部订阅、订阅定时测速/更新、导入/刷新后自动测速、选中订阅节点验证 | 仅与 `sub` 队列互斥，可与 `public` 队列**真正并行** |
| **单行测试通道** | 表格行内「测试」/ 详情栏「测试」 | 独立事件循环，不抢任何队列锁，且不触发失败自动删除 |

**「验证选中」自动分流**：混合勾选公开池与订阅节点时，自动拆分为两批分别投递 `public` 与 `sub` 队列并行执行。

**节点生命周期差异化设计**（`db.py`）：
- **公开池节点（`origin = 'public'`）**：验证通过后默认 **45 分钟 TTL**，过期标记为 `expired`；连续失败达 `max_fail_before_remove`（默认 `5` 次）自动删除。
- **订阅节点（`origin = 'subscription'`）**：参考 Clash / v2rayN 行为——通过后 `expires_at = NULL` **不自动过期**，且**不会因连续失败被自动删除**；由「订阅自动维护」按周期测速（默认每 `60` 分钟）与更新（默认每 `24` 小时）。
- **手动清理失效保护**：「清理失效」按钮默认**仅清理公开池 `failed` 节点**；仅在用户主动切换至某订阅视图时才清理该订阅的失效节点，并自动弹窗 `dry_run` 数量确认。

### 4.5 Mihomo 边车桥接方案（`mihomo_bridge.py`）

- 自动按优先级查找二进制：`sources.toml` 指定路径 → `data/bin/mihomo(.exe)` → 项目目录 → `/usr/local/bin/mihomo` → `PATH`。
- 为每个含 `raw_config` 的加密节点分配**稳定本地端口**（`127.0.0.1:29000+`，类型 `mixed`），并优先复用数据库已保存的 `bridge_port`。
- 对未显式设置 `skip-cert-verify` 的非 Reality `trojan` / `hysteria2` / `vless` / `tuic` / `anytls` 节点默认补齐 `skip-cert-verify: true`，对齐主流客户端行为。
- 配置开启 `ipv6: true` 与国内 DNS 解析（`223.5.5.5` / `119.29.29.29`）。
- 运行时新增/刷新订阅优先走 `external-controller` 的 `PUT /configs?force=true` **热重载**；异常退出时捕获 `mihomo.log` 末尾 240 字符直接回传前端显示。
- **硬件兼容提示**：针对无 AVX2 / AMD64-v3 指令集的老款 x86 CPU（如 Intel Xeon E3-1260L 等），Docker 镜像应选用 `mihomo-linux-amd64-compatible-*` 版本。

### 4.6 热生效多端口出口网关（`gateways.py`）

- **独立事件循环线程**：新增、修改、启停、删除端口直接调用 `asyncio.start_server()` / `server.close()` **秒级热生效**，既不重启服务也不触碰 `mihomo`。
- **单端口双协议自适应**：读取客户端首字节，若为 `0x05` 走 `SOCKS5`（兼容无认证与 RFC 1929 账密认证），否则走 `HTTP/HTTPS CONNECT`。
- **5 种调度模式**：
  - `rotate`：轮询换 IP
  - `fastest`：从延迟最低的 Top 5 节点中随机挑选
  - `sticky`：粘性固定，故障或到期自动切换不同出口 IP
  - `session`：按会话粘性（从 HTTP Basic `Proxy-Authorization` 或 SOCKS5 用户名提取会话 ID，实现「1 会话 = 1 固定 IP」）
  - `pinned`：锁定单一指定节点（支持弹窗按订阅/搜索可视化点选，或从代理详情一键 **「设为出口」**）
- **定时换 IP 与手动换 IP**：`rotate_interval_minutes > 0` 自动切换不同出口 IP；卡片支持一键「换 IP」与端到端 HTTP+HTTPS「测试」。
- **监听地址与三地址复制**：支持环境变量 `RPP_GATEWAY_LISTEN_HOST=0.0.0.0` 全网卡监听；`GatewayRuntime` 独立保存实际 `bind_host`，避免状态刷新覆盖。后端自动扫描 `/proc/net/fib_trie` 动态生成 **`局域网 (192.x)` / `内网 (172.x)` / `容器名`** 三行复制入口（每行提供 `HTTP` 与 `SOCKS5` 一键复制）。

### 4.7 拉取前置代理（Scoped Fetch Proxy）

- 存储在 `kv_settings`（键 `fetch_proxy`），**仅作用于「拉取公开代理源」和「拉取其他订阅 URL」**，不影响系统全局、节点探测或出口网关。
- 支持三种模式：`direct`（直连）、`subscription`/`node`（先选订阅筛选节点，再选自动最快或指定单节点，带状态颜色点）、`custom`（自定义 `http://` 或 `socks5://` 地址）。
- **防死锁设计**：刷新前置代理自身所属订阅时自动回退直连；前置代理拉取失败时记录警告并尝试直连回退。

---

## 5. 数据模型（SQLite WAL）

启用 `WAL` 日志模式与 `synchronous=NORMAL`，通过 `threading.RLock()` 保证双队列及 HTTP 多线程安全写入。

| 表名 | 核心用途 | 关键索引 / 约束 |
|---|---|---|
| `proxies` | 存储公开代理与订阅节点、状态、出口 IP、延迟、匿名度、归属/住宅属性、`raw_config`、`bridge_port`、`expires_at` | **部分唯一索引**：<br>• `uq_proxies_public`：`(protocol, host, port)` 全局去重（仅限公开池）<br>• `uq_proxies_sub`：`(source_id, protocol, host, port, COALESCE(node_name,''))` 按订阅隔离，避免多订阅同域名端口互相覆盖 |
| `probe_history` | 单代理验证历史（保留最近 20 条） | 外键级联删除 `ON DELETE CASCADE` |
| `source_runs` | 公开来源最近采集结果与拒绝统计 | `source_id` 主键 |
| `ip_cache` | 出口 IP 的 ASN / ISP / hosting / mobile 缓存 | `ip` 主键 |
| `subscriptions` | 订阅名称、URL、启用状态、最近刷新结果 | `name` 唯一 |
| `gateways` | 多端口出口配置（监听地址/端口、模式、过滤条件、`pinned_proxy_id`、`rotate_interval_minutes`） | `listen_port` 唯一 |
| `kv_settings` | 持久化运行配置（`fetch_proxy`、`sub_schedule`） | `key` 主键 |
| `logs` | 实时运行日志（自动滚动保留最近 2000 条） | 自增 ID 增量拉取 |

---

## 6. REST API 清单

| 方法 | 路径 | 说明 |
|---|---|---|
| `GET` | `/api/state` | 全局统计、调度器状态、双队列 `lanes.public`/`lanes.sub`、`mihomo` 与前置代理摘要 |
| `GET` | `/api/sources` | 来源配置、数据库来源统计、订阅列表及顶部动态分类按钮数据（来源/协议/前 30 地区） |
| `GET` | `/api/sources/raw` | 读取 `sources.toml` 原文 |
| `GET` | `/api/proxies` | 分页筛选（支持 `q`、`origin`、`protocol`、`status`、`anonymity`、`residential`、`source`、`country`） |
| `GET` | `/api/proxies/{id}` | 单代理完整字段与最近 20 次验证历史 |
| `GET` | `/api/logs` | 增量日志拉取（`after_id`、`limit`） |
| `GET` | `/api/export` | 导出 `txt` / `json` / `csv`（`scope=valid\|filtered`） |
| `GET` | `/api/gateways` | 全部网关实时状态、`mihomo` 状态、筛选元数据（含 `pinned_nodes`）与动态 `endpoints` |
| `GET` | `/api/subscriptions` | 订阅列表、`mihomo` 状态与自动维护计划 `schedule` |
| `GET` | `/api/mihomo/status` | `mihomo` 边车运行状态 |
| `GET` | `/api/fetch-proxy` | 前置代理配置及可用订阅/节点清单 |
| `POST` | `/api/proxies/test` | 单节点即时测速（不抢队列锁） |
| `POST` | `/api/proxies/clear-failed` | 按范围清理 `failed` 节点（默认 `origin=public`，支持 `dry_run`） |
| `POST` | `/api/actions/run` | 启动公开池自动流水线（`public` 队列） |
| `POST` | `/api/actions/verify-selected` | 按来源自动分流到 `public` / `sub` 队列验证选中节点 |
| `POST` | `/api/actions/verify-all` | 启动验证全部（`public` 队列） |
| `POST` | `/api/actions/cancel` | 取消任务（`lane`: `public` \| `sub` \| `all`） |
| `POST` | `/api/scheduler/start` / `stop` | 启停公开池定时调度 |
| `POST` | `/api/sources/toggle` / `raw` / `reload` | 启停来源、保存并重载 `sources.toml` |
| `POST` | `/api/logs/clear` | 清空日志 |
| `POST` | `/api/gateways` / `update` / `start` / `stop` / `rotate` / `test` / `delete` | 出口网关全生命周期热管理 |
| `POST` | `/api/subscriptions/import` | 单条或批量导入订阅（支持 URL 或文本内容） |
| `POST` | `/api/subscriptions/refresh` / `refresh-all` | 刷新单条/全部在线订阅（含失败保留旧节点保护） |
| `POST` | `/api/subscriptions/probe-all` | 在 `sub` 队列测速全部订阅节点 |
| `POST` | `/api/subscriptions/schedule` | 保存订阅自动测速（分钟）/ 自动更新（小时）周期 |
| `POST` | `/api/subscriptions/delete` | 删除订阅及其节点并同步 `mihomo` |
| `POST` | `/api/mihomo/restart` | 手动同步/重载 `mihomo` 边车 |
| `POST` | `/api/fetch-proxy` / `fetch-proxy/test` | 保存或实测拉取前置代理 |

---

## 7. Web 工作台设计亮点

- **三栏布局**：左侧来源管理（含可点击协议小标签）+ 中间三标签页（代理池 / 出口网关 / 订阅管理）+ 右侧代理详情与实时日志。
- **一键分类按钮条**（减少下拉与手填）：
  1. 来源行：`全部` / `公开池` / 每条订阅独立按钮 / `仅可用` / `住宅/ISP`
  2. 协议行：`全部协议` + 各协议实时计数按钮
  3. 地区行：`全部地区` + 前 30 个国家/地区（中文名 + ISO 代码 + 数量）
- **表格体验**：列宽支持鼠标拖拽并持久化到 `localStorage`（双击恢复默认）、行内「测试」/「复制」、工具栏「复制选中 (N)」、局域网纯 HTTP 环境内置 `textarea + execCommand('copy')` 剪贴板兜底。
- **可视化选择器**：新增/编辑出口网关的「协议 / 国家 / 来源 / 锁定单节点」与「前置代理设置」均采用点击变绿按钮，避免记忆 ID 或手填代码。
- **一键「设为出口」**：代理详情右上角可直接为当前节点分配空闲 `1808x` 锁定端口并跳转「出口网关」；已存在时显示 `查看出口 :1808x` 并直接跳转。
- **双队列实时进度**：当 `public` 与 `sub` 并行运行时，自动展开独立的绿色订阅队列进度条与单独取消按钮。

---

## 8. Docker 双网卡部署方案

当宿主机所在路由器开启了透明代理（如 Nikki / OpenClash）且需要将代理池流量单独排除（避免节点探测双跳浪费流量）时，推荐 **`macvlan` + 内部 `bridge` 双网卡**架构：

```yaml
services:
  residential-proxy-pool:
    image: python:3.11-slim
    container_name: residential-proxy-pool
    restart: unless-stopped
    working_dir: /app
    command: ["sh", "/app/entrypoint.sh"]
    environment:
      - TZ=Asia/Shanghai
      - RPP_HOST=0.0.0.0
      - RPP_PORT=8765
      - RPP_GATEWAY_LISTEN_HOST=0.0.0.0
      - PYTHONPATH=/app/data/pydeps
      - PYTHONUNBUFFERED=1
    volumes:
      - ./:/app:rw
    networks:
      docker_lan_net:
        ipv4_address: <LAN_IP>        # 如 192.168.x.70（在路由器按源 IP 设直连绕过）
      proxy_internal:
        ipv4_address: <INTERNAL_IP>   # 如 172.30.0.x（internal: true，供内部容器互通）

networks:
  docker_lan_net:
    external: true
  proxy_internal:
    external: true
```

### 网络互通矩阵

| 访问来源 | 推荐地址 | 说明 |
|---|---|---|
| 局域网电脑 / 手机 | `<LAN_IP>:8765` / `1808x` | 直连 `macvlan` 独立 IP |
| 其他 `macvlan` 容器 | `<LAN_IP>:1808x` | 同二层网段直通 |
| 已加入 `proxy_internal` 的 `bridge` 容器 | `<INTERNAL_IP>:1808x` 或 `residential-proxy-pool:1808x` | 通过内部隔离网桥互通，不抢默认路由 |
| 未加入 `proxy_internal` 的其他 `bridge` 容器 | 不可直连 | Docker 默认隔离不同 `bridge` 与 `macvlan`，需先加入 `proxy_internal` |
| 容器出站与节点探测 | 经 `<LAN_IP>` 出站 | `proxy_internal` 为 `internal: true` 无默认网关，出站统一走 `macvlan` 便于路由器精准绕过 |

### 环境变量

| 变量名 | 默认值 | 说明 |
|---|---|---|
| `RPP_HOST` | `0.0.0.0` | Web 管理端监听地址 |
| `RPP_PORT` | `8765` | Web 管理端端口 |
| `RPP_GATEWAY_LISTEN_HOST` | 沿用网关配置 | 强制覆盖所有出口网关的监听地址（Docker 中设为 `0.0.0.0`） |
| `RPP_LAN_IP` | 自动探测 | 可选：显式指定卡片「局域网」复制 IP |
| `RPP_INTERNAL_IP` | 自动探测 | 可选：显式指定卡片「内网」复制 IP |
| `RPP_CONTAINER_NAME` | 容器环境默认 `residential-proxy-pool` | 可选：显式指定卡片「容器名」复制主机名 |

---

## 9. 工程取舍与后续演进建议

### 为什么不重写为 Go / `sing-box`？
- 本项目的核心差异化在于**公开源治理、双重防蜜罐校验、住宅/ISP 识别与交互式多端口编排**；转发核心由 `mihomo` 承担，在家庭 NAS / 单机环境下资源占用低、热改灵活。
- 若未来需要**数千 QPS 高并发生产转发**、**多租户鉴权**或 **`sing-box` 专属协议**，可考虑将转发数据面替换或并行搭配专门的 Go 网关（如 `easy_proxies`），控制面继续保留本工作台。

### 可选演进方向
1. **网关来源客户端审计**：记录最近访问每个出口端口的客户端源 IP 与请求结果，便于排查哪个业务容器调用异常。
2. **目标站点连通性测速**：除默认 `ip-api.com` + `cloudflare` 双重校验外，增加按业务域名（如指定 API 端点）的一键拨测分组。
3. **订阅节点历史统计**：记录各节点长期在线率与延迟趋势，辅助自动优选。
4. **公开源扩展**：在 `sources.toml` 中按需启用备用源或接入合规的自定义 JSON / CSV / TXT 试用代理接口。

---

## 10. v0.2.0 新增能力摘要
- **左侧导航工作台与 Data Table**：统一全宽页面布局（「代理池 / 出口网关 / 订阅管理 / 来源管理 / 实时日志 / 拉取前置代理 / 通知与安全」），零构建复刻 shadcn/ui Data Table（`table-layout: auto` 自然列宽 + 按需拖拽 + 纵向列线 + 8 列漏斗多值/延迟上限筛选 + 服务端分页 + 列显隐 + 行操作下拉）。
- **Pinned 主备故障转移（`gateways.pinned_fallback`）**：主节点故障进入冷却时自动按「同来源同地区 → 同来源 → 同类型同地区 → 全局最快」顺序备援，冷却恢复后自动切回并记录 IP 变更日志。
- **拉取前置代理自动回退（`fetch_proxy.auto_fallback`）**：拉取公开源/在线订阅失败时自动尝试同订阅备用节点、其他订阅可用节点及直连回退。
- **失效/过期清理明细**：`POST /api/proxies/clear-failed` 支持 `include_expired`（默认 `true`），`dry_run` 返回 `failed_count` 与 `expired_count` 明细，默认仅作用于公开池。
- **多渠道异常告警（`proxy_pool/notifier.py`）**：支持飞书、钉钉、企微、Discord、通用 Webhook 及 Telegram Bot，带连续失败阈值与同类告警冷却防刷屏。
- **可选面板与出口鉴权**：支持 PBKDF2-SHA256 哈希面板密码（30 天 `HttpOnly` HMAC 会话 Cookie）与 HTTP Basic / SOCKS5 出口账密鉴权（支持 `用户名-sess-会话名` 会话粘性兼容），默认关闭保持局域网零门槛。
