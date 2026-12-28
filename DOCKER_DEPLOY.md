# fnOS Docker 双网卡部署说明

本方案沿用你现有 `easy_proxies` 已验证稳定的双网卡架构：
- **`docker_lan_net`（macvlan）**：固定 IP `<LAN_IP>`（全部外网出站与代理探测走此 IP，方便路由器 **Nikki 按源 IP 设为直连**，避免双跳和消耗节点流量）
- **`proxy_internal`（internal bridge）**：固定 IP `<INTERNAL_IP>`（无默认网关，不影响出站路由；用于 NAS 宿主机与 其他同网桥业务容器 直连）

## 一、上传目录到 fnOS
将整个 `residential-proxy-pool` 文件夹上传到飞牛 NAS（如 `/path/to/proxy-pool-hub`）。
- 如需**完整保留你当前已导入的 4 条订阅、8 个网关和前置代理设置**，连同 `data/pool.sqlite3` 一起上传即可。
- **注意**：`data/pool.sqlite3` 是 WAL 模式，上传前请先关闭 Windows 上的代理池窗口，确保数据落盘完整；如果不想带旧数据，可以删掉 `data/pool.sqlite3*` 让容器启动时自动重建。

## 二、构建并启动
```bash
cd /path/to/proxy-pool-hub
docker compose up -d --build
```

> 如果构建时 NAS 无法直连 GitHub 下载 `mihomo`：
> 1. 手动下载 `mihomo-linux-amd64-*.gz` 解压重命名为 `mihomo`
> 2. 放到 `./data/bin/mihomo` 并 `chmod +x ./data/bin/mihomo`
> 3. 注释掉 `Dockerfile` 里下载 mihomo 的 `RUN curl ...` 那一段后再构建即可（代码会自动识别 `/app/data/bin/mihomo`）。

## 三、路由器 Nikki 配置
在路由器 Nikki（OpenWrt / Mihomo 透明代理）里，将 **`<LAN_IP>`** 加入**源 IP 直连 / 绕过透明代理**列表。
- 之后容器内的公开池采集与节点探测就会直接走本地宽带出口（不影响 `<NAS_HOST_IP>` 和其他容器）。
- 如果某条 GitHub 源/订阅被屏蔽，就在网页右上角「**前置代理**」里继续用 指定某条可用订阅 拉取即可（不影响其他探测流量）。

## 四、各端访问地址
- **局域网电脑 / 其他 macvlan 容器**：
  - 网页工作台：`http://<LAN_IP>:8765`
  - 代理网关：`http://<LAN_IP>:18080` ~ `18087`（同样支持 `socks5://`）
- **NAS 宿主机 / 已加入 `proxy_internal` 的 bridge 容器**：
  - 网页工作台：`http://<INTERNAL_IP>:8765`
  - 代理网关：`http://<INTERNAL_IP>:18080` ~ `18087`

*(提示：局域网内打开 `http://<LAN_IP>:8765` 时，网关卡片上的「复制 HTTP / 复制 SOCKS5」会自动使用 `<LAN_IP>`，不会复制成 `0.0.0.0`。)*

## 五、确认 `<LAN_IP>` 和 `<INTERNAL_IP>` 未被占用
部署前如想再确认一次 IP 空闲：
```bash
docker network inspect docker_lan_net proxy_internal | grep -E "Name|IPv4Address"
ping -c 1 -W 1 <LAN_IP>
```
同时在路由器 DHCP 设置里确认 `<LAN_IP>` 不在动态分配池内（或在 DHCP 里做静态保留）。
