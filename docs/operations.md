# RIVPN 部署与维护

[安装指南](https://github.com/diunigeaimiliya/RIVPN#一键安装)

## 安装前检查

单文件安装器内置运行所需的源码和静态文件。运行 `bash rivpn-install.sh` 时，安装器在临时目录解包并先校验 SHA-256，结束后清理临时文件。系统依赖、Hysteria2 和 Caddy 按需联网获取。

下方以源码目录为例。使用单文件时，把 `install.sh` 换成 `rivpn-install.sh` 即可。预检检查安装文件、端口、TUN 和路由表，要求已有 `python3`、`iproute2`、`curl` 和 `ca-certificates`。安装器向 `api.ipify.org` 请求公网 IPv4，失败时尝试 `ipv4.icanhazip.com`，也可用 `--server` 明确指定。

```bash
bash install.sh --version
bash install.sh --help
sudo bash install.sh jp --preflight
```

公网入口和云防火墙需要从外部网络验证。TCP 80 由本项目的 Caddy 处理 HTTP-01 质询，面板默认使用 TCP 9988，Hysteria2 默认使用 UDP 9990。服务器需能访问 GitHub Releases、ACME、VPNGate 目录、IP 标签服务、候选节点和 HTTPS 探测站点。

| 首次预设 | 地区 | 本地代理 | TUN | IPv4 表 | 数据目录 |
| --- | --- | --- | --- | --- | --- |
| `all`（默认） | 全球 | 7928 | tun0 | 100 | `/opt/aimili-minimal-data` |
| `jp` | 日本 | 7928 | tun0 | 100 | `/opt/aimili-minimal-data` |
| `kr` | 韩国 | 7938 | tun1 | 101 | `/opt/aimili-minimal-data-kr` |

备用设备名在主设备名后加 `b`，备用表号加 10000。设备、路由表或端口已被其他服务使用时，为 RIVPN 分配另一组空闲值。示例中请将 `YOUR_PUBLIC_IPV4` 换成实际地址。

```bash
sudo bash install.sh --country jp --server YOUR_PUBLIC_IPV4 \
  --panel-port 9988 --port 9990 --remark RIVPN-日本 \
  --proxy-port 7928 --tun aim0 --route-table 180 \
  --data-dir /opt/aimili-minimal-data --wait-seconds 180
```

- `--port` 和 `--hy2-port` 等效，指定 Hysteria2 的 UDP 端口。端口范围为 1024–65535，TCP 17988 留给面板后端。
- `--tun` 最多 14 个 ASCII 字符，以字母开头。主路由表范围是 1–251。
- `--data-dir` 使用 `/opt` 或 `/var/lib` 下的专用目录。上级目录需允许 `aimili-core` 用户进入，安装器将数据目录设为该用户所有，权限 `0700`。
- `--wait-seconds` 控制服务就绪后等待出口的时间，默认 180 秒。首次证书签发另有等待时间。

## 升级与回滚

在服务器运行新版单文件安装器，或将新版源码解压到独立目录，保留 `/opt/aimili-vpngate-minimal` 里的已安装文件供安装器备份。从独立目录重复运行时，如果程序、配置与文件权限一致，且服务正常并已启用，安装器会跳过备份和重启。发生实际升级时服务会重启，已有连接会断开，面板需重新登录。在新版源码目录中运行以下命令。

```bash
sudo bash install.sh --preflight
sudo bash install.sh
sudo bash /opt/aimili-vpngate-minimal/check.sh
```

无参数升级沿用原安装预设、公网地址、端口、设备名、路由表、数据目录和已有的两套密码。旧版日本或韩国安装升级后可以直接在节点池查看全球目录。要让自动选点使用全球节点，在「设置」选择「全世界」并保存。面板已保存的选点偏好优先于安装预设。公网 IP 变更后用 `--server` 传入新地址。更改客户端入口地址或端口后，在面板重新导入链接。

**旧版共享 Xray 用户**。安装器读取旧的 `aimili-vpngate-minimal.service`，将本机代理迁到 17928，若该端口原本就是旧代理目标则使用 17938。旧目标端口会被记录为保留值。共享 Xray 仍由原服务管理，旧入口指向旧端口。升级后请从「客户端配置」重新导入 Hysteria2，其他依赖原本机代理的应用也需更新目标端口。

**恢复上一个部署**。安装器在 `/var/backups/aimili-vpngate-minimal/` 建立仅 root 可读的目录，保存受管程序、服务单元、私密配置、文件校验值和服务启用状态。服务启动或证书检查失败时自动恢复。升级成功后如需手动回滚，在同一份新版解压目录执行以下命令。

```bash
sudo bash install.sh --rollback
sudo systemctl is-active aimili-vpngate-minimal
```

回滚会先校验快照，再恢复文件和服务状态。`previous` 指向最近一次成功升级前的部署。首次安装没有上一个部署可供恢复。相邻快照在同一个文件系统上通过硬链接复用校验一致的 Hysteria2 和 Caddy 二进制文件。运行中的程序和各快照的私密配置均独立保存。节点缓存和 TLS 自动续期状态独立存储，按需另外备份。备份包含私密文件，请妥善保管并定期检查磁盘占用。

若安装最后显示 `No verified exit yet`，说明本地组件已启动，指定时限内尚未找到符合条件的出口。安装命令返回非零，核心继续重试，可稍后运行 `check.sh`。

## 服务与凭据

RIVPN 沿用原有的 `aimili-*` 系统服务名与存储路径，旧版可原地升级。首次使用全球预设时，客户端默认备注为 `RIVPN-全球`。

| 服务 | 职责 |
| --- | --- |
| `aimili-vpngate-minimal.service` | 目录刷新、选点、隧道、本地代理和控制套接字 |
| `aimili-web.service` | 中文面板、登录会话和操作 API |
| `aimili-tls.service` | Caddy HTTPS、IP 证书申请和续期 |
| `aimili-hy2.service` | Hysteria2 入口，业务流量交给本机 SOCKS5 |
| `aimili-renew.path` | 监测证书变更，触发 `aimili-renew.service` 重启 Hysteria2 |

程序在 `/opt/aimili-vpngate-minimal`，Caddy 在 `/opt/aimili-tls`，证书由 Caddy 存在 `/var/lib/aimili-tls`。管理密码、Hysteria2 密码及客户端链接分别保存在 `/etc/aimili-vpngate-minimal/` 下的 `password`、`hy2.json`、`hy2.txt`。这些文件和 `instance.env` 的权限为 `0600`。

登录会话保存在内存中，有效期七天。退出登录或重启面板会使相应会话失效。若需修改管理密码，使用 `sudoedit /etc/aimili-vpngate-minimal/password` 保存单行随机密码后执行 `sudo systemctl restart aimili-web`。客户端凭据独立管理。

## 个性化设置

在「设置」保存后，核心服务将偏好原子写入数据目录的 `preferences.json`，权限为 `0600`。所有管理设备共用这一份配置。多人同时编辑时，后提交的窗口会提示重新载入。主题选择单独保存在当前浏览器。升级与回滚共用数据目录，建议一并备份偏好文件。

| 设置 | 作用 |
| --- | --- |
| 国家或地区、网络类型 | 自动选点按两项同时筛选。住宅、企业要求 ProxyCheck 明确分类，移动、机房、代理可由任一相应标签匹配 |
| 选点排序 | 综合优先考虑 UDP 隧道及目录评分，也可优先考虑较高公布带宽、较少会话。故障重试优先考虑此前运行正常的节点 |
| 最低公布带宽、最大会话数 | 取自 VPNGate 快照，填 0 取消对应限制。会话数反映当时在线会话 |
| 健康检测、目录拉取 | 10–300 秒检查一次当前出口，5–1440 分钟更新一次目录，默认 30 秒和 30 分钟 |
| 客户端备注 | 最多 64 个可打印字符。下次打开「客户端配置」时链接和二维码使用新备注，清空后使用原安装备注 |

保存设置时保留健康连接，偏好在后续自动选点时生效。「按偏好重选」会尝试最多三个其他匹配节点。选择范围过窄时，可在全部目录手动指定一个出口。手选节点也需通过验证，失效后恢复按偏好自动选点。

## 选点与数据来源

1. 核心逐行解析 VPNGate 官方公开接口返回的所有地区，按 IP 去重，剔除无效或不安全的 OpenVPN 配置，重建协议、地址、端口和证书字段。节点数量和覆盖地区受当次公开目录限制。刷新限时 120 秒，失败时保留可用目录，重试间隔从 30 秒逐步增至 5 分钟。[VPNGate API](https://www.vpngate.net/api/iphone/)
2. 目录节点和当前出口的公网 IP 会通过 HTTP 批量提交给 ip-api 免费接口，定位、运营商、ASN 和标签缓存七天。依次判断 `mobile`、`proxy` 和 `hosting`，对应移动、代理和机房 IP，三项均明确为假时显示「普通网络」。使用该接口请遵守服务条款。[ip-api](https://ip-api.com/docs/api:batch)
3. 核心在备用 TUN 里连接候选，经本机代理请求 Cloudflare Trace 或 country.is，核实 IP 和国家。默认每 30 秒检查当前出口。手动选择的节点失效后恢复自动重选。重启时优先复查一小时内保存的上次可用配置。
4. 代理面向公网 IPv4 目标，域名由 VPS 的系统 DNS 解析。TCP 和 UDP 目标套接字绑定至选定 TUN。未通过出口验证时拒绝代理连接。实际速度取决于客户端至 VPS 的网络和 VPNGate 上游。

点击「IP 质量 → 立即检测」可实测选中节点。当前出口走健康检查，其他节点通过备用隧道独立测试，测试后关闭备用隧道。每次验证均核对 HTTPS 响应中的出口 IP 与国家代码。页面显示该节点最近一次检测时间。检测失败会记录失败状态。

后台通过 HTTPS 流式读取 NRO 全球分配报告中的 IPv4 记录，包含 APNIC、ARIN、RIPE NCC、AFRINIC 和 LACNIC。压缩索引 `rir.gz` 在本机查询，七天刷新一次，失败半小时后重试。登记地、ip-api 定位和目录地区都相符时显示「归属一致」，最近一次实际出口验证也通过时显示「原生 · 实测」。地区冲突或资料不足会单独标注。该标准衡量地理信息的一致性，无法据此证明住宅接入、独享或低风控。[NRO 分配统计](https://www.nro.net/about/rirs/statistics/)

### 网络类型与查询额度

本机直接通过 HTTPS 批量向 ProxyCheck v3 查询节点的公网 IPv4，优先查询当前出口并覆盖不同地区。仅在返回的 `network.type` 为 `Residential` 时标注住宅，其他明确类型包括企业、无线、机房。代理或 VPN 标记独立展示。查询失败、资料不足或额度用尽时，仍可使用目录和 HTTPS 检测。结果与查询时间缓存在 `quality.json` 中，24 小时过期，手动复测时 60 秒内复用同一 IP 的查询结果。[API 文档](https://proxycheck.io/api/) · [服务条款](https://proxycheck.io/terms/)

免密模式按查询源 IP 每天 100 次，项目自动查询最多使用其中 80 次。使用自己的免费 Key 时，项目按每天 1,000 次、自动最多 950 次计算。每个 IP 计一次，本地计数在 UTC 零点重置，实际可用额度受上游限制。若需自有 Key，在服务器上创建仅 root 可读的配置文件，写入一行 `PROXYCHECK_API_KEY=你的密钥`，保存后重启核心。重启会重新验证出口。

```bash
sudo touch /etc/aimili-vpngate-minimal/proxycheck.env
sudo chmod 600 /etc/aimili-vpngate-minimal/proxycheck.env
sudoedit /etc/aimili-vpngate-minimal/proxycheck.env
sudo systemctl restart aimili-vpngate-minimal
```

数据目录中的 `state.json` 保存运行状态、最近事件和延迟采样，`nodes.json` 保存节点摘要。`last_good.json` 含复连所需的 OpenVPN 配置，按私密文件管理。VPNGate 是共享的志愿者网络，请遵守所在地法律及所用服务条款。

## 健康检查与排障

```bash
sudo bash /opt/aimili-vpngate-minimal/check.sh
sudo journalctl -u aimili-vpngate-minimal -n 40 --no-pager
sudo journalctl -u aimili-tls -u aimili-hy2 -n 40 --no-pager
```

| 现象 | 检查方法 |
| --- | --- |
| 预检提示端口冲突 | 用 `sudo ss -lntup` 查找占用者，调整参数和防火墙规则 |
| 申请证书超时 | 核对公网 IPv4、TCP 80 入站、系统时间和 `aimili-tls` 日志 |
| 浏览器可以登录，客户端连接超时 | 确认导入最新链接，检查客户端网络与云防火墙的 UDP 9990 可达性 |
| 一直在自动选点 | 查看「运行日志」及候选数量，检查目录、标签接口和 OpenVPN 握手 |
| 登录返回 429 | 等待一分钟后重试，核对服务器上的管理密码 |

`check.sh` 检查五个常驻单元、控制套接字、HTTPS 证书、本机 Hysteria2 监听和最近一次出口验证。默认允许 120 秒，长间隔时放宽到检测间隔加 45 秒。`/healthz` 仅供本机 `127.0.0.1:17988` 探活，公网访问返回 404。公网链路请用客户端连接后再核实出口。

## 卸载

```bash
sudo bash /opt/aimili-vpngate-minimal/uninstall.sh
```

卸载停止并移除 RIVPN 的 systemd 单元，保留程序、服务用户、数据、证书、配置和备份，便于重新安装。
