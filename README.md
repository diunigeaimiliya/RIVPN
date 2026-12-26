# RIVPN · v0.0.4

用一台 Linux VPS 管理全球 VPNGate 出口。客户端通过 **Hysteria2** 连接固定入口，在中文面板里按地区浏览节点、检测 IP 和配置自动选点。

[部署与排障](docs/operations.md) · [升级与回滚](docs/operations.md#升级与回滚) · [更新记录](CHANGELOG.md) · [English](#english)

## 一键安装

使用带公网 IPv4 的 Debian 12+ 或 Ubuntu 22.04+ 服务器。先在云防火墙和主机防火墙放行 **TCP 80、TCP 9988、UDP 9990**。在服务器的 SSH 终端运行下面一行，首次安装默认全球选点。

```bash
curl -fsSL https://github.com/diunigeaimiliya/RIVPN/releases/download/v0.0.4/rivpn-install.sh | bash
```

安装器会自动识别公网 IPv4、补齐依赖、校验官方程序、生成凭据、申请证书、配置开机启动并验证出口。普通用户通过 sudo 提权。需要预选地区时，把命令末尾改为 `| bash -s -- jp` 或 `| bash -s -- kr`。所有预设都拉取完整目录。

1. 看到 `Verified exit` 后，打开安装器打印的 `https://服务器公网IPv4:9988/`。
2. 在私有 SSH 会话中运行安装器提示的查看密码命令，登录面板。
3. 打开「客户端配置」，用 Shadowrocket 等支持 Hysteria2 的客户端扫码，或复制链接导入。二维码在浏览器本地生成，包含连接凭据。
4. 客户端连接后访问 [Cloudflare Trace](https://www.cloudflare.com/cdn-cgi/trace)，核对 `ip` 和 `loc` 与面板出口一致。

已下载单文件安装器时，运行 `bash rivpn-install.sh` 即可。使用完整源码时，在解压目录运行 `bash install.sh`。一台主机管理一个实例，重复安装会沿用已有设置。[其他参数](docs/operations.md#安装前检查)

![RIVPN 网络概览，含当前出口、IP 质量、HTTPS 延迟曲线、连接路径和候选节点](docs/dashboard.jpg)

*截图采用文档专用 IP 和模拟数据。*

## 节点池与个性化设置

「节点池」默认列出 VPNGate 官方接口本次返回的全部有效节点，按 IP 去重。可按国家或地区筛选，按 IP、运营商、ASN 或网络类型搜索。

进入「设置」选择自动选点的地区、网络类型、排序、最低公布带宽和最大会话数。还可设置健康检测和目录更新间隔、客户端备注及主题。保存偏好后当前连接继续工作，点击「按偏好重选」可立即尝试其他匹配节点。手动切换可选择全目录中的任意节点。

## 检测 IP 质量

点击概览或节点行里的「IP 质量 → 立即检测」。当前节点通过现有连接核验，其他节点通过备用隧道独立请求 HTTPS 站点。详情中可查看最近检测时间、登记地、定位、网络类型、代理和 VPN 标记。

| 标识 | 判断依据 |
| --- | --- |
| 住宅 IP、企业网络、无线网络、机房 IP | ProxyCheck 返回的网络类型。住宅筛选只接受明确的 `Residential` |
| 普通网络 | ip-api 未标记为移动、代理或托管，住宅属性待确认 |
| 原生 · 实测 | HTTPS 出口 IP 与节点相同，实测地区、地址段登记地、定位与 VPNGate 所列地区一致 |
| 归属一致 | 登记地、定位和目录地区一致，当前缺少通过的出口实测 |
| 地区不符、资料不足 | 地区证据冲突或缺失 |

网络类型由第三方数据库分类，原生性按上述地区一致性标准判断。公共节点可能由多人共享。ProxyCheck 匿名额度为每个查询源 IP 每日 100 次，项目将其中最多 80 次用于自动检测。可在自己的服务器配置个人密钥。[数据来源、配额与配置](docs/operations.md#选点与数据来源)

## 工作方式

`客户端 → Hysteria2 / QUIC → VPS 本机 SOCKS5 → OpenVPN → VPNGate 出口`

- **验证后接入**。核心通过候选隧道发起 HTTPS 请求，核对实际出口 IP 和国家。出口失效时暂停转发并重新选点。
- **先试后切**。在备用隧道验证新节点，验证成功后才切换。切换完成后，原有长连接需要重连。
- **手机和桌面管理**。按地区、IP 或运营商查找节点，按延迟、带宽或会话数排序，查看运行日志，扫码导入客户端。

VPNGate 节点由志愿者提供，速度、可用性和共享情况随时会变。面板中的带宽和会话数取自目录快照，实测延迟包含 HTTPS 握手和响应时间。

## 运行条件

支持 amd64 或 arm64，需要 systemd 249+、可用的 `/dev/net/tun`、root 或 sudo 权限。在线命令需要 curl 和 Bash。安装器通过 apt 补齐 Python 3.10+、OpenVPN 等系统依赖。面板直接使用内置静态文件和 Python 标准库。

| 端口 | 访问范围 | 用途 |
| --- | --- | --- |
| TCP 80 | 公网 | Let's Encrypt 为公网 IP 签发和续期证书 |
| TCP 9988 | 管理设备 | HTTPS 面板 |
| UDP 9990 | 客户端 | Hysteria2 入口 |
| TCP 7928 或 7938 | 本机回环 | 默认或韩国预设的 SOCKS5 / HTTP 代理 |
| TCP 17988 | 本机回环 | 面板后端 |

TCP 80 需持续可达。若原主机已有共享 Xray 版，请先阅读迁移说明。[旧版升级](docs/operations.md#升级与回滚)

## 手动校验并安装

在 Linux 服务器上下载对应版本的安装器和校验文件。[GitHub Releases](https://github.com/diunigeaimiliya/RIVPN/releases)

```bash
base=https://github.com/diunigeaimiliya/RIVPN/releases/download/v0.0.4
file=rivpn-install.sh
curl -fSLO "$base/$file"
curl -fSLO "$base/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS
```

确认 `rivpn-install.sh` 显示 `OK` 后执行。

```bash
sudo bash rivpn-install.sh
sudo bash /opt/aimili-vpngate-minimal/check.sh
```

## English

RIVPN runs a Hysteria 2 gateway with a Chinese dashboard. A local SOCKS5 proxy sends TCP and UDP traffic through a VPNGate OpenVPN tunnel. Browse the global directory and personalize automatic selection, monitoring intervals and the client label. Each candidate must pass an HTTPS exit IP and country check before receiving traffic. The dashboard compares IP geolocation with the five RIRs' delegation data and uses ProxyCheck for residential classification. Public relay availability varies.

Use Debian 12+ or Ubuntu 22.04+ on amd64 or arm64 with Python 3.10+, systemd 249+, TUN and a public IPv4 address. Allow TCP 80 for certificate issuance and renewal, TCP 9988 for the dashboard and UDP 9990 for Hysteria 2.

Run the [one-line installer](#一键安装) as root or as a sudo user. You can also download `rivpn-install.sh` from Releases and run `bash rivpn-install.sh` for global selection or `bash rivpn-install.sh kr` for Korea. Open `https://YOUR_PUBLIC_IPV4:9988/` and sign in with the password stored in `/etc/aimili-vpngate-minimal/password`. Select **客户端配置** to import the QR code or URI. Keep both private. Run the new installer to upgrade. Use `bash rivpn-install.sh --rollback` to restore the previous deployment after an upgrade.

## License & credits

Project code is distributed under the MIT license. The Mount Fuji photo by reggiepen was resized, converted to WebP and cropped for the dashboard. [MIT](LICENSE) · [Photo source](https://commons.wikimedia.org/wiki/File:Chuurei-tou_Fujiyoshida_17025277650_c59733d6ba_o.jpg) · [CC BY 2.0](https://creativecommons.org/licenses/by/2.0/) · [Third-party notices](THIRD_PARTY.md) · [发布流程](docs/releasing.md)
