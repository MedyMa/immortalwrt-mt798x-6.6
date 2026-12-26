# BPI-R4 BE14 接入 UniFi Network

`be14-ucg` 在 R4 上向指定控制器的 `/inform` 发起连接。UCG 通过 E7 的型号代码 `UAPA697` 和系统 ID `a697` 识别这台三频 AP。设备名和管理 MAC 来自 R4。设备页的版本字段用于协议兼容，R4 的固件由 ImmortalWrt 更新。软件包随 WEXT 固件安装，首次启用需要指定控制器地址。

## 启用采用

在 R4 的 `/etc/config/be14_ucg` 中设置控制器的实际 IP 和 R4 已有的管理网络。下面的地址为示例。

```uci
config agent 'main'
        option enabled '1'
        option inform_url 'http://192.0.2.1:8080/inform'
        option management_network 'lan'
```

执行 `/etc/init.d/be14-ucg enable` 和 `/etc/init.d/be14-ucg restart`。在 UniFi Network 的设备列表中选择这台 R4 的 MAC 并采用。控制器如果要求通过 SSH 采用，请使用高级采用和 R4 已有的 SSH 管理凭据。自定义 SSH 端口可填入 `option sshd_port`。首次采用应在受信任的管理网络进行。更改控制器 IP 前需在维护窗口重新配对。采用密钥保存在 R4 的 `/etc/be14-ucg/state.json`，服务重启和保留配置升级都会沿用它。

保留配置刷机或回退 UniFi Network 后，如果同一台 E7 连续收到 HTTP 400，请核对「网络拓扑」里的控制器地址，点击「重新采用」。控制器使用 HTTPS 且证书验证通过时，代理会自动重试。使用 HTTP 时，点击按钮会授权五分钟，也可以在 R4 的 SSH 会话中运行 `python3 -B /usr/lib/be14-ucg/agent.py recover-adoption`。如果 UCG 显示「待采用」，在原 E7 上点击「采用」。UCG 的 SSH 高级采用也可用于更换已被持续拒绝的密钥。代理在更换密钥前，将上一份配对记录保存到仅供 root 读取的 `/etc/be14-ucg/state.previous.json`。网络拓扑显示「已采用 · 在线」表示 R4 已收到使用设备密钥的应答。

已按 U7 Pro 采用的 R4 可以在原设备记录上升级代理。UniFi Network 10.6.109 实测会更新射频和客户端数据，但保留首次采用时的型号。需要重建为 E7 时，可在维护窗口停止代理，在 UCG 移除旧设备，然后在 R4 本地备份并移开配对文件。再次启动代理后，按原来的管理 MAC 重新采用。UCG 会创建新的设备记录。

## 保留 R4 LAN 并上报无线终端

r80 支持在 R4 继续负责 DHCP、网关和 PassWall 分流时独立上报。已采用且使用受保护通信的 AP 可以直接报告 `lan/br-lan` 下的三个本地主 Wi-Fi。无需切换到 Default、由控制器下发 SSID 或关联 WLAN 编号。保留配置刷机时，符合恢复条件的原主 Wi-Fi 先回到 LAN，默认停留在 LAN。仅显式设置 `be14_ucg.main.retry_default=1` 才允许对曾确认的 Default 配置执行原有的联网检查与试切换。单独升级软件包不会迁移在线接口。

从已确认的 Default 回到 LAN 后，个别终端可能继续使用旧网段的 IPv4。代理在收到受保护的应答后，核实切换前同一主 Wi-Fi 上的终端和地址，或使用保留配置刷机时启动脚本写入的一次性恢复标记。只有设备切回 LAN 后仍持续发送旧地址、动态转发表和驱动关联一致、本地 DHCP 已监听且未发现本机租约或新邻居时，才在 180 秒恢复期内尝试一次该终端的无线重连。目标终端会短暂断开，重新申请地址由终端决定。跳过 MLO、访客网络、试切换和不完整采样。设置 `be14_ucg.main.recover_lan_dhcp=0` 可关闭此功能。普通服务重启和单独升级不触发重连。

* `be14-ucg-status --report` 的 `lan` 汇总最近一次收到受保护应答的无线报告。`clients` 按终端计数，`links` 按关联链路计数。MLO 的各链路只贡献自己的字节，地址只附在一个归属行。IPv4 限于当前 LAN 唯一子网。缺少近期 ARP 时，必须有同一有效租约、两次匹配的驱动收包证据和动态转发表。旧网段候选仅在本机计入 `old_subnet_clients`。
* `ipv6_global_clients` 和 `ipv6_ula_clients` 分别统计有全球单播地址和本地唯一地址的终端，同一终端可能同时计入两项。LAN 只报告当前有效的 /64 下最多八个地址。邻居补充要求同一关联、匹配的转发表、近 300 秒内的确认且无冲突。全球地址还可由驱动及桥接证据确认。地址存在不能证明公网可达或隧道已有业务。
* `wlan_bytes` 是本次关联的无线累计字节，包含局域网流量。`wlan_bytes_per_second` 是连续采样间的平均字节速率，`up` 为终端上传，`down` 为终端下载。清单或计数不全时省略相应合计。任一链路更换、重连、计数回退或回执中断时，整组重新建立速率基线。
* `requested_seconds` 是控制器请求的间隔，`rate_window_ms` 是实际计算速率的采样间隔。普通 LAN 终端无需绑定 WLAN 编号也会纳入 `local_activity` 和 `local_rates`。采集或应答过慢时自动降低频率。
* `be14-ucg-status --applications` 按需读取可选的 Traffic `getWindow`，只匹配覆盖整个窗口的同一无线终端。结果留在本机，不发往 UCG。窗口编号 `id` 相同的读数只算一次。`classified_pct` 按该终端本窗口的上下行字节计算。`attribution` 区分 Traffic 标签、专用服务域名补充和未识别流量。`services` 和 `evidence` 是同一应用的细分，可选的 `dpi_id` 只表示名称或别名匹配。`unclassified_breakdown` 细分未识别字节，未匹配的终端及溢出行纳入 `outside_selection`。可核对的 `ct_sources` 是原字节的来源拆分，已包含 PPE 回写，不能再与无线、网口或全局硬件计数相加。

r85 在 R4 LAN 模式下补充上联邻居和终端地址证据。

* 原有 `lldpcli` 无有效邻居时，已配对的 GCM 连接可以在通往控制器的物理口被动接收 LLDP。只识别 MAC 格式的机箱 ID 和与帧源一致的 MAC 端口 ID。按通告生存期过期，最多保留 120 秒。端口、载波或配对变化时丢弃缓存。无主动发包、混杂模式、额外守护进程或转发设置变更。`--report` 的 `lldp_source` 显示来源或监听状态，`lldp_neighbors` 是报文中的邻居数。控制器自行选择拓扑来源。
* 对已有手动型号指纹的单链路终端，只有当前关联、唯一有效 LAN 租约、本地子网和无线表地址一致时，才在普通加密报告的 `fingerprints.hosts[].ip` 中复用该 IPv4。跳过冲突、旧网段、MLO、清单不完整和单次应用实验。`lan.fingerprint_ipv4_clients` 为本次附带地址的指纹数。网关按 IP 识别到的流量能否并入该 MAC 仍需在控制器核对。
* `--report` 直接列出最近一次收到受保护应答的 `post_at_ms`、`reply_at_ms` 和 `inform_uplink`。`--applications` 在有匹配终端时，将同一组值列在 `last_inform` 中。时间为本机发起请求和读完应答的 Unix 毫秒值。上联计数来自 R4 的 `if_table`，全机只列一次。`wireless[].last_inform_wlan.fingerprint_ipv4` 表示该次终端指纹带有地址。实时查看结束后，短采样回执的有效期考虑下一轮常规心跳，仍标明实际样本年龄。
* 应用 ID 按 Traffic 当前目录和别名逐行复核，冲突行保留本地字节，不并入实验候选。三种格式在消费请求时都再次核对目录，目录替换后旧请求失效。状态中 `authenticated_reply` 只确认整帧通信，`ucg_accounting=unverified` 表示 R4 无法根据应答确认应用是否入账。默认不自动发送或补发应用。

r84 在 R4 LAN 模式下改进短时速率、体验评分和终端归属核对。

* 单链路终端的两个连续计数窗口都不超过 2 秒、合计不超过 3.5 秒时，用两次原始增量之和除以实际总时长，减少驱动更新与轮询错开造成的瞬时归零。只合并同一关联、信道和频宽下的窗口，不把上次均值带入下一次。持续空闲仍显示零。累计字节、心跳调度和 MLO 各链路保持原口径。
* `--report` 的 `lan.counter_window_ms` 和 `counter_bytes_per_second` 是单次计数窗口和原始速率。各终端显示窗口不一致时用 `rate_window_range_ms` 取代 `rate_window_ms`。`--applications` 的 `wireless[].last_inform_wlan` 包含上报时间 `inform_at`、回执时间 `at`、关联累计 `wlan_bytes` 和单次增量 `delta_bytes`。核对页面时，下载看 `tx_bytes-r`，上传看 `rx_bytes-r`，两者单位均为 B/s。控制器的 AP 汇总 `bytes-r` 和终端速率可能采用不同采样时钟。
* 单链路终端有上传或下载时，可用最多 45 秒内连续、不重叠的低流量样本积累 30 个 MPDU 计算重试分，射频计数仍只取当轮增量。短暂空闲时若重试计数连续且无线环境未切换，最多保留上次评分 5 秒，不刷新评分时间或生成新观测。`held_scores` 为沿用的链路数，`experience[].measurement_age_ms` 为观测年龄。射频内普通链路齐全且都有评分时，附上 `radio_table_stats[].satisfaction`，本地可核对 `operating_satisfaction`。不向缺少证据的射频填入满分。
* `--report` 的 `lan.verified_lease_clients` 统计经核对的单链路终端数。`--applications` 中的 `verified_lan_lease` 可核对现有 IPv4 是否与唯一有效租约相符。`be14-ucg-status --ipv6` 只读比较最近一次报告和当前 netifd 状态，分别列出其他接口的全球地址和前缀、LAN 获分配的全球前缀、可用的 /64 及邻居证据。`null` 表示缺少数据。其他接口存在全球地址不能证明 LAN 获得了前缀。不会触发探测、修改 DHCP 或发布链路本地地址。

r83 补充本地射频统计和活跃终端刷新。

* `be14-ucg-status --report` 的 `radio_stats` 按频段列出最近一次收到受保护应答的运行数据，包括没有终端的射频。信道、频宽和功率沿用 R4 实际运行值。控制器的期望配置可能不同。
* `airtime_source=brf1` 需要带 `be14_survey_abi` 的 MT7990 WEXT 驱动。代理只读取驱动已完成、折算为 500 毫秒的采样。`cu_total` 是信道忙时占比，`cu_self_tx` 和 `cu_self_rx` 分别是本机发送和接收占比。三项一致时才计算剩余占比 `cu_interf`，并写入 `radio_table[].athstats`。启动、换频或采样失效时等待稳定数据。旧驱动保留已有的 nl80211 和 MAP 读取方式。
* `spectrum_table` 只包含当前主 20 MHz 信道的 CCA 占用率和中心频率，`spectrum_table_time` 是样本年龄（秒）。不切换信道，不填补相邻信道或推测干扰功率。仅更新用户态软件包无法让旧 WEXT 驱动提供这些计数。
* 在关联、频宽、信道和终端清单稳定的连续两个回执之间，按射频汇总发送包数 `tx_packets`（MSDU）和重试帧数 `tx_retries`。重试率 `tx_retries_pct` 按重试 MPDU 数除以总 MPDU 数计算。没有可用分母时省略百分比。MLO 各链路可单独计算重试，但共享的整机包数不会复制给各频段。
* 本地 LAN 的常规心跳在采样完整且响应及时的情况下，按无线收发总速率调整。r85 将适用的请求间隔从 10 秒扩展到 10～14 秒。达到 16 KiB/s 时目标间隔为 5 秒，达到 128 KiB/s 时为 3 秒。空闲时恢复常规间隔。保留控制器的 1～2 秒实时请求及更长的退让间隔。`lan.target_seconds` 是下一轮目标，`lan.rate_window_ms` 是实际计量窗口。终端的 `throughput` 等于两方向整数速率之和，单位为 B/s。回执不代表控制器展示了所有字段。

* 普通报告带有频谱、射频窗口字段、射频运行评分或 r85 新增的邻居和地址证据并收到 HTTP 400 或 422 时，当前配对暂停这些可选字段 30 分钟。下一轮重新采集，不重发原报文。兼容模式下的回执会显示 `radio_extensions_paused` 和 `lan_extensions_paused`。单终端 DPI 实验仍按原有独立规则处理。

r81 在本地管理射频时补充以下数据。

* `--report` 的 `local_radio` 按有终端的 BSS 列出实测频宽、信道占用、平均信号和双向无线速率等可用项。`retry_delta_links` 表示可核对重试增量的链路数，`experience_links` 表示带体验分的链路数。短暂只收到旧制式控制帧时，同一关联、信道和频宽下已观测的无线制式最多保留 60 秒。速率、信号、空间流数不沿用旧值。
* `satisfaction` 是 R4 的无线体验估算。参考 [UAP 上报字段与评分说明](https://github.com/antoniocosta/unifi-openwrt/blob/main/docs/internals.md)，重试分要求窗口内至少 30 个 MPDU。5 GHz 与 6 GHz 的 PHY 分要求有下行增量、发送速率、总忙时及本机收发占用。各指标最多平滑 5 次，取较低分，按 60 至 100 的范围发送。该分数不衡量互联网时延、DNS 或应用质量。
* `--applications` 的 `clients` 展示 Traffic 窗口内的应用和上下行速率，`wireless` 按同一终端列出实时链路及 `last_inform_wlan`。后者来自最近收到受保护应答的无线采样。`up_bps`、`down_bps` 单位是 bit/s，方向以终端为准。两组窗口各有 `interval_ms`，不可相加或相互补差。无线链路的 `rx_rate`、`tx_rate` 是 AP 视角的 PHY 速率，单位为 kbit/s。
* `association_coverage` 区分有匹配记录、没有匹配行和无法确认终端全程在线。`excluded` 解释 `outside_selection` 中的字节去向。缺少 Traffic 窗口或某台终端的回执速率时，相应结果标记为不可用或为空。回执文件仅保留最新一轮的关联摘要、无线速率和分链路体验分，不写入应用明细。只有同一配对、网桥和关联代次才能匹配 `last_inform_wlan`，其中的 `experience` 只列出实际发送了分数的链路。

AP 报告的回执只能证明控制器应答。保留 NAT 时，UCG 看到的出口连接可能只属于 R4。没有已确认的原生应用用量导入通道，代理不会伪造 Flows 或分摊共享代理连接。

## 可选的单终端应用上报实验（r85）

默认不发送应用统计。两个子包独立选择，可以共存，安装后都不自动发送。使用同一分支的 `be14-ucg` 1.0-r85 及以上版本和带 `getWindow` 的 Traffic。无需切换 Default，无需修改 UCG，也不启动另一套 Inform 进程。

### 网关格式的单次实验

配套安装 `be14-ucg-dpi-stats` 后，用以下第一行只读预览。第二行才会排队发送。`APP_ID` 用候选的完整 `app` 值，`WINDOW_ID` 必须用刚才的 `id`。没有候选、窗口变化或已占用时不发送。

```sh
be14-ucg-dpi-stats preview-top MAC
be14-ucg-dpi-stats once-top MAC APP_ID WINDOW_ID
be14-ucg-dpi-stats status
```

此模式仅在原有加密 Inform 的顶层添加一项 `dpi_stats`。单台终端沿用已核对的 IPv4 和 MAC，`stats` 只有一个应用。`cat` 和类内编号 `app` 分开填写，预览时类内编号显示为 `code`。`rxBytes` 为终端下载，`txBytes` 为终端上传。两层的 `initialized` 和 `updated` 都使用 Traffic 窗口起止秒数。无域名、目的地址、包内容、推测包数或地区。同一次不附加下方两种终端行实验字段。

本地目录须匹配已在网关样本中核实的分类与应用编号，完整 ID 按 `cat × 65536 + code` 解析。跳过未知分类、重名和冲突映射。排队和发送前都核对终端归属、当前地址及目录。`address_changed`、`catalogue_changed` 或 `invalid_window` 均表示已跳过。网关本身可能已按 IP 计量，手动实验仍有在 UCG 重复入账的风险。AP 身份上报能否被接收和展示，需要独立核对。

### 终端行格式的单次实验

| 可选包和命令 | 在现有终端记录上增加的字段 |
| --- | --- |
| `be14-ucg-dpi-app` | `vap_table[].sta_table[].by_app` |
| `be14-ucg-dpi-stats` | `vap_table[].sta_table[].dpi_stats.by_app` |

两种写法只改变同一数组的位置。数组仅有一项，字段为 `app`（应用 ID）、`rx_bytes`（终端下载）、`tx_bytes`（终端上传）。不附加域名、目的地址、包内容、终端标识或时间戳。原 AP 信息和无线计数沿用原有格式。两种写法参考了[统计读取结构](https://github.com/unpoller/unifi/blob/master/dpi.go)，都是未经证实的 AP 上报方式。[官方应用目录](https://developer.ui.com/network/v11.0.97/getdpiapplications)可查询应用 ID，[Flows](https://help.ui.com/hc/en-us/articles/32201256219799-Traffic-Flows-and-Traffic-Logging-in-UniFi-Network)记录经过网关的会话。即便应用用量能保存，也不能据此断定会产生 Flows 记录。

1. 仅选择由 R4 本地管理、接入 `br-lan` 的单链路无线终端。须已有 GCM 配对和本次关联的近期速率回执。MLO、关联不唯一、无线清单不完整或正在重新配对时跳过。
2. Traffic 需要当前控制器的完整 DPI 目录。已导入的可直接预览。换控制器后，先在 R4 用 `python3 -B /usr/share/traffic/unifi.py < pages.json` 导入按 offset 排列的全部应用目录响应构成的 JSON 数组。只导入目录，无需在 R4 保存 API 密钥。等 Traffic 生成新窗口后再看 `catalogue`。
3. `preview` 只读，列出本机实际观测的应用 ID 和字节。只采用目录匹配且有流量线索或终端 DNS 依据的部分，过滤只有标签的记录。名称或别名匹配有误差，`coverage=limited` 时只有部分用量。PPE 回写已计入连接字节，不叠加无线或硬件计数。
4. `once` 仅排队一次。用预览中的 `app` 和 `id` 替换下方参数。指定窗口 ID 时窗口变化会拒绝，省略最后一个参数会重新读取当前窗口。另一种格式改用第二个命令名，在新的、不重叠的窗口执行。

```sh
be14-ucg-dpi-app preview MAC
be14-ucg-dpi-app once MAC APP_ID WINDOW_ID
be14-ucg-dpi-app status
be14-ucg-dpi-app cancel
```

两包共用一个队列和最近一条结果，存在 R4 私有运行时目录 `/var/run/be14-ucg-dpi`，重启清空。排队最长 60 秒，采样过期则提前失效。`cancel` 只撤销尚未取出的请求。代理在正常 Inform 前复核配对、关联、接口及采样时间。请求取出后不重发，同一采样窗口不可换包重复提交。普通 `be14-ucg-status --applications` 仍只在本地展示，实验结果单独看 `status`。

* `queued` 为待处理。`expired`、`association_changed`、`ineligible` 或 `invalid_counters` 表示未发。用 `id` 区分待处理和最近一次结果。
* `attempted` 表示已占用窗口，发送结果尚未确认。`rejected` 为 HTTP 拒绝，`transport_unconfirmed` 或 `invalid_reply` 表示未取得有效回执。下一轮回到普通上报。
* `authenticated_reply` 只说明控制器回了可验证的 Inform。先记录无扩展时同一终端、同一应用的用量增量，再对比两种格式各自窗口的 `up`、`down` 与控制器增量。应使用不同的真实用量并在不同窗口重复，排除原生 DPI 同时计量、方向颠倒、重复计入或记到 R4 名下。只有无线速率、总用量或体验分变化，均不足以确认应用归属。控制器有可能忽略或拒绝字段，也可能将实验用量保留在历史统计中。

## 在 UniFi 查看 Wi-Fi 客户端

R4 通过 `iwinfo assoclist` 逐个 BSSID 读取关联终端，并向已配对的控制器上报信号、速率及可确认的地址信息。对于已绑定的受管接口，代理核对本机配置、运行状态、频段、完整 SSID 和控制器分配的 WLAN 编号。只读取状态不会触发重新配置。

本地创建的 SSID 可上报关联终端、实测速率和无线计数。默认不会用同名 WLAN 的编号。本地 MLO 还须核实配置、实际生效的多链路组、桥域、加密方式、关联代次和唯一建立链路。网络接口状态暂时缺测时，若配置或在线端口能确定逻辑网络对应的设备，且两次驱动采样确认了同一网桥、VLAN 和关联，可保留各链路的实测 PHY 速率和计数，省略 IP 和主机名。网络明确停用、切换中或归属冲突时不据此恢复 MLO 关联。控制器是否保存和展示这些字段还需对照同一时窗的回读。这里不导入应用或网站历史。

需要将本地非 MLO 接口的统计关联到 UCG 中已经确认的对应 WLAN 时，在完成采用并收到完整报告后执行以下命令。三项须与现场的频段、SSID 完全一致。可按需只列部分接口，每次成功执行会替换整份统计映射。

```sh
be14-ucg-status --link-local 'ng=ImmortalWrt-2.4G' 'na=ImmortalWrt-5G' '6e=ImmortalWrt-6G'
be14-ucg-status --report
```

映射随配对状态保存，不启用自动下发，不改动无线配置。每轮重新核对控制器目录、频段、SSID、设备名、BSSID、本地网络和已生效的独立 AP，只有驱动前后采样一致才在外发 VAP 上填入编号。任一项不匹配就停用该关联。用 `local_mapped` 核对最近一次收到应答的上报，另在 UCG 客户端列表核对是否显示。执行 `be14-ucg-status --unlink-local` 可移除全部统计关联。若需设置终端型号，请在 LuCI 的无线终端详情填写手动型号，主机名不作为型号。

r76 在三个主 Wi-Fi 确认切换到 UCG Default 后，允许同一独立 AP 在 `wan/br-wan` 上沿用原 `lan/br-lan` 的统计映射。原映射保持不变，切回 LAN 后继续生效。明确停用一个射频不影响其他在线射频。试用期间、射频状态不明或桥域冲突时不沿用。地址和速率只使用当前网桥的证据。未关联 WLAN 编号时，已核实的独立终端也可上报无线信息，无需先获得 IP。

在 `be14-ucg-status --report` 的 `local_radio` 中，`ng`、`na`、`6e` 分别代表 2.4、5、6 GHz。`links` 是本次上报的链路数，`radio_links`、`channel_links`、`phy_links` 分别统计带有射频名称和频段、频道、无线制式的链路。没有终端记录时省略该项。`mapped` 表示是否带有 WLAN 编号。控制器应答不保证客户端列表已展示这些字段。

已关联统计的独立本地接口继续发送每条链路的累计收发字节和 PHY 速率。若 IPv4 邻居转入 STALE、DELAY 或 PROBE，必须同时有唯一有效的 DHCP 租约、同一无标签网桥上的动态转发表项、唯一匹配子网和同一轮驱动关联证据。邻居确认及端口学习均须在本次关联内且不满 300 秒。缺测或冲突时省略该补充地址，不用它推断型号或 MLO 归属。

r73 对明确关联统计的普通本地终端补充每秒双向无线字节。沿用 AP 计数方向，`rx_bytes-r` 为终端上传，`tx_bytes-r` 为终端下载。与 `throughput` 共用同一关联和时间窗，各自向下取整。兼容字段取自 Network 客户端读数，需另验当前控制器对 AP 上报的支持。不会把无线总量作为互联网用量，也不会将多个终端共享的 PassWall 出口流量分摊给终端。邻居老化时仅随同一份通过所有检查的租约恢复合法主机名。受管接口及 MLO 保持原路径。

`be14-ucg-status --report` 返回的 `local_rates` 只记录有主机名、双向速率以及上传和下载非零的链路数。须同时核对采样数和回执时间。应用目录查询只能提供分类信息，设备页应用和互联网账本需要在 UCG 上独立核对。同一时间窗中还要验证源地址、终端身份及双向流量，避免把路由后仅有 IP 的数据流算成已归属。

在连续收到受保护的应答时，代理按同一次关联的字节差和单调时钟计算各链路的合计吞吐量（throughput，字节/秒）。首帧、重新关联、计数回退或采样中断时不填。仅当接口清单完整、全部确认为本地接口，且本地主 LAN 已核实或有完整计数的已映射终端时，代理告知 UCG 可请求一秒刷新。应答要求快刷才会缩短间隔，采集慢时自动降频。`be14-ucg-status --report` 的 `local_activity` 记录已映射链路中带 IPv4、可计算吞吐和有流量的链路数，以及可用时的应答间隔。这些数值只能核对 R4 发出的内容。物理网口累计量属于上联，不能作为独立 DHCP 客户端或某一无线终端的互联网用量。应用归属须在网关逐终端核实。

对于 MLO 终端，代理在每个实际关联的 BSSID 下发送链路 MAC、同一 MLD 地址及本链路的计数。UniFi Network 根据 MLD 合并客户端，射频关联数按频段统计。连接同一 SSID 的普通终端单独上报。LuCI 可以显示 DNS-SD 发现的设备型号。对显式关联统计的本地独立接口，经当前网桥和邻居核实的型号作为终端提示发送，只有手动指定的型号作为自定义指纹发送给 UCG。主机名保留其独立来源。

在 R4 执行 `be14-ucg-status` 核对本机 SSID、关联数和 WLAN 匹配状态。`local (no WLAN ID)` 表示本地接口，`matched` 表示已核对受管 WLAN，`binding unconfirmed` 表示当前配置不足以确定归属。受管接口缺少分配或编号不符时，请在 UniFi 的「设置 → WiFi」核对这台 AP 的 WLAN、频段及绑定。`awaiting controller WLAN settings` 表示仍在等待控制器配置。

代理上报每个活动 BSSID 的运行信道、可读取的运行带宽和无线接口累计收发字节。状态里的 `netifd` 显示已应用的带宽配置，`operating MHz` 显示驱动读数，`?` 表示暂时无法读取。UniFi 根据连续两次字节读数计算流量速率。受管的 6 GHz WLAN 需要在控制器与 R4 上使用一致的频段和加密方式。

要在 UCG 查看每台终端使用的应用，可以把一个测试 SSID 在 R4 上桥接到独立 VLAN，在上联网口放行该标签，并由 UCG 提供 DHCP 和默认网关。R4 对这个 VLAN 保留终端源地址，UCG 的「流量识别」即可分析经过网关的连接。在 UCG 按测试手机的 IP 核对应用和流量。R4 上的代理隧道若把流量封装到外部节点，UCG 在这条路径上看到的是隧道端点。[UniFi 流量识别说明](https://help.ui.com/hc/en-us/articles/12570783535383-UniFi-Gateway-Traffic-and-Device-Identification)

## 在 LuCI 自动下发 WLAN

在 UCG「设置 → WiFi」创建使用原生网络的独立 SSID，广播 AP 选已采用的 E7。在 R4「MTK → UniFi → 设置 → WLAN 配置下发」选择「自动下发 · 独立 AP」。在「独立 AP 上联网桥」选择直连 UCG 的网络，再选择该 WLAN 和频段。每个频段可以新建独立 AP，也可以选择已停用的备用 AP。保存后，测试终端通过所选网桥向 UCG 获取 DHCP 地址。

例如，E7 通过 `lan` 采用，UCG 连接在 `wan · br-wan` 时，「管理接口」选 `lan`，「独立 AP 上联网桥」选 `wan`。代理会保存采用时的 E7 MAC。升级旧版时，如果切换管理接口后 E7 显示离线，而且本次启动还没有成功应答记录，请将管理接口选回采用时的接口。页面收到与这台 E7 匹配的 Inform 应答后会显示「已采用 · 在线」。

自动模式按实际广播的 SSID 和频段上报客户端。UCG 撤下 WLAN 或启用 BE14 无法执行的接入策略（例如 PPSK、RADIUS MAC 认证或带标签的 VLAN）时，代理会停用对应的托管 AP。恢复支持的策略后会重新启用。原有主 SSID 继续使用本地配置。

要自动建立 MLO，在 UCG 的「设置 → WiFi」打开这个 SSID 的「Multi-Link Operation (MLO)」，在 R4 选择至少两个使用 Wi-Fi 7（EHT）的频段。各链路须属于同一个控制器 MLD，并使用相同的 SSID、加密、密钥、强制 PMF 和上联网桥。当前 BE14 提供一个多链路组。若已有本地组占用，托管 SSID 按独立 AP 广播，设置页会显示原因。在 UCG 关闭 MLO 后，代理会解除自己的分组。每个频段上的多个 SSID 共用该物理射频的信道。

UCG 可按 SSID 下发 BSS 转换（802.11v）、UAPSD、DTIM、组密钥更新周期、MAC 允许或拒绝名单，以及 SAE 防拥塞阈值和同步重试上限。自动 DTIM 使用控制器给各频段的周期。组密钥周期为零时关闭定时更新。每个 BSS 最多接受 129 个不同的单播地址，空允许名单禁止所有设备。MLO 各链路须使用相同的名单和接入时间表。SAE 在单个 SSID 的阈值以外仍受适配器总负荷保护。

启用频段引导时，已在同名 5 GHz AP 附近出现的终端，在两秒内会少收到一次 2.4 GHz 探测应答。5 GHz 探测信号门槛为 −70 dBm，终端仍可选择关联频段。在信标中显示 AP 名称使用 R4 的设备名，最多 32 个 UTF-8 字节。

自动下发模式支持跨午夜和跨周的停用时间表。R4 缓存选中 WLAN 的认证配置，在控制器离线时按站点时区执行。没有下发时区时使用 R4 的系统时区，开机校时完成后才开放受时间表管理的 SSID。时间窗口切换通过 netifd 应用，使用同一无线芯片的其他终端可能短暂重连。

当前 WEXT 固件可以在自动下发模式暂停需要 PPSK、RADIUS MAC 认证、CoA 或逐终端双向限速的专用 AP。普通 WPA3、OWE 和本地 Wi-Fi 可继续使用。LuCI 会显示策略暂停的频段。

在这个 SSID 上可以用 UCG 的网关地址打开 UniFi Network。访问 R4 的 LuCI 时，使用「网络 → 接口」里上联网桥的 IPv4 地址。例如 UCG 为 `192.168.1.1`、R4 的 `br-wan` 为 `192.168.1.6` 时，两个后台分别位于这两个地址。UCG 单独分配给「BPI-R4 有线客户端」的地址用于有线设备记录。

如果该网桥属于默认拒绝入站的 `wan` 防火墙区域，可以只授权一台管理终端。在 UCG 为该终端保留 DHCP 地址，在 R4「网络 → 防火墙 → 通信规则」新建 IPv4 入站规则。源区域选 `wan`，源 IP 填保留地址，目标选「本设备（输入）」，目标 IP 填 R4 的上联地址。协议选 TCP，目标端口填 LuCI 实际监听的端口（HTTP 通常为 80，HTTPS 通常为 443），动作选「接受」。

## 保留原 Wi-Fi 并新增直连 UCG 的 Wi-Fi

在「MTK → UniFi → 设置」中保存控制器的 Inform 地址，再打开「本地直连 UCG 的 Wi-Fi」。输入一个新的 SSID 和 WPA3 个人密码，勾选有空余接口的频段，点「保存并应用」。R4 自动按到控制器的实际路由选择上联网桥，核对网关和本地地址分配服务，并在选中的频段各增设一个独立 BSS。应用可能让相应频段短暂重连。R4 会核对实际广播的 SSID 和转发中的网桥端口，成功后确认配置，超时由 rpcd 回滚。可在同一窗口移除这次新增的 Wi-Fi。

例如，原来的 `ImmortalWrt-5G` 接在 `br-lan`，继续走 R4 的 NAT 和 PassWall。连接新的 `BPI-R4-UCG` 时，终端经 `br-wan` 向 UCG 获取地址。启用 UCG 的流量识别后，经过它的直连会话可以按终端归属。代理隧道里的应用明细取决于代理端的可见信息。窗口中的「当前 Wi-Fi 接入路径」显示接口实际加入的网桥。

## 手动绑定测试 WLAN

在 UCG 创建一个普通、无 VLAN 标签的个人 WLAN，使用控制器实际下发的 WLAN ID。控制器可能使用数字编号或 24 位十六进制 ObjectId。在 R4 上选择已运行的独立测试 AP。其 UCI 节名须以 `be14_ucg_` 开头，`mode` 为 `ap`，`mldgroup` 显式为 `0`，并接到预定的测试网络。可用 `l1util list` 查看真实无线设备的 UCI 名称。例如 `be14_ucg_five` 可以绑定在已改名的 5 GHz 设备上。

在同一个 `config agent 'main'` 段加入实际的 WLAN ID 和测试 AP 的节名，然后重启服务。每个频段可以列一个节，同一 WLAN 在 UCG 上也要启用相应频段。

```uci
        option wlan_id '0123456789abcdef01234567'
        list section 'be14_ucg_five'
```

手动绑定支持通过 GCM 或经证书验证的 HTTPS 下发测试 SSID、PSK/SAE 口令、PMF、隐藏和客户端隔离，6 GHz 支持 SAE 和 OWE。MLO 由自动下发模式管理。VLAN、访客门户、控制器远程刷机和全站无线电参数在此版本的管理范围以外。代理只向 UCG 发送 `iwinfo` 实测到的活动 SSID。配置变化后由 netifd 重载，无线回读超时会恢复先前的绑定配置。日志可用 `logread -e be14-ucg` 查看。

## 实机验收

1. 在 Cloud Gateway Fiber 的 UniFi Network 11.1.50 上，确认 R4 的管理 MAC 从「等待采用」变为「在线」。
2. 重启 R4，确认相同设备记录自动在线，并显示 2.4、5、6 GHz 三个无线电。
3. 在 UCG 修改绑定的测试 SSID。用另一台支持对应频段的终端扫描并连接新名称，核对 BSSID 和连接频段。R4 上可用 `ubus call network.wireless status` 确定接口，再用 `iwinfo <接口名> info` 交叉检查。

## 统计字段核对

本地 AP 无需绑定控制器 WLAN。支持旧配置中只有一项的 `list device`，仅用于读取本地 AP，需要与 netifd 的运行接口匹配。多设备列表、受管配置和存在旧绑定的列表不作本地推断。旧版 `option mlo 'true'` 还需要 netifd 确认和驱动分组吻合。不会重写无线配置。

从旧版恢复后，先运行 `be14-ucg-status`。如果出现 `Incomplete AP inventory`，核对提示频段的已启用 AP、实际运行接口和广播状态。任一频段的接口清单不完整时，本次上报会省略整张 VAP 表，避免误报其他 AP 已下线。不要为了上报把本地 SSID 加入下发绑定，也不要借用同名 WLAN 编号。

`be14-ucg-status --report` 的 `by_binding` 将同一份已获回执的报告按 `local`（已核实本地）、`managed`（编号匹配的受管接口）和 `unconfirmed`（归属未核实）分别统计。各组 `vaps` 和 `station_tables` 是接口数和实际带终端表的接口数。`links` 是这些表中的链路行数，MLO 多链路可以对应同一终端。没有终端表时链路数为 null，空表为 0。整张 VAP 表被省略时 `by_binding` 为 null，结合 `inventory_incomplete` 排查。这些统计只在本机生成，不会改变发往控制器的字段。

已配对后用 `be14-ucg-status --report` 查看最近 120 秒内经保护的回执所对应的 AP 报告概况。`measured_links` 统计双向字节计数齐全的链路，`rx_rate_links` 和 `tx_rate_links` 分别统计带接收和发送 PHY 速率的链路。未上报任何终端表时这三项为空。计数不能证明控制器已经保存字段。最近一份带无线配置的回执特征最多保留 24 小时，缺测会省略。`dpi`、`flow`、`site` 仅说明配置键名含对应标记，不能证明功能已开启或控制器能接收统计。仅在本机受限的运行时文件中暂存桥、链路和 MLD 地址关系，供 Traffic 验证。上报格式与 WLAN 配置保持原样。
