# BPI-R4 BE14 接入 UniFi Network

`be14-ucg` 在 R4 上向指定控制器的 `/inform` 发起连接。UCG 通过 E7 的型号代码 `UAPA697` 和系统 ID `a697` 识别这台三频 AP。设备名和管理 MAC 来自 R4。设备页的版本字段用于协议兼容，R4 的固件由 ImmortalWrt 更新。软件包随 WEXT 固件安装，首次启用需要指定控制器地址。

从 r98 起，心跳通过 `be14_collect.so` 读取系统负载、温度和风扇转速。带 `phy80211` 的接口可直接通过 nl80211 采集站点空闲时长和当前信道利用率，省去启动 `iw` 和解析全文。驱动支持 BRF1 时优先使用被动信道采样，原生库在同一次读取中计算信道占用和收发比例。旧版采集库保留 Python 读取路径。中断的无线采样不续用旧窗口，首次采样或切换接口、频率、带宽后须等下一轮才能计算信道差值。

r99 将同一轮已确认的客户端计数器批量交给原生库，计算各链路字节速率、MLO 合计和无线电重试率。任一链路的字节计数回退都会使该客户端本轮速率失效。重试率按物理无线电汇总重试和未重试的 MPDU 后计算。关联校验、确认时机和短窗口平滑仍由 Python 管理，缺少新接口时沿用 Python 计算。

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

r80 支持在 R4 继续负责 DHCP、网关和 PassWall 分流时独立上报。已采用且使用受保护通信的 AP 可以直接报告 `lan/br-lan` 下的三个本地主 Wi-Fi。无需切换到 Default、由控制器下发 SSID 或关联 WLAN 编号。

r92 保留 UniFi 采用、无线配置和统计，移除专用网关及其回程控制。代理重启不再切换主无线、重载网络或要求终端重新关联。固件中的 mtwifi-cfg r45 在升级时一次性识别旧版三频接管标记。只有标记完整、LAN 和 DHCP 配置匹配且无冲突时才恢复 R4 LAN。手工绑定的 VLAN 和控制器管理的 SSID 保持原样。

通用 WireGuard 插件独立保留。若 UCG 的策略仍引用旧专用隧道，升级前请先调整该策略，避免流量送往失效的下一跳。

保留配置升级前，在当前固件执行 `sysupgrade -l`。核对已存在的 `/etc/config/wireless`、`/etc/config/be14_ucg`、`/etc/be14-ucg/state.json`，使用本地 MLO 分组时还要核对 `/etc/mtwifi-cfg/mlo-groups.json`。备份含无线和采用凭据，请加密离线保存。r93 的清单只对从该版本开始制作的备份生效，无法补回旧备份遗漏的文件。

开机时 S18 先核对 UCG 托管的副 SSID，S19 再恢复未完成的本地 MLO 操作。若本地快照的组号已被其他 AP 占用，恢复会停止。升级后先检查各成员的 SSID、安全设置和网络，再等所有频段启动并核实实际分组。DFS 等待期间可能暂未确认，配置已保存不代表终端已建立多链路。

mtwifi-cfg r45 提供 `mtwifi-fdb`，通过内核 Netlink 读取桥转发表，减少整表 JSON 转换。代理仅将同一座桥内唯一、近期学习到且与无线端口和 VLAN 匹配的记录用于核对客户端地址。冲突、过期、接口消失或读取中断时放弃对应证据。旧版固件缺少该程序时沿用 `bridge` 命令。

* `be14-ucg-status --report` 的 `lan` 汇总最近一次收到受保护应答的无线报告。`clients` 按终端计数，`links` 按关联链路计数。MLO 的各链路只贡献自己的字节，地址只附在一个归属行。IPv4 限于当前 LAN 唯一子网。缺少近期 ARP 时，必须有同一有效租约、两次匹配的驱动收包证据和动态转发表。旧网段候选仅在本机计入 `old_subnet_clients`。
* `ipv6_global_clients` 和 `ipv6_ula_clients` 分别统计有全球单播地址和本地唯一地址的终端，同一终端可能同时计入两项。LAN 只报告当前有效的 /64 下最多八个地址。邻居补充要求同一关联、匹配的转发表、近 300 秒内的确认且无冲突。全球地址还可由驱动及桥接证据确认。地址存在不能证明公网可达或隧道已有业务。
* `wlan_bytes` 是本次关联的无线累计字节，包含局域网流量。`wlan_bytes_per_second` 是连续采样间的平均字节速率，`up` 为终端上传，`down` 为终端下载。清单或计数不全时省略相应合计。任一链路更换、重连、计数回退或回执中断时，整组重新建立速率基线。
* `requested_seconds` 是控制器请求的间隔，`rate_window_ms` 是实际计算速率的采样间隔。普通 LAN 终端无需绑定 WLAN 编号也会纳入 `local_activity` 和 `local_rates`。采集或应答过慢时自动降低频率。
* `be14-ucg-status --applications` 按需读取可选的 Traffic `getWindow`，只匹配覆盖整个窗口的同一无线终端。这条命令只读，本地明细与正常心跳中的应用汇总分开。窗口编号 `id` 相同的读数只算一次。`classified_pct` 按该终端本窗口的上下行字节计算。`attribution` 区分 Traffic 标签、专用服务域名补充和未识别流量。`services` 和 `evidence` 是同一应用的细分，可选的 `dpi_id` 只表示名称或别名匹配。`unclassified_breakdown` 细分未识别字节，未匹配的终端及溢出行纳入 `outside_selection`。可核对的 `ct_sources` 是原字节的来源拆分，已包含 PPE 回写，不能再与无线、网口或全局硬件计数相加。

r85 在 R4 LAN 模式下补充上联邻居和终端地址证据。

* 原有 `lldpcli` 无有效邻居时，已配对的 GCM 连接可以在通往控制器的物理口被动接收 LLDP。只识别 MAC 格式的机箱 ID 和与帧源一致的 MAC 端口 ID。按通告生存期过期，最多保留 120 秒。端口、载波或配对变化时丢弃缓存。无主动发包、混杂模式、额外守护进程或转发设置变更。`--report` 的 `lldp_source` 显示来源或监听状态，`lldp_neighbors` 是报文中的邻居数。控制器自行选择拓扑来源。
* 单链路终端的当前关联、唯一有效 LAN 租约、本地子网和无线表地址连续一致时，普通 GCM 加密报告会在 `fingerprints.hosts[].ip` 中复用该 IPv4。保留手工设置的型号。没有手工型号时仅附已核实的 IP 和 MAC。跳过冲突、旧网段、MLO 和清单不完整的情况。`lan.fingerprint_ipv4_clients` 为该次附带地址的指纹数。
* `--report` 直接列出最近一次收到受保护应答的 `post_at_ms`、`reply_at_ms` 和 `inform_uplink`。`--applications` 在有匹配终端时，将同一组值列在 `last_inform` 中。时间为本机发起请求和读完应答的 Unix 毫秒值。上联计数来自 R4 的 `if_table`，全机只列一次。`wireless[].last_inform_wlan.fingerprint_ipv4` 表示该次终端指纹带有地址。实时查看结束后，短采样回执的有效期考虑下一轮常规心跳，仍标明实际样本年龄。
* 应用匹配冲突行只保留在 R4。`be14-ucg-status --report` 的 `application_window` 表示最近收到应答的心跳是否包含应用统计或为何跳过，`application_report` 记录最近一次尝试上报时的窗口、字节、终端数、应用条目数和应答状态。两者可能属于不同时间。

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

* 普通报告带有频谱、射频窗口字段、射频运行评分或 r85 新增的邻居和地址证据并收到 HTTP 400 或 422 时，当前配对暂停这些可选字段 30 分钟。下一轮重新采集，不重发原报文。兼容模式下的回执会显示 `radio_extensions_paused` 和 `lan_extensions_paused`。带应用汇总的报告被拒绝时先单独暂停应用汇总。

r81 在本地管理射频时补充以下数据。

* `--report` 的 `local_radio` 按有终端的 BSS 列出实测频宽、信道占用、平均信号和双向无线速率等可用项。`retry_delta_links` 表示可核对重试增量的链路数，`experience_links` 表示带体验分的链路数。短暂只收到旧制式控制帧时，同一关联、信道和频宽下已观测的无线制式最多保留 60 秒。速率、信号、空间流数不沿用旧值。
* `satisfaction` 是 R4 的无线体验估算。参考 [UAP 上报字段与评分说明](https://github.com/antoniocosta/unifi-openwrt/blob/main/docs/internals.md)，重试分要求窗口内至少 30 个 MPDU。5 GHz 与 6 GHz 的 PHY 分要求有下行增量、发送速率、总忙时及本机收发占用。各指标最多平滑 5 次，取较低分，按 60 至 100 的范围发送。该分数不衡量互联网时延、DNS 或应用质量。
* `--applications` 的 `clients` 展示 Traffic 窗口内的应用和上下行速率，`wireless` 按同一终端列出实时链路及 `last_inform_wlan`。后者来自最近收到受保护应答的无线采样。`up_bps`、`down_bps` 单位是 bit/s，方向以终端为准。两组窗口各有 `interval_ms`，不可相加或相互补差。无线链路的 `rx_rate`、`tx_rate` 是 AP 视角的 PHY 速率，单位为 kbit/s。
* `association_coverage` 区分有匹配记录、没有匹配行和无法确认终端全程在线。`excluded` 解释 `outside_selection` 中的字节去向。缺少 Traffic 窗口或某台终端的回执速率时，相应结果标记为不可用或为空。回执文件仅保留最新一轮的关联摘要、无线速率和分链路体验分，不写入应用明细。只有同一配对、网桥和关联代次才能匹配 `last_inform_wlan`，其中的 `experience` 只列出实际发送了分数的链路。

AP 报告的回执只能证明控制器应答。保留 NAT 时，UCG 看到的出口连接可能只属于 R4。没有已确认的原生应用用量导入通道，代理不会伪造 Flows 或分摊共享代理连接。

## LAN 客户端身份和应用归属（r88）

单链路无线终端换 IPv4 时重新建立速率基线，即使 Wi-Fi 没有断开。新地址首帧只提供当前地址和累计值。纯 LAN 模式下，在控制器要求 10 到 14 秒空闲心跳且应答及时的情况下，下一次采样可提前到 3 秒。连续核验同一地址后才附带指纹地址。应用窗口必须完整落在同一配对、关联和有效地址的观测区间内。`awaiting_bound_window` 表示等待完整窗口。变更期间不补传旧地址的字节。

一台终端仍使用旧网段时，跳过该终端和冲突地址，其他符合条件的终端继续上报。切回 LAN 后，只有当前租约、可达邻居、两次无线收包证据和动态转发表一致，且 WAN 侧没有该终端的转发表记录时，才可排除一条不同地址、确认时间更早的 WAN 过期邻居记录。保留所有网络配置及邻居表原状。

* `be14-ucg-status --report` 的 `lan.confirmed_binding_clients` 表示连续核实过的地址数量。与 `verified_lease_clients` 和 `fingerprint_ipv4_clients` 对照，可区分本次租约、连续确认及随帧发送三个阶段。
* 没有型号时只附 IP 和 MAC 的指纹组合尚需控制器验证。包含这种组合的请求若收到 HTTP 400 或 422，当前代理对该配对暂停此组合 30 分钟，`lan.address_only_paused` 为真。原有手工型号和无线字段继续工作。若该帧还带应用统计，应用汇总仍按原来的拒绝策略暂停，不重发。
* `be14-ucg-status --applications` 的 `wireless[]` 按 MAC 列出当前 `verified_ipv4` 和匹配的 `last_inform_wlan`。其中 `binding_confirmed` 表示最近应答对应的地址仍能核实。`last_application_inform` 只保留该终端最近一次收到受保护应答的应用窗口编号、时间、条目数和上下行总字节，最长 120 秒。它可能早于当前无线采样，不能按心跳重复求和。不会写入应用名、目的地址或站点。
* AP 端记录只能证明随帧发送和收到应答。跨网段环境中，网关可以按源 IP 识别应用，同时只有下一跳路由器出现在网关端口表中。核对时分别查看同一时段的 AP 终端表、网关端口表、网关指纹和 DPI 记录，再对照客户端方向速率与按 MAC 查询的应用数据。代理不改写网关邻居、端口表或路由，无法从应答确认控制器入账。

## 应用汇总和 Default 无线统计

已采用的 R4 在 LAN 模式下默认随正常 GCM 加密 Inform 发送顶层 `dpi_stats`。不单独建立连接，不需要新增 SSID。关闭上报可设 `be14_ucg.main.dpi_reporting=0`，不影响本地 Traffic。未开启代理、未完成配对、自动下发模式或地址归属不明时不会发送。

Traffic 需要当前控制器的完整应用目录。换控制器时先在 R4 用 `python3 -B /usr/share/traffic/unifi.py < pages.json` 导入按 offset 排列的全部目录响应构成的 JSON 数组。无需在 R4 保存 API 密钥。通过 `be14-ucg-status --applications` 核对 `dpi_catalogue` 和当前窗口的分类依据。

代理读取 Traffic 的最新有效窗口。只选取全程关联、单链路、已有 IPv4 与唯一有效租约一致的无线终端。只汇总有流量线索或本机 DNS 证据、目录 ID 和分类都能核实的字节。同一终端的不同名称解析到同一 ID 时合并。终端下载为 `rxBytes`，上传为 `txBytes`。已有 IP、MAC、起止时间、分类和应用编号随汇总一起发送。域名、目的地址、报文和原始明细留在 R4。

对没有目录匹配的 `OpenAI` 和 `iTunes Store` 逐行核对服务。仅当同一行的 `flow_hint` 或 `client_dns` 分别指向 ChatGPT 或 iTunes/App Store，且目标在当前目录中唯一时，才使用该服务的 ID。存在名称歧义、已有别名或 ID 冲突时不做此转换。不会将 OpenAI API 流量归入 ChatGPT。

窗口在发送前登记，代理重启、请求失败或响应丢失都不重发。在纯 LAN、采样完整且响应及时的情况下，代理会根据 Traffic 采样周期缩短 10 到 14 秒的空闲心跳。只消费心跳时可见的最新窗口，间隔内被替换的窗口没有补传。缺少回执或控制器拒绝时暂停应用扩展 30 分钟，普通心跳继续。状态中的 `authenticated_reply` 只确认整帧收到认证应答，`ucg_accounting=unverified` 表示无法从 R4 判断网关是否入账。UCG 也可能自行统计相同连接，不能把两边的结果相加。

对仍有完整旧版 Default 标记的配置，桥、接口和关联均通过核对的主 Wi-Fi 可在没有 WLAN ID 的情况下上报双向实时速率。普通终端和 MLO 终端都需通过完整关联校验。每条链路单独计算，终端数按设备去重。切换后的首帧只建立基线。后续使用连续应答间的累计字节差和实际采样时长。被动采样不会改变桥、路由或加速配置。

r89 让已核实的 Default 主 Wi-Fi 使用与 LAN 相同的无线体验评分。链路评分依据连续的 MPDU 重试计数，或 5 GHz 和 6 GHz 上有下载时的实测 PHY 速率与信道占用。切换桥、重新关联或变更信道后重新采样，缺少证据时省略评分。Default 保留单窗口速率，不使用 LAN 租约，也不重复发送 LAN 应用统计。

通过 `be14-ucg-status --report` 查看最近收到受保护应答的上报。在 `local_radio` 中，`native_default` 标明已核实的 Default 接口，`fresh_experience_links` 是当轮新评分的链路数，`experience_links` 还包括符合条件的短时沿用值。射频汇总见 `radio_stats`。若控制器拒绝可选射频字段并触发退避，`radio_extensions_paused` 为真，Default 暂停评分并保留速率采样。回执不能证明控制器已展示评分。

## 为单个无线网络设置协议上限

使用 `mtwifi-cfg` 1-r43 及以上版本，在目标 `wifi-iface` 的 AP 配置段里设置 `option phymode 'VHT'`，即可把该 5 GHz SSID 限制在 Wi-Fi 5。删除该选项后跟随射频。不会提升射频能力，也不改变其他 SSID 的上限、信道和带宽。2.4 GHz 支持 NOHT、HT、HE、EHT，5 GHz 还支持 VHT，6 GHz 仅支持 HE 和 EHT。已有 MLO 成员须先退出多链路组才能设为低于 EHT 的上限。

## 在 UniFi 查看 Wi-Fi 客户端

R4 通过 `iwinfo assoclist` 逐个 BSSID 读取关联终端，并向已配对的控制器上报信号、速率及可确认的地址信息。对于已绑定的受管接口，代理核对本机配置、运行状态、频段、完整 SSID 和控制器分配的 WLAN 编号。只读取状态不会触发重新配置。

本地创建的 SSID 可上报关联终端、实测速率和无线计数。默认不会用同名 WLAN 的编号。本地 MLO 还须核实配置、实际生效的多链路组、桥域、加密方式、关联代次和唯一建立链路。网络接口状态暂时缺测时，若配置或在线端口能确定逻辑网络对应的设备，且两次驱动采样确认了同一网桥、VLAN 和关联，可保留各链路的实测 PHY 速率和计数，省略 IP 和主机名。网络明确停用、切换中或归属冲突时不据此恢复 MLO 关联。控制器是否保存和展示这些字段还需对照同一时窗的回读。这里不导入应用或网站历史。

需要将本地非 MLO 接口的统计关联到 UCG 中已经确认的对应 WLAN 时，在完成采用并收到完整报告后执行以下命令。三项须与现场的频段、SSID 完全一致。可按需只列部分接口，每次成功执行会替换整份统计映射。

```sh
be14-ucg-status --link-local 'ng=ImmortalWrt-2.4G' 'na=ImmortalWrt-5G' '6e=ImmortalWrt-6G'
be14-ucg-status --report
```

映射随配对状态保存，不启用自动下发，不改动无线配置。每轮重新核对控制器目录、频段、SSID、设备名、BSSID、本地网络和已生效的独立 AP，只有驱动前后采样一致才在外发 VAP 上填入编号。任一项不匹配就停用该关联。用 `local_mapped` 核对最近一次收到应答的上报，另在 UCG 客户端列表核对是否显示。执行 `be14-ucg-status --unlink-local` 可移除全部统计关联。若需设置终端型号，请在 LuCI 的无线终端详情填写手动型号，主机名不作为型号。

旧版已确认的 Default 主接口只保留被动统计兼容。统计映射不会触发切桥，也不适用于手工配置的 VLAN。新部署请按实际接口绑定无线网络。

通过 VLAN 桥接插件迁移主无线后，原 LAN 的统计映射仅在接口、BSSID、频段、SSID 和控制器 WLAN 编号仍唯一匹配、且运行中的网桥通过校验时沿用。地址按当前桥重新核对。启用 PassWall 分流时，若驱动没有记录终端 IPv4，可使用最近 60 秒内终端与网关的双向记录，并核对无线关联和网桥转发表。记录过期或地址冲突时不据此填写 IP。

无线体验分值来自 AP 本轮有效测量。控制器能否在客户端详情中显示该分值，仍需在对应的 UniFi Network 版本上核实。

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

## Wi-Fi 7 链路诊断与配置

配套私有 WEXT 驱动通过 BML9 提供可选的链路快照。仅打开 UniFi 客户端详情时按需读取。没有驱动标记、关联正在变化、成员数不全或关联标识不匹配时，界面省略扩展信息。控制器 Inform 和常规轮询继续使用原来的接口。

- 链路编号是协议 ID。Setup 指建立关联的链路，TID 使能取自驱动的上下行映射。每个位对应一个 TID，映射不代表同时收发、吞吐量或硬件卸载命中。
- EMLSR、EMLMR、EPCS 和 MSCS 表示终端声明的能力。EPCS 沿用 WAPP 的授权路径。驱动接受命令后仍需固件完成。
- 无线高级设置支持同芯片统一设置 EMLSR、切换超时编码（0–10）、工作模式通知和 T2LM 协商。默认沿用 DAT。选择恢复配置文件值会还原首次覆盖前的字段。修改无线配置可能引起终端重连。
- T2LM 的 1 表示所有 TID 使用同一组链路，3 表示允许不同集合，0 表示禁用。接收端支持完整八个 TID 的双向协商与默认映射。切换时间与预期持续时间字段暂不接受。无自动发起策略。
- 6 GHz 页面只展示已配置的静态边缘打孔位图。实际可用带宽需查无线链路和终端数据。

验收时分别记录单链路和多链路下的 IPv4、IPv6 双向吞吐、重传率、CPU、PPE 绑定和 WHNAT 计数。测试单链路退出、CAC 成功与失败、协商拒绝与超时、恢复配置后重新关联。确认其余频段继续转发，核对每个协议 ID 与同一终端的实际链路地址。

### 无线策略只读诊断

使用 `be14-ucg-status --radio-policy rax0` 读取指定 AP，接口名按实际部署填写。
`--watch-radio-policy rax0` 在前台每 10 秒读取一次，仅在状态变化时输出一行 JSON，Ctrl+C 停止。
默认不启动监控，不写配置，不参与 Inform 轮询。旧驱动、接口不匹配或读取失败返回 unavailable。

- eml_config 是 AP 的配置回读。终端能力另见 BML9。当前驱动没有可验证的 EMLMR 运行确认，emlmr_operational 保持 null。
- he_power_mode 按驱动构造 HE 操作字段的分支推导，不能证明 AP 正在发射。afc_state 区分未编译、空闲、停用、等待和运行。
- limits_20mhz 只列出驱动响应表中可解析的 20 MHz 中心频率与调整后功率上限，取 EIRP 与 PSD 加 13 dB 的较小值。空表、异常值和不完整的功率对不能当作许可。未推算宽信道授权。
- expiry_raw 原样保留驱动数值。缺少可信授权服务及时间基准，无法确认有效期。grant_verified 和 auto_sp 固定为 false。当前 WEXT 固件不使用此快照改变发射功率。

可选用法 `be14-ucg-status --watch-radio-policy rax0 request.json response.json`。仅在前台离线比对单条 AFC 1.4 请求及应答，无需上传文件。使用应答中的 UTC 到期时间和本机时钟，提前 5 分钟提示，过期后不再输出离线频率。仅与驱动核对 20 MHz。另列响应明确给出的 40/80/160/320 MHz 中心频率与上限。提供频率区间时必须完整覆盖，多个上限取较小值。只读文件不验证设备位置、服务端身份或硬件能力，不能替代 AFC 服务。请求可能包含位置及设备标识，请限制文件权限。

### 固件试用与诊断

- 两条固件线的 BE14000 默认使用 [MediaTek 20261209](https://github.com/mediatek/softmac_mt76/commit/00bdb343c495d65b57e287e8fc1bc565aaaa55a7)，以完整的 WM、WA、ROM 补丁和测试固件为一组。如需回退，可使用 20260721 的整套旧镜像。不要混换单个二进制。
- 新驱动提供 BWP2 和 BMLA，旧采集端仍可请求 BWP1 和 BML9。固件日期只表示 WM 和 WA 的自报值。驱动重载、无线子系统复位或进入停发保护后，不再沿用已有在线查询结果。
- 仅在编入 `CONFIG_MTK_WIFI7_6G_AFC_SUPPORT` 时使用私有 AFC 保护。未核实固件自主截止能力时拒绝 SP。异常 RUN 进入 HOLD 并按频段请求停发。pending 表示尚未得到成功结果，command_ack 只表示命令成功，不能证明空口已经静默。隔离后不自动恢复 SP。
- 终端详情按需读取最多 16 个具备 MR 能力的关联项。只读当前硬件页，不切换页。无法稳定核对 MAC 和关联代次时返回 null。位图为 0、非零或未知均不启用 MR。

### AFC 在线查询与 EML 运行限制

BE14000 私有驱动的 6 GHz 构建默认包含 AFC 保护。运行时保持 LPI，在线查询和自动标准功率默认关闭。无线编辑页的“设备配置 → 6 GHz / AFC”仅在点击“读取状态”或开启查询时核对本机。MLO 页面不再采集或展示额外的链路状态。

在已获运营方核准的设备上先单独配置 `/etc/be14-afc.json`，再在对应的 6 GHz 接入点开启“AFC 在线查询”并保存应用。全机共用一个查询服务。开关只写 `be14_afc.main.enabled`，由 procd 重载 `be14-afc`。旧固件缺少配置或权限时开关只读。未配置服务或驱动不支持时不发送请求。关闭查询无需有效配置。不要把服务凭据、设备序列号或位置提交到仓库或打进镜像。

- 使用 root 独占的 0600 普通文件 `/etc/be14-afc.json`。字段包括布尔值 `enabled`、`auto_sp`（缺省 false）、6 GHz AP 的 `interface` 与小写 `bssid`、无查询参数的 HTTPS `endpoint` 和定位失效 Unix 秒数 `location_valid_until`（未来 30 秒至 24 小时）。提供 `token` 或配对的 `cert`、`key` 文件路径，可选 `ca`。证书及密钥路径均限 /etc 下的 root 独占普通文件。
- `inquiry` 是运营方提供的单条 AFC 1.4 请求对象，含 deviceDescriptor、一个 certificationId、location 的 ellipse 和 elevation，以及 inquiredFrequencyRange 或 inquiredChannels。每次查询生成新 requestId。拒绝重定向。配置或位置更新后重启该服务。
- 使用 `/etc/init.d/be14-afc restart` 加载配置，`be14-ucg-status --afc` 读取结果，`logread -e be14-afc` 检查事件。系统须已收到校时通知。查询失败按 30 秒至 15 分钟退避，旧结果失效。有效期取回复、定位和 12 小时上限中的最短值，约在 80% 时刷新。进程退出、时钟跳变、配置或 AP 变化均不沿用旧结果。运行文件放在 /var/run，不持久化授权。
- response_received 仅说明完成在线交换。当前 WEXT 缺少原子功率表提交、固件到期停发及确认接口，即使请求 auto_sp 也保持关闭。不会自动改变国家码、信道、LPI 或其他无线设置。
- 私有 MCU 的 STA_REC 0x29 仅定义 EMLSR。驱动屏蔽不具备执行路径的 AP EMLMR 通告并隔离 MR 通知。终端能力、DAT 配置和实际工作模式分别报告。不能从终端支持推断 AP 已运行 MR。
