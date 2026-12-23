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

## 在 UniFi 查看 Wi-Fi 客户端

R4 通过 `iwinfo assoclist` 逐个 BSSID 读取关联终端，并向已配对的控制器上报信号、速率及可确认的地址信息。对于已绑定的受管接口，代理核对本机配置、运行状态、频段、完整 SSID 和控制器分配的 WLAN 编号。只读取状态不会触发重新配置。

本地创建的 SSID 可上报关联终端、实测速率和无线计数。默认不会用同名 WLAN 的编号。本地 MLO 还须核实配置、实际生效的多链路组、桥域、加密方式、关联代次和唯一建立链路。网络接口状态暂时缺测时，若配置或在线端口能确定逻辑网络对应的设备，且两次驱动采样确认了同一网桥、VLAN 和关联，可保留各链路的实测 PHY 速率和计数，省略 IP 和主机名。网络明确停用、切换中或归属冲突时不据此恢复 MLO 关联。控制器是否保存和展示这些字段还需对照同一时窗的回读。这里不导入应用或网站历史。

需要将本地非 MLO 接口的统计关联到 UCG 中已经确认的对应 WLAN 时，在完成采用并收到完整报告后执行以下命令。三项须与现场的频段、SSID 完全一致。可按需只列部分接口，每次成功执行会替换整份统计映射。

```sh
be14-ucg-status --link-local 'ng=ImmortalWrt-2.4G' 'na=ImmortalWrt-5G' '6e=ImmortalWrt-6G'
be14-ucg-status --report
```

映射随配对状态保存，不启用自动下发，不改动无线配置。每轮重新核对控制器目录、频段、SSID、设备名、BSSID、本地网络和已生效的独立 AP，只有驱动前后采样一致才在外发 VAP 上填入编号。任一项不匹配就停用该关联。用 `local_mapped` 核对最近一次收到应答的上报，另在 UCG 客户端列表核对是否显示。执行 `be14-ucg-status --unlink-local` 可移除全部统计关联。若需设置终端型号，请在 LuCI 的无线终端详情填写手动型号，主机名不作为型号。

已关联统计的独立本地接口继续发送每条链路的累计收发字节和 PHY 速率。若 IPv4 邻居转入 STALE、DELAY 或 PROBE，必须同时有唯一有效的 DHCP 租约、同一无标签网桥上的动态转发表项、唯一匹配子网和同一轮驱动关联证据。邻居确认及端口学习均须在本次关联内且不满 300 秒。缺测或冲突时省略该补充地址，不用它推断型号、主机名或 MLO 归属。

在连续收到受保护的应答时，代理按同一次关联的字节差和单调时钟计算每台终端的合计吞吐量（throughput，字节/秒）。首帧、重新关联、计数回退或采样中断时不填。仅当所有接口均确认为本地接口且至少一条已映射链路有完整计数时，代理告知 UCG 可请求一秒刷新。应答要求快刷才会缩短间隔，采集慢时自动降频。`be14-ucg-status --report` 的 `local_activity` 记录带 IPv4、可计算吞吐和有流量的链路数，以及可用时的应答间隔。这些数值只能核对 R4 发出的内容。物理网口累计量属于上联，不能作为独立 DHCP 客户端或某一无线终端的互联网用量。应用归属须在网关逐终端核实。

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
