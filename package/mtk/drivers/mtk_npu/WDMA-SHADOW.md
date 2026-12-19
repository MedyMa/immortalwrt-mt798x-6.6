# BPI-R4 独立 DMA 副本实验

## 适用范围

目标是观察 MT7988 上经 WED V3 的无线单播以太网帧。原包继续走 WED、WDMA、PPE 或主机既有路径。三个 TOPS 核各轮询一组 WED 生产指针和计数，HPDMA 将符合条件的帧复制到独立 SRAM。第四个核独占副本 TDMA 环，经 PSE 直回后逐字节核验。TDMA 没有直接接管原包，尚无芯片自动一入双出的证据。管理帧、空口重传、组播、绕过 WED 的包都不能由此计量。

默认固件继续使用原厂 NPU。实验模式单独编译、手工加载，不能与原厂 NPU 并行。该模式不调用 HNAT 引流，不改原环索引、预算或 FOE。Linux 负责缓冲区生存期和主机发送元数据，仍有锁、引用、内存和总线开销。未验证实机覆盖率、吞吐或原包无损，禁止在唯一的主路由上切换。

## 普通固件的只读检查

只在需要时以管理员身份读一次原有节点，限定输出为聚合统计。

```sh
for f in /proc/warp_ctrl/warp*/wdma; do
    [ -r "$f" ] || continue
    grep '^wdma_shape ' "$f"
done
```

每台 WED 的 q=0 为 WDMA TX 上行，q=1、2 为两个 WPDMA TX 下行。stable 与 changing 是两次读取相符和变化的槽数。populated 是地址非空的槽数，last 是其中带结束标记的槽数。len8、len16 是两种候选长度编码的匹配数，both 表示有歧义。上行只接受 len8_port3 格式，下行检查 hif128。占用槽可能保留历史内容。这里不读取帧内容，不输出地址，不累计包数，不证明副本送达。无输出时先核对驱动版本、权限和环布局。不要据此猜测描述符写入格式。

## 专用测试板

要求有串口、可恢复镜像、独立收发端和隔离网络。仅用于自己的测试流量。专用构建需要非安全启动 BPI-R4、4 KiB 页、WARP V3、MT7990、WED 与 HNAT，关闭 EN_HWIFI_NPU_SUPPORT、原厂 kmod-npu 及其依赖包、原厂安全固件和 mirror bundle。选中 kmod-npu-unicast 和 KERNEL_MTK_WDMA_SHADOW，重新生成整套内核和模块。确认内核 .config 中 MTK_HNAT_WDMA_COPY、MTK_WDMA_SHADOW 都为 y。不要混装不同配置的模块。

每轮重新生成十进制 TOKEN，只在同一轮的两台终端和路由器之间共用。把 tools/verify_shadow.py 和固件树 package/mtk/applications/luci-app-dpdk/tools/s07/sequence.py 放在两端同一目录。使用 Python 3.9 或更新版本。地址使用私网单播 IPv4 或 fd00::/8，每轮两端同一地址族，使用 UDP 47988 和 47989 端口。

1. 在终端用 `python3 verify_shadow.py token` 取得 TOKEN。在专用测试板等 WARP 和无线就绪后，加载 `insmod mtk-wdma-copy.ko arm=0x57445301 token="$TOKEN" shadow_stall=0`。模块路径按镜像实际位置填写。不要传 existing_flows 或 rules。
2. 在测试板执行 `cat /sys/bus/platform/drivers/mt7988-unicast/*/stats >before.txt`。检查 active=1、canary=1、s07_token 对应本轮、pending=0，且每个队列的 offered 等于 rx。遇到 EAGAIN 时在空闲时重读。任何启动失败、设备重置、DMA 超时或计数异常都要停止验收。
3. 先在独立有线端执行 `python3 verify_shadow.py receive "$WIRED" "$WIRELESS" "$TOKEN" >rx.json`，再在无线端执行 `python3 verify_shadow.py send "$WIRELESS" "$WIRED" "$TOKEN" >tx.json`。每个请求必须收到对端的完整回显才会发送下一包。
4. 两端完成后，等队列清空，以相同方式保存 after.txt。将四个文件放在一起，执行 `python3 verify_shadow.py compare up tx.json rx.json before.txt after.txt`。原包、TDMA 环与生产队列分别对账。下行调换收发端和地址，使用 down。两台独立无线终端经同一 R4 转发时使用 peer，并确认双向位图。不能使用同机回环代替设备。
5. 每种方向先做基线，再用全新会话、全新 TOKEN 和 shadow_stall=1 重做，两端 send 和 receive 都加 `--stall`。只在序号 0 通过 TDMA 比较后暂停副本消费者一次，持续 500 ms。序号 1 至 6 要在暂停期进入私有队列，随后 25 包要在恢复后完成。保留双方、测试板和测试拓扑的独立记录。会话结束后在专用板正常卸载模块。若硬件无法确认停机，驱动会保留内存引用，停止实验并断电恢复，禁止强制卸载。

## 结果边界

* 统计中的 q 为 3 × 无线电编号加上述本地队列号。host 与 pao 分开显示主机发送和硬件聚合。每个描述符可能有多个子帧。只接受 14 至 1536 字节的连续帧。设备地址必须符合内核登记的 32 位直映范围，内存复用、格式不明、跨段和队列满都会拒绝副本。每个无线电 32 个私有槽。一次 HPDMA 复制要通过二次读取、地址授权及生产进度复核。
* 内核按 4 MiB 范围按需分配映射表，表最多 24 MiB。另有最多 131072 个页引用名额及主机发送记录。主机引用限制为 8192 个 skb，合计 truesize 不超过 16 MiB。页引用可能延长原缓冲存活时间。三个读核都越过撤销点后才回收。独立队列不能保证没有共享资源竞争。
* 缺包、重复、错误方向、内容不一致、未清队列、丢弃计数增长、会话改变、重置、无法对账都不得通过。暂停记录是副本入队时的阶段，端点回显逐包串行。它不能证明所有包在任意故障下均无损。即便对账通过，hardware_fork_verified 仍为 false。该字段专指芯片自主硬件分叉，不能用固件调度的 DMA 或模拟数据替代。
* 应对普通单播、不同无线电、不同下行队列、聚合、主机 TX、IPv4、IPv6 分别采样。空队列或缺少端点的场景保留为未验证。不得把端点 JSON 当成带签名的设备证明。

## 离线回归

在本目录使用 Python 3、支持 ASan 和 UBSan 的宿主 C 编译器运行。测试使用临时目录、模拟寄存器和本机 UDP 回环，不访问 R4。

```sh
for t in tests/wdma_*.py; do python3 -B "$t" || exit 1; done
```

固件的有序源码和两份匹配的二进制由 firmware/unicast/build.py 共同校验。用 Zephyr SDK 0.17 的 xtensa-dc233c 工具链执行 `python3 -B firmware/unicast/build.py /tmp/unicast_code.h` 可逐字节核对生成结果。仅检查已提交文件时加 `--prebuilt`。
