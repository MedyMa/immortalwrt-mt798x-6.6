# Wi-Fi 到 TDMA 的复制电路参考实现

**仅限仿真与综合。** 目录不参与固件构建，没有可加载到 MT7988 的驱动、镜像或寄存器配置。它验证了给定独立输入与副本队列时如何复制。它无法从 BPI-R4 导出 Wi-Fi 数据或注入实际 TDMA。实验只使用合成帧。

## 复现

在本目录运行以下命令。使用 Python 3.9+、Icarus Verilog 12、Yosys 0.52、ABC 和主机 C 编译器。

```sh
python3 check.py
yosys -s synth.ys
yosys -s fpga.ys
python3 ../tdma_rx.py
```

可选的接收程序回放需要 Xtensa dc233c windowed GCC 工具链、支持 sim 和 semihosting 的 QEMU Xtensa 及本包的 firmware/mirror/tdma.bin。用绝对路径或 PATH 中的程序名。只有输出 PASS Xtensa tdma.bin 才表示运行了这项测试。

```sh
MTK_XTENSA_CROSS=xtensa-dc233c_zephyr-elf- QEMU_XTENSA=qemu-system-xtensa python3 check.py
```

## 设计假设

- top.sv 的输入是已接受的、彼此不交错的以太网帧，每个原包经过一次，单时钟，128 位，低位字节在前，只有尾拍允许不足 16 字节。上游必须提供正确的端口及副本标志。接口没有反压原包的输出。这里不涉及原始 802.11 管理帧、重传或聚合帧解封装。
- wifi_tap.sv 在首拍锁存使能与端口，来源或去向为 WDMA 8、9、13 即入选。两端均无线的同一输入只复制一次。两次独立输入无法按内容去重。已标记副本不再复制。16 到 1600 字节的完整帧才会提交。尾部无效字节清零。复位丢弃在途数据及计数，存储阵列不会物理擦除。
- 共享 1024 个 16 字节数据字和 128 个元数据槽。首拍保留 100 个数据字的空间，按实际长度提交。输出寄存器可额外持有一个尾拍。selected 是入选数，missed_full 是无法预留空间的次数，malformed 是已接纳后发现的异常帧，committed 是完整入队数，sent 是成功写出尾拍数。空闲且无未完成输入时，selected = missed_full + malformed + committed。committed − sent 为尚未送达数。即使没有漏复制，这些计数也不能证明所有真实 Wi-Fi 帧都经过输入。
- rx_writer.sv 仅向假设的独立 SRAM 接口输出写使能、数据、位置和完成事件。4 个模拟环各 52 槽，保留一个空位。consumer 为已回收的最后一槽，初始值 51，按序更新。online 只控制新帧分配，已分配的槽须保持有效直至完成。writable 允许逐拍暂停。写完尾拍的下一周期发布描述符，要求外部接收端无条件接收发布事件。复位必须同步清空生产者及消费者状态。没有跨时钟、系统总线、真实地址分配、缓存同步或中断控制。
- check.py 按仿真写事件逐字节比对完整帧。replay.c 另将 204 个完成槽重建在 QEMU 的私有内存。运行仓库既有、校验哈希的 Xtensa 接收钩子，检验分类、重复唤醒与暂存清理。接收钩子只解析 14、18 或 22 字节头部，不承担副本回收。环内完成事件、启动环境、地址和寄存器值都由测试提供。QEMU 未模拟 WDMA、PSE 或 TDMA 硬件。
- fpga.ys 以 Xilinx 7 系列为参考，仅进行逻辑映射，未布局布线或验证时序。Yosys 0.52 在 RAMB36E1 映射时报告端口宽度调整，结构检查通过。RTL 仿真没有覆盖映射后网表。

## 实板所需条件

[MT7988A Open Datasheet v1.1](https://drive.google.com/file/d/1GarG9_aOGJE2KLs3u_oWM4bb1jUwfDN3/view) 的图 8-1 给出了端口号。现有 [PCE 分类表](https://github.com/mediatek/mtk-openwrt-feeds/blob/80305a5a00055049fd3b286fd25425f0e716001f/feed/kernel/pce/src/inc/pce/pce.h) 与 [转发映射](https://github.com/mediatek/mtk-openwrt-feeds/blob/80305a5a00055049fd3b286fd25425f0e716001f/feed/kernel/pce/src/tport_map.c) 没有给出保留原出口同时逐包克隆到端口 10 的方法。直接替换目的端口会改变原包路径。仅靠 CPU 抓包、PPE 保活或采样无法覆盖硬件卸载的所有流量。

实机需要可验证的双出口复制动作或可接入的可编程数据通路，还需独立的副本队列、回收程序、回环标记和只丢副本的拥塞策略。不能把原厂正在转发的四个环用作副本回收环。当前接收钩子每环每窗口最多检查 512 次，并受单次唤醒周期预算限制。要持续全量处理还需独立消费者和容量验证。

验收时应给每帧唯一序号，交叉核对原出口、独立副本和回收数，覆盖上下行、无线互传、不同频段、MLO、VLAN、绑定与未绑定流。暂停副本消费者并恢复，核验原包丢失、延迟、硬件卸载状态、漏复制计数和恢复顺序。任何缺口都不能用于推算全量流量。

## 实机只读核对

在已支持 RX 观察的固件上，管理员可以运行 `python3 read_tdma_progress.py`（位于上一级 tests 目录）。脚本在 60 秒内读取 `/proc/npu/mirror-rx-progress`，只读取其他程序已完成的观测，不打开接收窗口、不加载固件、不改转发。窗口开始时旧记录失效，成功结束后最多保留 5 秒。若没有有效窗口，结果为缺测。

`DRX_changed_rings` 和 `CRX_changed_rings` 分别表示生产和消费指针有变化的环数。指针可能回绕，变化也可能由其他流量引起，不能换算包数。指针变化且 attempts 为零时，应核对 RX 任务唤醒与计数发布。frames 表示本窗口通过校验的帧，WDMA 表示其中带无线来源或目的标记的帧，无法据此证明独立复制。驱动层模拟测试可运行 `python3 ../tdma_progress.py`。
