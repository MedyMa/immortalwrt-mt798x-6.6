# MT7988 ReBB 镜像帧头分类

原版 MediaTek ReBB 1.1.0.0 没有 R4 镜像分类接口。默认构建保留原厂
管理核和 offload 镜像，旁路采样由 CPU 分类。可选构建在同一版 offload
镜像中加入自编的 Xtensa CX0 处理函数，管理核保持原样。扩展仅处理
采样程序送来的帧头副本，不启用 MAC 过滤、UIO 或流量重定向。

## 单独构建

使用 Zephyr SDK 0.17.0 的 Xtensa dc233c 工具链和 Python 3。Linux
x86_64 工具链在 [SDK 发布页](https://github.com/zephyrproject-rtos/sdk-ng/releases/tag/v0.17.0)
的 `toolchain_linux-x86_64_xtensa-dc233c_zephyr-elf.tar.xz`，SHA-256 为
`747753b71cd3243348003cc215fd16fabe13d4bf1c59a84c04b0ee09842e8e6b`。

在本目录执行以下命令，输出路径必须尚不存在。

```sh
export R4_XTENSA_CROSS=/opt/xtensa-dc233c_zephyr-elf/bin/xtensa-dc233c_zephyr-elf-
python3 build.py /tmp/tops-offload.img
```

要由 OpenWrt 打包，导出同一工具链前缀，在 NPU Configurations 中启用
`CONFIG_MTK_NPU_R4_MIRROR_FW=y` 后重建 mtk_npu。该选项默认关闭，
与安全固件加载、独占 NPU DPDK 后端互斥。构建会核对两份原始镜像及
生成结果的 SHA-256，不覆盖源码内的原件。修改代码或更换工具链后，
需重新核验指令、内存布局、镜像与测试结果，再更新预期散列。

## 运行契约

- 仅对匹配的 offload 镜像修改 L2 偏移 `0x56d0` 的两条加载指令。
  非 CX0 或非专用请求重放两条加载，返回 `0x4e1056d6`。
- 原始 BSS 清零终点为 `0x4e10b5d0`。扩展代码从 `0x4e10c000` 开始，
  下一页为镜像缓冲区，AP 偏移为 cluster common L2 加 `0xd000`，
  CX0 通过 `0x0980d000` 访问。末字为页标记 `0x52345031`。
- 驱动先检查固件元数据 `r4-mirror=cx0-net-v2-clust-com-d000`，
  再检查页标记并发起零帧握手。CX0 需返回正确的魔数取反值、零帧数、
  序号和页偏移。握手成功前不写入帧头。
- 正常 NET 请求为 `0x52344d31`、帧数 1–128、序号和 0。每项 24 字节，
  依次为有效长度、最多 22 字节的以太网帧头、保留字节 0。每批间隔
  至少 4 ms。回复首字取反，帧数和序号不变，末字从低到高每 8 位分别
  记录 IPv4、IPv6、ARP 和 VLAN 帧数。支持双层 VLAN。
- 旁路采样只将确认过的批次计入 `npu_frames`。限流、缺少能力或命令
  失败均由 CPU 分类。协议错误或超时会隔离接口，直到重载固件。

## 验收范围

已在 QEMU dc233c 上执行打包后的扩展入口、分类与返回路径，邮箱用内存
模拟。未运行完整的 MediaTek 固件和专用指令。仍需在具备串口恢复条件
的 MT7988 上检查 L2 动态分配、缓存映射、各核中断返回、普通邮箱业务、
2 ms 应答时限、HNAT 和无线并发。仅有非零 NPU 使用率不能证明分类生效，
应核对旁路采样的 `npu_frames` 和已知输入计数。未通过实机验收前保持
默认关闭。恢复默认构建时关闭该选项并重新构建整套匹配的固件和驱动。
