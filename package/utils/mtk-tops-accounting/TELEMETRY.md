# MT7988 本地只读诊断

使用与本工具匹配的 HNAT v3 驱动和 debugfs。普通状态查询和 --snapshot 保留原格式。以下操作只在手动调用时读取，未加入轮询或网络接口。

- `mtk-tops-status --traffic [1-50]` 读取一次 tops_snapshot，默认每方向、每类最多 10 个具名条目。需要 CAP_NET_ADMIN，结果包含终端地址。读取会启动或续期 30 秒主机侧观察。首次可能返回 warming 或 baseline，需等待新的有效采样。仅 coverage=observed 时使用 groups。
- groups.original 和 groups.reply 按连接跟踪原始元组的两个方向区分。src、dst、service 分别按窗口增量字节降序排列。other 单列且不占榜单名额，表示哈希桶溢出的合计。高精度计数和速率以十进制字符串表示。Bps 为字节每秒。三种分组描述同一批数据，不能相加或叠加 WAN 计数。榜单裁剪前核对每组与每 PPE 的增量之和。
- groups.sampling 给出各 PPE 的轮询、合并、空闲观察和峰值。缺测字段省略。空闲仅用于观察，20 个有样本的轮次不代表 20 秒。groups.cps 仅在内核导出时提供全局学习候选统计，不代表丢包数。
- `mtk-tops-status --buckets` 按需扫描 hnat_stats，读取成本随表长增长。full4 已包含在 ge3 内。coverage=partial 时只使用 available=true 的引擎。整表不保证同一时刻采样。
- 缺失、过期、异常和不一致应按未知处理。不要使用退出状态代替 coverage。不得把原始地址或诊断结果接入无权限控制的 RPC。

两个查询只读取主机侧 HNAT 接口，不加载微码，不改变连接生命周期或 CPS 策略。

## 0.2-r9 驱动对照和每源候选

- `mtk-tops-status --tops` 仅按需读取 HNAT 已导出的 tops_status。适配参考 0.5.0.2 的三 PPE、每 PPE 32768 槽及五核文本格式。检查映射、魔数、版本、账本及位图布局后才返回 data。未提供匹配接口的私有 REBB 系统会显示 missing。disabled、unmapped、unsupported、invalid 或 truncated 均无可用样本。不会自动改用主机计数。
- data 包括共享命中、硬件回退、同步、空闲、聚合和 CPS 原始计数及五核心跳。observed 仅说明读到了完整记录，freshness 仍为 unknown。单次读数不能证明接管成功。v4_cps_dropped 的处置语义未确认。诊断不导出内存地址，不访问物理内存。
- `mtk-tops-status --cps` 单独读取受 CAP_NET_ADMIN 保护的 tops_snapshot，会开启或续期主机侧 30 秒观察。仅此新选项提供源 IP 明细。未编入 CPS 时为 unavailable，未启用时为 disabled。启用时返回原始 IPv4/IPv6 来源、固定秒窗口、候选及延后量。当前窗口尚未结束，上一窗口的槽可能已被复用。同一来源的两个窗口分行展示。每次最多 64 行，omitted 表示榜单裁剪数量。存在裁剪、累计冲突或溢出时返回 partial。全局累计与分桶读取时点不同，不应直接对账。
- 延后仅影响硬件学习候选。两项命令均不设置阈值、不启用硬件接管、不改动 CT 生命周期。请勿将源地址明细接入未授权页面。JSON 中原始计数使用字符串，解析时保留整数精度。查询退出成功后仍需检查 coverage。
