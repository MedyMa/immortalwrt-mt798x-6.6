# MT7988 本地只读诊断

使用与本工具匹配的 HNAT v3 驱动和 debugfs。普通状态查询和 --snapshot 保留原格式。以下操作只在手动调用时读取，未加入轮询或网络接口。

- `mtk-tops-status --traffic [1-50]` 读取一次 tops_snapshot，默认每方向、每类最多 10 个具名条目。需要 CAP_NET_ADMIN，结果包含终端地址。读取会启动或续期 30 秒主机侧观察。首次可能返回 warming 或 baseline，需等待新的有效采样。仅 coverage=observed 时使用 groups。
- groups.original 和 groups.reply 按连接跟踪原始元组的两个方向区分。src、dst、service 分别按窗口增量字节降序排列。other 单列且不占榜单名额，表示哈希桶溢出的合计。高精度计数和速率以十进制字符串表示。Bps 为字节每秒。三种分组描述同一批数据，不能相加或叠加 WAN 计数。榜单裁剪前核对每组与每 PPE 的增量之和。
- groups.sampling 给出各 PPE 的轮询、合并、空闲观察和峰值。缺测字段省略。空闲仅用于观察，20 个有样本的轮次不代表 20 秒。groups.cps 仅在内核导出时提供全局学习候选统计，不代表丢包数。
- `mtk-tops-status --buckets` 按需扫描 hnat_stats，读取成本随表长增长。full4 已包含在 ge3 内。coverage=partial 时只使用 available=true 的引擎。整表不保证同一时刻采样。
- 缺失、过期、异常和不一致应按未知处理。不要使用退出状态代替 coverage。不得把原始地址或诊断结果接入无权限控制的 RPC。

两个查询只读取主机侧 HNAT 接口，不加载微码，不改变连接生命周期或 CPS 策略。
