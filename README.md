# 聚合角色来源收缩与撤权使用核验台

离线 Python/SQLite 云原生决策模拟项目。三个独立命令写入版本化证据，并支持跨系统报告重算。

`python -m cloudlab demo --db demo.sqlite`

`python -m unittest discover -s tests -v`

聚合规则、绑定与撤销回执的纵向演示：

`python -m cloudlab.rbac_cli demo --db rbac.sqlite --fixture examples/rbac-workflow.json`

源角色有独立版本与标签，聚合快照保留参与来源和有效规则，主体绑定指定聚合版本。角色撤回或版本更新后，旧绑定不自动继承新权限。使用回执按发生时间归属；撤销后的迟到使用会把审计状态改为需要重核，即使撤销确认已到达。

## 增量来源索引

同一规则可由多个来源共同提供：聚合按每条规则的完整来源集合建索引
（`aggregate_rule_sources`），所以撤回其中一份来源不会移除仍被另一份来源
提供的规则，最后一份来源退出后规则才收缩。标签从命中变为不命中与显式
`withdrawn` 走同一条处理路径。

来源版本写入时只把该角色放入 `index_pending`。发布新聚合版本前先在同一
事务内排空该队列：只读取发生变化的角色本身、其标签索引命中的聚合以及该
角色拥有的规则索引项，不再扫描全部角色。排空是原子的；中断会回滚索引和
待处理记录，旧聚合继续作为最新版本，下一次发布重试并追平。待处理项无法
应用时拒绝发布，不会产生缺少来源的半成品。

读取计数通过 `RoleBook.read` / `RoleBook.read_one` 从 SQLite 游标实际返回行数
统计，报告和权限证明展开时的隐式回读计入 `stats.incremental`。旧库首次建
索引单独记录在 `migration_stats` 与 `stats.migration`，不计入增量访问。

`tests/test_incremental_provenance.py` 用全量参考算法逐次对照权限、全部来源、
每规则归属、旧版本不变性与实际访问数。


