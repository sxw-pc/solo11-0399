# 聚合角色来源收缩与撤权使用核验台

离线 Python/SQLite 云原生决策模拟项目。三个独立命令写入版本化证据，并支持跨系统报告重算。

`python -m cloudlab demo --db demo.sqlite`

`python -m unittest discover -s tests -v`

聚合规则、绑定与撤销回执的纵向演示：

`python -m cloudlab.rbac_cli demo --db rbac.sqlite --fixture examples/rbac-workflow.json`

源角色有独立版本与标签，聚合快照保留参与来源和有效规则，主体绑定指定聚合版本。角色撤回或版本更新后，旧绑定不自动继承新权限。使用回执按发生时间归属；撤销后的迟到使用会把审计状态改为需要重核，即使撤销确认已到达。

## 回执的可验证压缩

长期运行的回执表只增不减。`cloudlab/audit_archive.py` 把某个作用域
（主体 / 聚合 / 命名空间）中**已证明完整**的连续时间范围封成不可变的排序回执块
（本地只读 JSON 文件，每块保存完整逐条回执而非仅计数），报告从压缩段加未压缩尾部重算：

`python -m cloudlab.rbac_cli revocation-ledger --db rbac.sqlite --archive ./archive --fixture examples/rbac-workflow.json`

- 只有被校验段覆盖的**作用域与时间范围**才能替代逐条回执；有缺口、损坏、缺文件或
  边界未被压缩覆盖时，该作用域为 `undecided`，其他主体仍可完整重算，绝不把零计数当作
  无使用证明。
- 跨撤权时刻 t 的段仍逐条保留撤前/撤后回执，因此能准确归责；撤后补到的使用会重开审计，
  撤前补到的使用只改变历史计数。
- 主表与归档切换幂等：先落块文件再提交清单与游标，中断只会留下可重试的孤立文件，
  不会重复计数或两边都找不到；重复回执按 `receipt_id` 去重。
- 压缩只复制回执当时存储的决议，不会用当前权限回填过去的使用。

`python3 -m unittest tests.test_audit_compaction -v`


