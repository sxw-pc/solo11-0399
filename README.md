# 聚合角色来源收缩与撤权使用核验台

离线 Python/SQLite 云原生决策模拟项目。三个独立命令写入版本化证据，并支持跨系统报告重算。

`python -m cloudlab demo --db demo.sqlite`

`python -m unittest discover -s tests -v`

聚合规则、绑定与撤销回执的纵向演示：

`python -m cloudlab.rbac_cli demo --db rbac.sqlite --fixture examples/rbac-workflow.json`

源角色有独立版本与标签，聚合快照保留参与来源和有效规则，主体绑定指定聚合版本。角色撤回或版本更新后，旧绑定不自动继承新权限。使用回执按发生时间归属；撤销后的迟到使用会把审计状态改为需要重核，即使撤销确认已到达。


