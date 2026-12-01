# 聚合角色来源收缩与撤权使用核验台

离线 Python/SQLite 云原生决策模拟项目。三个独立命令写入版本化证据，并支持跨系统报告重算。

`python -m cloudlab demo --db demo.sqlite`

`python -m unittest discover -s tests -v`

聚合规则、绑定与撤销回执的纵向演示：

`python -m cloudlab.rbac_cli demo --db rbac.sqlite --fixture examples/rbac-workflow.json`

源角色有独立版本与标签，聚合快照保留参与来源和有效规则，主体绑定指定聚合版本。角色撤回或版本更新后，旧绑定不自动继承新权限。使用回执按发生时间归属；撤销后的迟到使用会把审计状态改为需要重核，即使撤销确认已到达。

## 字段受限对象补丁

`cloudlab.field_patch.PatchSession` 在合成对象存储上执行 add/replace/remove/copy/move/test 及 JSON Pointer 转义。授权同时检查 `verb:resource` 与每个动作实际读取/写入的字段（`get`/`update`/`delete` + 指针规则，支持 `*`、`**`）：

- `copy` 必须同时持有源字段的 `get` 与目标字段的 `update`，因此“把 token 抄进 image 再覆盖 image”无法仅凭最终修改路径放行；
- `move` 还要求源子树的 `delete`；
- 每次动作后重新解释数组下标，删除/插入引起的位置变化按实际影子对象判定；
- 生产入口采用影子对象逐动作执行 + 授权监视器拦截（脱敏视图无法判断 copy/test 实际消费了哪个字段，最终对象差分只显示最后一个写入者）。

`preview` 只是提示；`commit` 在单个 `BEGIN IMMEDIATE` 事务中重新读取当前对象与聚合代际、重新执行并签发使用回执，成功才同时提升对象版本，全部成功或全部不变。回执绑定输入摘要与代际，撤回规则后重试旧回执不会扩展授权。

`tests/test_field_patch.py` 覆盖转义字段、数组位移、copy/move 越界以及预览后的对象与规则竞争。


