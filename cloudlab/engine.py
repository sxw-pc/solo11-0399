RULE_SYSTEMS=['规则来源', '权限解析', '撤权审计']
RULE_CAPABILITIES={'规则来源': ['标签快照纳入', '规则冲突与来源归属', '源角色撤回收缩', '规则来源冲突证据归责决定：在两个有效输入相互矛盾时选择保留或隔离并说明责任'], '权限解析': ['动词资源有效权限', '命名空间边界解析', '聚合代际失效', '权限解析冲突证据归责决定：在两个有效输入相互矛盾时选择保留或隔离并说明责任'], '撤权审计': ['撤销时间窗归属', '迟到使用重开审计', '为未确认撤权的主体输出风险清单：依据权限使用回执和回收事件和持久化使用回执作出独立业务裁定', '撤权审计冲突证据归责决定：在两个有效输入相互矛盾时选择保留或隔离并说明责任']}

import json
from .store import Store, digest
from . import rules

SYSTEMS = RULE_SYSTEMS
CAPABILITIES = RULE_CAPABILITIES

def ingest(db,system,event):
    if system not in SYSTEMS: raise ValueError('unknown subsystem')
    object_id=event['id']; version=event['version']
    body=event['body']
    db.put(system,object_id,version,body)
    return evaluate(db,system,object_id)

def evaluate(db,system,object_id):
    row=db.current(system,object_id)
    if row is None: return []
    body=json.loads(row['body'])
    upstream={s:db.current(s,object_id) for s in SYSTEMS if s!=system}
    decisions=[]
    for name in CAPABILITIES[system]:
        if '冲突证据归责决定' in name:
            outcome,reason=('quarantine','conflicting input versions need explicit attribution') if body.get('conflict_inputs') else ('allow','no conflicting source evidence')
        else:
            outcome,reason=rules.evaluate(system,name,body,upstream,db,object_id)
        decisions.append(db.decide(system,object_id,row['version'],name,outcome,reason,{s:(v['digest'] if v else None) for s,v in upstream.items()}))
    return decisions

def reconcile(db,object_id):
    result={}
    for system in SYSTEMS:
        result[system]=evaluate(db,system,object_id)
    return result

def report(db,object_id):
    reconcile(db,object_id)
    return db.report(object_id,'Decision recomputed from current subsystem facts and recorded evidence')
