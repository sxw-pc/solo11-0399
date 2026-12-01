import json

def unpack(row):
    return json.loads(row['body']) if row else None

def verdict(ok, reason):
    return ('allow', 'contract satisfied') if ok else ('deny', reason)

def evaluate(system, name, body, upstream, db, object_id):
    source = unpack(upstream.get('规则来源'))
    resolution = unpack(upstream.get('权限解析'))
    if name == '标签快照纳入':
        return verdict(bool(set(body.get('source_labels', [])) & set(body.get('selector', []))), 'source label does not match selector')
    if name == '规则冲突与来源归属':
        rules = body.get('rules', [])
        return verdict(len(rules) == len(set(rules)) and not body.get('source_conflict'), 'source rules conflict or provenance ambiguous')
    if name == '源角色撤回收缩':
        return ('deny', 'withdrawn source cannot contribute effective rules') if body.get('withdrawn') else ('allow', 'source remains effective')
    if name == '动词资源有效权限':
        return verdict(bool(source) and not source.get('withdrawn') and body.get('request') in source.get('rules', []), 'effective role does not grant requested verb and resource')
    if name == '命名空间边界解析':
        return verdict(body.get('namespace') in body.get('bound_namespaces', []), 'subject not bound in requested namespace')
    if name == '聚合代际失效':
        return verdict(bool(source) and body.get('source_version') == source.get('role_version'), 'binding refers to obsolete aggregate generation')
    if name == '撤销时间窗归属':
        return ('quarantine', 'usage occurs after revocation') if body.get('used_at', 0) >= body.get('revoked_at', 999999) else ('allow', 'usage predates revocation')
    if name == '迟到使用重开审计':
        return ('quarantine', 'late post-revocation receipt requires recheck') if body.get('late') else ('allow', 'no late receipt')
    if name.startswith('为未确认'):
        return verdict(body.get('acknowledged', False), 'revocation acknowledgment missing')
    return ('allow', 'no conflict evidence')
