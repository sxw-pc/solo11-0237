from .store import one,many,event
from .maintenance_window import open_window
def catalog(db,r):
    if min(r['cpu'],r['warmup'],r['cost'])<=0:return event(db,'catalog',r['kind'],'invalid_machine',{})
    db.execute('INSERT OR REPLACE INTO machine_types VALUES(?,?,?,?)',(r['kind'],r['cpu'],r['warmup'],r['cost']))
    return event(db,'catalog',r['kind'],'available',{'cpu':r['cpu'],'cost':r['cost']})
def plan(db,r):
    if r['requested']>=r['deadline']:return event(db,'plan',r['id'],'warmup_too_late',{})
    choices=many(db,'SELECT * FROM machine_types WHERE cpu>=? AND warmup+?<=? ORDER BY cost,kind',(r.get('cpu',1),r['requested'],r['deadline']))
    kind=r['kind']
    if kind=='auto':
        if not choices:return event(db,'plan',r['id'],'no_eligible_machine',{})
        kind=choices[0]['kind']
    elif kind not in [machine['kind'] for machine in choices]:
        return event(db,'plan',r['id'],'no_eligible_machine',{'kind':kind})
    if one(db,'SELECT * FROM provisions WHERE id=?',(r['id'],)):
        return event(db,'plan',r['id'],'idempotent',{})
    db.execute('INSERT INTO provisions VALUES(?,?,?,?,?,?)',(r['id'],kind,r['zone'],r['requested'],r['deadline'],'pending'))
    return event(db,'plan',r['id'],'planned',{'kind':kind})
def ready(db,r):
    plan=one(db,'SELECT * FROM provisions WHERE id=?',(r['plan'],))
    if not plan:return event(db,'ready',r['id'],'missing_plan',{})
    if plan['status']!='pending':return event(db,'ready',r['id'],'plan_not_pending',{'status':plan['status']})
    machine=one(db,'SELECT * FROM machine_types WHERE kind=?',(plan['kind'],))
    if not machine:return event(db,'ready',r['id'],'unregistered_machine',{'kind':plan['kind']})
    if r['at']<plan['requested']+machine['warmup'] or r['cpu']<machine['cpu']:
        return event(db,'ready',r['id'],'warmup_or_capacity_unverified',{'earliest':plan['requested']+machine['warmup']})
    if r['at']>plan['deadline'] or not r['healthy']:
        db.execute('UPDATE provisions SET status=? WHERE id=?',('failed',r['plan']))
        return event(db,'ready',r['id'],'failed_warmup',{})
    if r['kind']!=plan['kind'] or r['zone']!=plan['zone']:
        return event(db,'ready',r['id'],'wrong_machine',{})
    db.execute('INSERT OR REPLACE INTO nodes VALUES(?,?,?,?,?,?)',(r['id'],r['kind'],r['zone'],r['cpu'],r['at'],1))
    db.execute('UPDATE provisions SET status=? WHERE id=?',('ready',r['plan']))
    return event(db,'ready',r['id'],'available',{'cpu':r['cpu']})
def register(db,r):
    db.execute('INSERT OR REPLACE INTO nodes VALUES(?,?,?,?,?,?)',(r['id'],r['kind'],r['zone'],r['cpu'],r['ready'],int(r['healthy'])))
    return event(db,'register',r['id'],'available' if r['healthy'] else 'failed',{})
def maintenance(db,r):
    """Planned maintenance entry point -- distinct from hardware isolation.

    A withheld freeze decision leaves the node serving: it must not be marked
    unhealthy and customer replicas must not be pushed into an at-risk state.
    Only an admitted window may take the node down, and even then the decision
    evidence is the same record the customer downtime audit will cite.
    """
    node=one(db,'SELECT * FROM nodes WHERE id=?',(r['id'],))
    if not node:return event(db,'maintenance',r['id'],'missing',{})
    decision=open_window(db,r['site'],r['id'],r['freeze_until'],r['at'])
    if decision['decision']!='open':
        return event(db,'maintenance',r['id'],'maintenance_hold',
                     {'site':r['site'],'freeze_until':r['freeze_until'],
                      'reason':decision['reason'],'node_healthy':node['healthy']})
    db.execute('UPDATE nodes SET healthy=0 WHERE id=?',(r['id'],))
    return event(db,'maintenance',r['id'],'maintenance_open',
                 {'site':r['site'],'freeze_until':r['freeze_until'],
                  'reason':decision['reason'],'evidence':decision['evidence']})
def fail(db,r):
    node=one(db,'SELECT * FROM nodes WHERE id=?',(r['id'],))
    if not node:return event(db,'fail',r['id'],'missing',{})
    reason=r.get('reason','hardware_fault')
    # A frozen planned-maintenance request must not sneak through the fault
    # isolation entrance: that would manufacture a fake hardware failure and
    # expose customer replicas to risk without a timing-admitted window.
    if reason=='planned_maintenance' and not r.get('window_admitted',False):
        return event(db,'fail',r['id'],'maintenance_gate_required',{'reason':reason})
    db.execute('UPDATE nodes SET healthy=0 WHERE id=?',(r['id'],))
    affected=many(db,'SELECT demand FROM placements WHERE node=? AND status=?',(r['id'],'active'))
    db.execute('UPDATE placements SET status=? WHERE node=?',('at_risk',r['id']))
    return event(db,'fail',r['id'],'isolated',{'reason':reason,'affected':[x['demand'] for x in affected]})
