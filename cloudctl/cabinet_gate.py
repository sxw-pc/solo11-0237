"""Cabinet operating decisions based on the branch that actually feeds each cabinet.

A cabinet permit is no longer copied from the shared header ticket: each
cabinet is held to its own branch evidence (flow >= 45 L/min, return <= 30 C,
fresh samples for two consecutive minutes), physical flow conservation, and
field application receipts for any remote valve or pump command.  Tickets are
append-only; bad historical tickets are withdrawn into an incident record
instead of being overwritten.
"""
import json
import sqlite3

from .cooling_capture import canonical_digest
from .thermal_gate import (
    BRANCH_FLOW_MIN, RETURN_TEMP_MAX, RESTORE_FLOW_MIN, RESTORE_TEMP_MAX,
    evaluate_branch,
)


def _ensure(db):
    db.execute('CREATE TABLE IF NOT EXISTS cabinets (cabinet TEXT PRIMARY KEY,branch_meter TEXT,supply_loop TEXT,topology_id TEXT,digest TEXT NOT NULL)')
    db.execute('CREATE TABLE IF NOT EXISTS commands (command_id TEXT PRIMARY KEY,cabinet TEXT,kind TEXT,at INTEGER,digest TEXT)')
    db.execute('CREATE TABLE IF NOT EXISTS command_receipts (command_id TEXT PRIMARY KEY,applied_at INTEGER,digest TEXT)')
    db.execute('CREATE TABLE IF NOT EXISTS cabinet_permits (cabinet TEXT,at INTEGER,decision TEXT,reason TEXT,digest TEXT,source TEXT,PRIMARY KEY(cabinet,at))')
    db.execute('CREATE TABLE IF NOT EXISTS permit_evidence (cabinet TEXT,at INTEGER,tick INTEGER,meter TEXT,cal_id TEXT,corrected_flow INTEGER,temp_c INTEGER,PRIMARY KEY(cabinet,at,tick,meter))')
    db.execute('CREATE TABLE IF NOT EXISTS withdrawn_tickets (cabinet TEXT,at INTEGER,reason TEXT,withdrawn_at INTEGER,incident_id TEXT,PRIMARY KEY(cabinet,at))')
    db.execute('CREATE TABLE IF NOT EXISTS incidents (id TEXT PRIMARY KEY,cabinet TEXT,at INTEGER,ticket_digest TEXT,reasons_json TEXT,raised_at INTEGER,status TEXT)')
    db.execute('CREATE TABLE IF NOT EXISTS shutdown_minutes (cabinet TEXT,tick INTEGER,reason TEXT,PRIMARY KEY(cabinet,tick))')
    db.execute('CREATE TABLE IF NOT EXISTS pump_minutes (tick INTEGER PRIMARY KEY,command_id TEXT)')


def register_cabinet(db, cabinet, branch_meter, supply_loop, topology_id):
    _ensure(db)
    digest = canonical_digest([cabinet, branch_meter, supply_loop, topology_id])
    old = db.execute('SELECT digest FROM cabinets WHERE cabinet=?', (cabinet,)).fetchone()
    if old:
        if old[0] != digest:
            raise ValueError('cabinet_conflict')
        return {'status': 'replayed', 'cabinet': cabinet}
    with db:
        db.execute('INSERT INTO cabinets VALUES (?,?,?,?,?)',
                   (cabinet, branch_meter, supply_loop, topology_id, digest))
    return {'status': 'registered', 'cabinet': cabinet, 'branch_meter': branch_meter}


def _binding(db, cabinet):
    row = db.execute('SELECT branch_meter,supply_loop,topology_id FROM cabinets WHERE cabinet=?', (cabinet,)).fetchone()
    if row:
        return {'branch_meter': row[0], 'supply_loop': row[1], 'topology_id': row[2]}
    inferred = cabinet[len('cabinet-'):] if cabinet.startswith('cabinet-') else cabinet
    topo = db.execute('SELECT topology_id,loop FROM topology_nodes WHERE meter=? AND role=? LIMIT 1',
                      (inferred, 'branch')).fetchone()
    if topo:
        return {'branch_meter': inferred, 'supply_loop': topo[1], 'topology_id': topo[0]}
    return None


def send_command(db, command_id, cabinet, kind, at):
    """Issue a remote request. It changes nothing until a field receipt arrives."""
    _ensure(db)
    if kind not in ('valve_close', 'pump_start'):
        raise ValueError('invalid_command_kind')
    payload = [command_id, cabinet, kind, at]
    digest = canonical_digest(payload)
    old = db.execute('SELECT digest FROM commands WHERE command_id=?', (command_id,)).fetchone()
    if old:
        if old[0] != digest:
            raise ValueError('command_conflict')
        return {'status': 'replayed', 'command_id': command_id}
    try:
        with db:
            db.execute('INSERT INTO commands VALUES (?,?,?,?,?)',
                       (command_id, cabinet, kind, at, digest))
    except sqlite3.IntegrityError:
        winner = db.execute('SELECT digest FROM commands WHERE command_id=?',
                            (command_id,)).fetchone()
        if winner[0] != digest:
            raise ValueError('command_conflict')
        return {'status': 'replayed', 'command_id': command_id}
    return {'status': 'requested', 'command_id': command_id, 'kind': kind, 'cabinet': cabinet}


def apply_command(db, command_id, applied_at):
    """Record the field application receipt; only this closes the control loop."""
    _ensure(db)
    cmd = db.execute('SELECT cabinet,kind,at FROM commands WHERE command_id=?', (command_id,)).fetchone()
    if not cmd:
        raise ValueError('unknown_command')
    digest = canonical_digest([command_id, applied_at])
    old = db.execute('SELECT digest FROM command_receipts WHERE command_id=?', (command_id,)).fetchone()
    if old:
        if old[0] != digest:
            raise ValueError('receipt_conflict')
        return {'status': 'replayed', 'command_id': command_id}
    try:
        with db:
            db.execute('INSERT INTO command_receipts VALUES (?,?,?)',
                       (command_id, applied_at, digest))
    except sqlite3.IntegrityError:
        winner = db.execute('SELECT digest FROM command_receipts WHERE command_id=?',
                            (command_id,)).fetchone()
        if winner[0] != digest:
            raise ValueError('receipt_conflict')
        return {'status': 'replayed', 'command_id': command_id}
    return {'status': 'applied', 'command_id': command_id, 'applied_at': applied_at,
            'cabinet': cmd[0], 'kind': cmd[1]}


def _store_evidence(db, cabinet, at, ev):
    for r in ev.get('samples', []):
        db.execute('INSERT OR IGNORE INTO permit_evidence VALUES (?,?,?,?,?,?,?)',
                   (cabinet, at, r['tick'], r['meter'], r['cal_id'], r['corrected_flow'], r['temp_c']))


def _write_decision(db, cabinet, at, decision, reason, digest, source, evidence=None):
    _ensure(db)
    old = db.execute('SELECT digest,decision,reason FROM cabinet_permits WHERE cabinet=? AND at=?',
                     (cabinet, at)).fetchone()
    if old:
        if old[0] != digest:
            raise ValueError('decision_conflict')
        return {'cabinet': cabinet, 'at': at, 'decision': old[1], 'reason': old[2], 'status': 'replayed'}
    try:
        with db:
            db.execute('INSERT INTO cabinet_permits VALUES (?,?,?,?,?,?)',
                       (cabinet, at, decision, reason, digest, source))
            if evidence:
                _store_evidence(db, cabinet, at, evidence)
            if decision == 'permit':
                db.execute("UPDATE incidents SET status='closed' WHERE cabinet=? AND status='open'",
                           (cabinet,))
    except sqlite3.IntegrityError:
        # A concurrent operator signed this exact cabinet-minute first: the
        # UNIQUE key makes the final decision unique and explainable.
        winner = db.execute(
            'SELECT digest,decision,reason FROM cabinet_permits WHERE cabinet=? AND at=?',
            (cabinet, at)).fetchone()
        if winner[0] != digest:
            raise ValueError('decision_conflict')
        return {'cabinet': cabinet, 'at': at, 'decision': winner[1],
                'reason': winner[2], 'status': 'replayed'}
    return {'cabinet': cabinet, 'at': at, 'decision': decision, 'reason': reason, 'status': 'decided'}


def _routine_eval(db, binding, at, flow_min=BRANCH_FLOW_MIN, temp_max=RETURN_TEMP_MAX):
    return evaluate_branch(db, binding['branch_meter'], at, binding['topology_id'],
                           flow_min=flow_min, temp_max=temp_max)


def _permit_payload(cabinet, at, plan, binding, reasons, evidence):
    # Ticket identity is the cabinet-minute plus stable physical evidence;
    # receipts are gate context and cannot make the same evidence re-sign as a
    # different ticket.
    return canonical_digest({
        'cabinet': cabinet, 'at': at, 'plan': plan,
        'branch_meter': binding['branch_meter'], 'reasons': reasons,
        'samples': sorted(
            ({'tick': s['tick'], 'meter': s['meter'], 'cal_id': s['cal_id'],
              'corrected_flow': s['corrected_flow'], 'temp_c': s['temp_c']}
             for s in evidence.get('samples', [])),
            key=lambda s: (s['tick'], s['meter'])),
    })


def permit(db, cabinet, supply_loop_or_at, at=None, plan=None):
    """Return the unique operating decision for one cabinet-minute.

    Two-minute rule: every decision needs fresh branch samples at both ``at-1``
    and ``at``; a missing sample holds instead of inheriting the prior good
    reading.  Remote commands only take effect after an applied receipt plus
    fresh post-receipt branch measurements.
    """
    _ensure(db)
    if isinstance(supply_loop_or_at, str):
        supply_loop, tick, source = supply_loop_or_at, at, 'legacy'
    else:
        supply_loop, tick, source = None, supply_loop_or_at, 'routine'
    binding = _binding(db, cabinet)
    if binding is None:
        decision = {'cabinet': cabinet, 'at': tick, 'decision': 'hold',
                    'reason': 'branch_unknown', 'status': 'decided'}
        digest = canonical_digest([cabinet, tick, decision['reason']])
        return _write_decision(db, cabinet, tick, 'hold', decision['reason'], digest, source)
    if supply_loop and supply_loop != binding['supply_loop']:
        raise ValueError('supply_loop_mismatch')

    gate = {'plan': plan}
    if plan == 'isolate':
        # Isolation is a topology-level act: any applied valve_close receipt in
        # the same supply loop can ground the decision, whichever cabinet it names.
        binding_row = db.execute(
            'SELECT c.command_id,r.applied_at,c.at FROM commands c '
            'JOIN command_receipts r ON r.command_id=c.command_id '
            'JOIN cabinets cb ON cb.cabinet=c.cabinet '
            'WHERE c.kind=? AND cb.supply_loop=? ORDER BY r.applied_at DESC,c.command_id LIMIT 1',
            ('valve_close', binding['supply_loop'])).fetchone()
        receipt = ({'command_id': binding_row[0], 'applied_at': binding_row[1],
                    'requested_at': binding_row[2]} if binding_row else None)
        gate['valve_receipt'] = receipt
        if receipt is None:
            return _hold(db, cabinet, tick, 'isolate', binding, gate, source,
                         ['valve_receipt_missing'])
        # Shutdown minutes are booked only against the cabinet whose own valve
        # the receipt names; a neighbour continuing to run is never shut down.
        target = db.execute('SELECT cabinet FROM commands WHERE command_id=?',
                            (receipt['command_id'],)).fetchone()
        if target and target[0] == cabinet:
            with db:
                db.execute('INSERT OR IGNORE INTO shutdown_minutes VALUES (?,?,?)',
                           (cabinet, tick, 'isolation'))
        ev = _routine_eval(db, binding, tick)
        # The receipt only proves the valve moved; service still needs two fresh
        # branch samples taken after that moment, never pre-receipt readings.
        if any(s['tick'] < receipt['applied_at'] for s in ev['samples']) or len(ev['samples']) < 2:
            ev['decision'] = 'hold'
            ev['reasons'].append('post_receipt_proof_pending')
        return _finish(db, cabinet, tick, 'isolate', binding, gate, source, ev)

    if plan == 'backup_pump':
        # The pump is shared equipment; a receipt anywhere in the loop counts.
        pump_row = db.execute(
            'SELECT c.command_id,r.applied_at,c.at FROM commands c '
            'JOIN command_receipts r ON r.command_id=c.command_id '
            'JOIN cabinets cb ON cb.cabinet=c.cabinet '
            'WHERE c.kind=? AND cb.supply_loop=? ORDER BY r.applied_at DESC,c.command_id LIMIT 1',
            ('pump_start', binding['supply_loop'])).fetchone()
        receipt = ({'command_id': pump_row[0], 'applied_at': pump_row[1],
                    'requested_at': pump_row[2]} if pump_row else None)
        gate['pump_receipt'] = receipt
        if receipt is None:
            return _hold(db, cabinet, tick, 'backup_pump', binding, gate, source,
                         ['pump_receipt_missing'])
        # The pump plan only succeeds when every branch is proven together; the
        # header total must never be used to top up a short branch.
        peer_meters = [r[0] for r in db.execute(
            'SELECT meter FROM topology_nodes WHERE topology_id=? AND role=? ORDER BY meter',
            (binding['topology_id'], 'branch'))]
        evs = [evaluate_branch(db, m, tick, None, RESTORE_FLOW_MIN, RESTORE_TEMP_MAX)
               for m in peer_meters]
        reasons, cal_ids = [], set()
        for ev in evs:
            reasons += ['%s:%s' % (ev['branch_meter'], r) for r in ev['reasons']]
            cal_ids.update(s['cal_id'] for s in ev['samples'])
        # Every branch must prove itself on two post-receipt samples; the header
        # total cannot substitute for a branch that is still unmeasured.
        if any(len(ev['samples']) < 2 or any(s['tick'] < receipt['applied_at'] for s in ev['samples'])
               for ev in evs):
            reasons.append('post_receipt_proof_pending')
        if len(cal_ids) > 1:
            reasons.append('calibration_condition_mixed')
        merged = {'samples': [s for ev in evs for s in ev['samples']],
                  'branch_evals': evs, 'reasons': reasons,
                  'decision': 'permit' if not reasons else 'hold'}
        if not reasons:
            with db:
                db.execute('INSERT OR IGNORE INTO pump_minutes VALUES (?,?)',
                           (tick, receipt['command_id']))
        return _finish(db, cabinet, tick, 'backup_pump', binding, gate, source, merged, peer_meters)

    ev = _routine_eval(db, binding, tick)
    return _finish(db, cabinet, tick, plan, binding, gate, source, ev)


def _hold(db, cabinet, tick, plan, binding, gate, source, reasons):
    reason = ';'.join(reasons)
    digest = _permit_payload(cabinet, tick, plan, binding, reasons, {})
    return _write_decision(db, cabinet, tick, 'hold', reason, digest, source)


def _finish(db, cabinet, tick, plan, binding, gate, source, ev, peer_meters=None):
    decision = ev['decision']
    reason = ';'.join(ev['reasons']) if ev['reasons'] else 'branch_proof_ok'
    digest = _permit_payload(cabinet, tick, plan, binding, ev['reasons'], ev)
    out = _write_decision(db, cabinet, tick, decision, reason, digest, source, ev)
    out.update({'reason': reason, 'branch_meter': binding['branch_meter'], 'plan': plan})
    if peer_meters:
        out['peer_meters'] = peer_meters
    return out


def record_shutdown_minutes(db, cabinet, tick, reason='manual'):
    _ensure(db)
    with db:
        db.execute('INSERT OR IGNORE INTO shutdown_minutes VALUES (?,?,?)', (cabinet, tick, reason))
    return {'cabinet': cabinet, 'tick': tick, 'status': 'recorded'}


def record_pump_minutes(db, tick, command_id):
    _ensure(db)
    with db:
        db.execute('INSERT OR IGNORE INTO pump_minutes VALUES (?,?)', (tick, command_id))
    return {'tick': tick, 'command_id': command_id, 'status': 'recorded'}


def review_permit(db, cabinet, at, raised_at=None):
    """Re-adjudicate a signed ticket against the evidence now available.

    A wrongly signed permit is never deleted or silently overwritten: it stays
    in cabinet_permits, is marked in withdrawn_tickets and opens an incident.
    """
    _ensure(db)
    if raised_at is None:
        raised_at = at
    ticket = db.execute(
        'SELECT decision,reason,digest,source FROM cabinet_permits WHERE cabinet=? AND at=?',
        (cabinet, at)).fetchone()
    if not ticket:
        return {'cabinet': cabinet, 'at': at, 'decision': 'no_ticket'}
    binding = _binding(db, cabinet)
    if binding is None:
        return {'cabinet': cabinet, 'at': at, 'decision': 'review_blocked', 'reason': 'branch_unknown'}
    ev = _routine_eval(db, binding, at)
    incident_id = 'inc:%s@%d' % (cabinet, at)
    if ticket[0] == 'permit' and ev['decision'] == 'hold':
        with db:
            db.execute('INSERT OR IGNORE INTO incidents VALUES (?,?,?,?,?,?,?)',
                       (incident_id, cabinet, at, ticket[2],
                        json.dumps(ev['reasons'], sort_keys=True),
                        raised_at, 'open'))
            db.execute('INSERT OR IGNORE INTO withdrawn_tickets VALUES (?,?,?,?,?)',
                       (cabinet, at, ';'.join(ev['reasons']), raised_at, incident_id))
        return {'cabinet': cabinet, 'at': at, 'decision': 'withdrawn',
                'incident_id': incident_id, 'reasons': ev['reasons']}
    if ticket[0] == 'hold' and ev['decision'] == 'permit':
        return {'cabinet': cabinet, 'at': at, 'decision': 'restore_available',
                'reasons': ev['reasons']}
    return {'cabinet': cabinet, 'at': at, 'decision': 'upheld', 'ticket_decision': ticket[0]}


def case_summary(db):
    _ensure(db)
    latest = {}
    for cabinet, at, decision, reason in db.execute(
            'SELECT cabinet,at,decision,reason FROM cabinet_permits ORDER BY at,cabinet'):
        latest[cabinet] = {'at': at, 'decision': decision, 'reason': reason}
    serving = sorted(c for c, d in latest.items() if d['decision'] == 'permit')
    shutdown = {r[0]: r[1] for r in db.execute(
        'SELECT cabinet,COUNT(*) FROM shutdown_minutes GROUP BY cabinet')}
    pump = db.execute('SELECT COUNT(*) FROM pump_minutes').fetchone()[0]
    open_incidents = db.execute("SELECT COUNT(*) FROM incidents WHERE status='open'").fetchone()[0]
    return {'latest_decisions': latest, 'serving_cabinets': serving,
            'shutdown_minutes': shutdown, 'pump_minutes': pump,
            'open_incidents': open_incidents}
