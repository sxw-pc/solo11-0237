"""Offline cooling-loop meter pages, physical topology and shared calibrations.

Raw measurement pages, calibration pages, topology definitions and derived
corrections are all append-only evidence.  The same id carrying the same
content replays idempotently; the same id carrying different content is a
conflict and never silently overwrites signed work.
"""
import hashlib, json
import sqlite3

ROLES = ('main', 'branch', 'return', 'bypass')


def canonical_digest(obj):
    return hashlib.sha256(
        json.dumps(obj, sort_keys=True, separators=(',', ':')).encode()
    ).hexdigest()


def _ensure(db):
    db.execute('CREATE TABLE IF NOT EXISTS cooling_pages (id TEXT PRIMARY KEY,digest TEXT NOT NULL,received_at INTEGER NOT NULL)')
    db.execute('CREATE TABLE IF NOT EXISTS cooling_rows (page_id TEXT,line_no INTEGER,meter TEXT,loop TEXT,tick INTEGER,flow_lpm INTEGER,temp_c INTEGER,PRIMARY KEY(page_id,line_no))')
    db.execute('CREATE TABLE IF NOT EXISTS topology_pages (id TEXT PRIMARY KEY,digest TEXT NOT NULL,received_at INTEGER NOT NULL)')
    db.execute('CREATE TABLE IF NOT EXISTS topology_nodes (topology_id TEXT,meter TEXT,role TEXT,loop TEXT,PRIMARY KEY(topology_id,meter))')
    db.execute('CREATE TABLE IF NOT EXISTS topology_links (topology_id TEXT,parent_meter TEXT,child_meter TEXT,PRIMARY KEY(topology_id,parent_meter,child_meter))')
    db.execute('CREATE TABLE IF NOT EXISTS calibration_pages (id TEXT PRIMARY KEY,digest TEXT NOT NULL,received_at INTEGER NOT NULL,offset_lpm INTEGER NOT NULL,meters_json TEXT NOT NULL)')
    db.execute('CREATE TABLE IF NOT EXISTS calibration_meters (cal_id TEXT,meter TEXT,PRIMARY KEY(cal_id,meter))')
    db.execute('CREATE TABLE IF NOT EXISTS cooling_corrections (meter TEXT,tick INTEGER,cal_id TEXT,raw_flow INTEGER,corrected_flow INTEGER,temp_c INTEGER,PRIMARY KEY(meter,tick,cal_id))')


def import_page(db, page_id, rows, received_at):
    _ensure(db)
    keys = {'meter', 'loop', 'tick', 'flow_lpm', 'temp_c'}
    if not isinstance(rows, list) or any(
        not isinstance(r, dict) or set(r) != keys
        or not isinstance(r['tick'], int)
        or not isinstance(r['flow_lpm'], int)
        or not isinstance(r['temp_c'], int)
        or r['flow_lpm'] < 0 for r in rows
    ):
        raise ValueError('invalid_cooling_page')
    digest = canonical_digest(rows)
    old = db.execute('SELECT digest FROM cooling_pages WHERE id=?', (page_id,)).fetchone()
    if old:
        if old[0] != digest:
            raise ValueError('cooling_page_conflict')
        return {'status': 'replayed', 'rows': len(rows)}
    try:
        with db:
            db.execute('INSERT INTO cooling_pages VALUES (?,?,?)', (page_id, digest, received_at))
            for i, r in enumerate(rows, 1):
                db.execute('INSERT INTO cooling_rows VALUES (?,?,?,?,?,?,?)',
                           (page_id, i, r['meter'], r['loop'], r['tick'], r['flow_lpm'], r['temp_c']))
    except sqlite3.IntegrityError:
        # Concurrent same-id submit: the row must already exist, re-check content.
        won = db.execute('SELECT digest FROM cooling_pages WHERE id=?', (page_id,)).fetchone()
        if won is None or won[0] != digest:
            raise ValueError('cooling_page_conflict')
        return {'status': 'replayed', 'rows': len(rows)}
    return {'status': 'captured', 'rows': len(rows)}


def import_topology(db, topology_id, nodes, links, received_at):
    """Register meters with a physical role and their pipe connections.

    Supply is only carried by 'main' and 'branch' meters; 'return' water that
    passes a meter again is never counted as fresh supply, and 'bypass' water
    skips the cabinets.
    """
    _ensure(db)
    if (not isinstance(nodes, list) or not nodes
            or any(not isinstance(n, dict) or set(n) != {'meter', 'role', 'loop'}
                   or n['role'] not in ROLES for n in nodes)):
        raise ValueError('invalid_topology')
    if not isinstance(links, list) or any(
        not isinstance(l, dict) or set(l) != {'parent', 'child'} for l in links
    ):
        raise ValueError('invalid_topology')
    if sum(1 for n in nodes if n['role'] == 'main') != 1:
        raise ValueError('invalid_topology')
    digest = canonical_digest({'nodes': sorted(nodes, key=lambda n: n['meter']),
                               'links': sorted(links, key=lambda l: (l['parent'], l['child']))})
    old = db.execute('SELECT digest FROM topology_pages WHERE id=?', (topology_id,)).fetchone()
    if old:
        if old[0] != digest:
            raise ValueError('topology_conflict')
        return {'status': 'replayed', 'meters': len(nodes)}
    with db:
        db.execute('INSERT INTO topology_pages VALUES (?,?,?)', (topology_id, digest, received_at))
        for n in nodes:
            db.execute('INSERT INTO topology_nodes VALUES (?,?,?,?)',
                       (topology_id, n['meter'], n['role'], n['loop']))
        for l in links:
            db.execute('INSERT INTO topology_links VALUES (?,?,?)',
                       (topology_id, l['parent'], l['child']))
    return {'status': 'captured', 'meters': len(nodes)}


def import_calibration(db, cal_id, meters, offset_lpm, received_at):
    """Record one common zero offset shared by every meter in the batch.

    A batch calibration is a single physical fact: the same offset_lpm is
    applied to the header and every named branch.  Picking a favourable
    direction per branch is impossible because only one offset exists.
    """
    _ensure(db)
    if (not isinstance(meters, list) or not meters
            or any(not isinstance(m, str) for m in meters)
            or len(set(meters)) != len(meters)
            or not isinstance(offset_lpm, int)):
        raise ValueError('invalid_calibration')
    digest = canonical_digest({'meters': sorted(meters), 'offset_lpm': offset_lpm})
    old = db.execute('SELECT digest FROM calibration_pages WHERE id=?', (cal_id,)).fetchone()
    if old:
        if old[0] != digest:
            raise ValueError('calibration_conflict')
        return {'status': 'replayed', 'meters': len(meters)}
    with db:
        db.execute('INSERT INTO calibration_pages VALUES (?,?,?,?,?)',
                   (cal_id, digest, received_at, offset_lpm, json.dumps(sorted(meters))))
        for m in meters:
            db.execute('INSERT INTO calibration_meters VALUES (?,?)', (cal_id, m))
    return {'status': 'captured', 'meters': len(meters), 'offset_lpm': offset_lpm}


def effective_calibration(db, meter, at):
    """Latest calibration already received by decision time ``at``."""
    row = db.execute(
        'SELECT c.id,c.offset_lpm FROM calibration_pages c '
        'JOIN calibration_meters m ON m.cal_id=c.id '
        'WHERE m.meter=? AND c.received_at<=? ORDER BY c.received_at DESC,c.id LIMIT 1',
        (meter, at)).fetchone()
    if not row:
        return None, 0
    return row[0], row[1]


def raw_reading(db, meter, tick):
    row = db.execute(
        'SELECT r.flow_lpm,r.temp_c,p.received_at,p.id FROM cooling_rows r '
        'JOIN cooling_pages p ON p.id=r.page_id '
        'WHERE r.meter=? AND r.tick=? ORDER BY p.received_at,p.id LIMIT 1',
        (meter, tick)).fetchone()
    if not row:
        return None
    return {'meter': meter, 'tick': tick, 'flow_lpm': row[0], 'temp_c': row[1],
            'page_id': row[3], 'received_at': row[2]}


def corrected_reading(db, meter, tick, at=None):
    """Raw reading plus the shared calibration offset effective at ``at``.

    The derived correction is itself persisted so every signed decision can be
    reconstructed after a restart from pages, calibrations and corrections.
    """
    raw = raw_reading(db, meter, tick)
    if raw is None:
        return None
    if at is None:
        at = raw['received_at']
    cal_id, offset = effective_calibration(db, meter, at)
    corrected = raw['flow_lpm'] + offset
    with db:
        db.execute(
            'INSERT OR IGNORE INTO cooling_corrections VALUES (?,?,?,?,?,?)',
            (meter, tick, cal_id, raw['flow_lpm'], corrected, raw['temp_c']))
    return {'meter': meter, 'tick': tick, 'cal_id': cal_id, 'offset_lpm': offset,
            'raw_flow': raw['flow_lpm'], 'corrected_flow': corrected,
            'temp_c': raw['temp_c'], 'page_id': raw['page_id']}


def balance(db, topology_id, tick, at=None):
    """Check flows against the physical pipe layout.

    Conservation rules: header flow == sum(branch flows) + bypass flow, and a
    closed return header carries the same total back.  Return and bypass meters
    never contribute to supply, so return water crossing a meter twice cannot
    be booked as new feed water.
    """
    nodes = [dict(meter=r[0], role=r[1], loop=r[2]) for r in db.execute(
        'SELECT meter,role,loop FROM topology_nodes WHERE topology_id=?', (topology_id,))]
    if not nodes:
        return {'ok': False, 'tick': tick, 'reasons': ['topology_unknown']}
    groups = {role: [] for role in ROLES}
    readings = {}
    reasons = []
    for n in nodes:
        r = corrected_reading(db, n['meter'], tick, at)
        if r is None:
            # Return/bypass pages are optional; their meters simply contribute 0.
            if n['role'] in ('main', 'branch'):
                reasons.append('meter_offline:%s' % n['meter'])
            continue
        readings[n['meter']] = r
        groups[n['role']].append(r['corrected_flow'])
    main_flow = sum(groups['main'])
    branch_flow = sum(groups['branch'])
    bypass_flow = sum(groups['bypass'])
    return_flow = sum(groups['return'])
    if groups['main'] and main_flow != branch_flow + bypass_flow:
        reasons.append('supply_split_imbalance')
    if groups['return'] and return_flow != main_flow:
        reasons.append('return_loop_imbalance')
    numeric_fault = any(r.endswith('imbalance') for r in reasons)
    return {'ok': not reasons, 'numeric_fault': numeric_fault, 'tick': tick,
            'main_flow': main_flow, 'branch_flow': branch_flow,
            'bypass_flow': bypass_flow, 'return_flow': return_flow,
            'readings': readings, 'reasons': reasons}
