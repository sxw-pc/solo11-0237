"""Planned maintenance admission that survives common timing-source failure.

A freeze contract is measured in *real* site time, while every page only
carries what a device reported.  A reported minute of 61 therefore proves
nothing by itself:

* an unsigned reading, a reading without a registered trusted upstream
  ancestor, or one without an error bound is just evidence, never a release;
* several devices following the same faulty grandparent clock are one chain,
  not several independent proofs -- there is no voting;
* a chain releases the freeze only when the *earliest* real minute its signed
  error interval allows is already past the freeze boundary, i.e. the lower
  bound, never a merely possible upper bound.

Two compliant release paths exist:

1. conservative -- at least two independent registered NTP ancestor chains
   each prove, at the action tick, that real time is past the freeze end;
2. fast crew -- one calibrated independent hardware witness presents a signed
   interval spanning the freeze-boundary ticks together with a site receipt.

Decisions for one ``(site, node, freeze_until, at)`` request are unique and
immutable, so concurrent submissions cannot make two different calls; a later
action tick is a new request while every earlier decision stays on record.  A
freeze hold never marks a node unhealthy; real hardware isolation stays in
:mod:`cloudctl.supply`.
"""
import json
import sqlite3


def _ensure_tables(db):
    db.execute('CREATE TABLE IF NOT EXISTS maintenance_windows ('
               'site TEXT,node TEXT,freeze_until INTEGER,at INTEGER,'
               'decision TEXT,reason TEXT,evidence TEXT,'
               'PRIMARY KEY(site,node,freeze_until,at))')
    db.execute('CREATE TABLE IF NOT EXISTS witness_loans ('
               'site TEXT,node TEXT,freeze_until INTEGER,source TEXT,'
               'root TEXT,borrowed_at INTEGER,calibration_chain TEXT,'
               'PRIMARY KEY(site,node,freeze_until))')
    db.execute('CREATE TABLE IF NOT EXISTS maintenance_incidents ('
               'site TEXT,node TEXT,freeze_until INTEGER,stopped_at INTEGER,'
               'reason TEXT,remediation TEXT,recorded_at INTEGER,'
               'PRIMARY KEY(site,node,freeze_until,stopped_at))')
    try:
        db.execute('SELECT 1 FROM clock_pages LIMIT 1')
    except sqlite3.OperationalError:
        from .time_capture import _ensure_tables as _ensure_clock_tables
        _ensure_clock_tables(db)


def _eligible_rows(db, site, at):
    """Rows that may speak for the site at decision instant ``at``.

    Only the latest observed generation of each device counts; stale
    generations, rows arriving after the decision, rows whose device tick is
    in the future, unsigned rows and rows without registered ancestry are all
    excluded.  Calibrations registered after ``at`` cannot help, so a late
    calibration can never backfill an earlier release.
    """
    sql = ('SELECT r.*, c.kind AS root_kind, c.max_error AS root_max_error '
           'FROM clock_rows r '
           'JOIN time_root_calibrations c ON c.site=r.site AND c.root=r.root '
           'WHERE r.site=? AND r.signature IS NOT NULL AND r.error_bound IS NOT NULL '
           'AND r.root IS NOT NULL AND c.registered_at<=? '
           'AND r.received_at<=? AND r.sampled_tick<=? '
           'AND (c.kind<>? OR r.site_receipt=1) '
           'AND r.generation=(SELECT MAX(g.generation) FROM clock_rows g '
               'WHERE g.site=? AND g.source=r.source AND g.received_at<=?)')
    return [dict(x) for x in db.execute(
        sql, (site, at, at, at, 'hardware_witness', site, at)).fetchall()]


def _chain_proofs(rows):
    """Collapse eligible rows into one proven lower bound per ancestor root.

    Rows sharing a root are the same timing chain no matter how many devices
    report it, so they produce a single proof -- never a vote count.  A chain's
    proven real minute is the tightest lower bound any of its devices can
    substantiate (the maximum, so stale weak readings cannot dilute a newer
    proof), while its tick span records the full interval it covers, which a
    hardware witness needs to straddle the freeze boundary.
    """
    chains = {}
    for row in rows:
        bound = max(row['error_bound'], row['root_max_error'])
        lower = row['reported_minute'] - bound
        proof = chains.setdefault(row['root'], {
            'root': row['root'], 'kind': row['root_kind'], 'lower': lower,
            'sources': set(), 'span': (row['sampled_tick'], row['sampled_tick']),
            'received_at': row['received_at']})
        proof['lower'] = max(proof['lower'], lower)
        proof['sources'].add(row['source'])
        proof['span'] = (min(proof['span'][0], row['sampled_tick']),
                         max(proof['span'][1], row['sampled_tick']))
        proof['received_at'] = max(proof['received_at'], row['received_at'])
    for proof in chains.values():
        proof['sources'] = sorted(proof['sources'])
    return chains


def _witness_release(chains, freeze_until, at):
    """A fast-crew release: one independent hardware witness proves the act.

    The witness interval must actually straddle the boundary ticks (a reading
    taken only after the fact cannot prove when the action happened), its
    proven lower bound must be past the freeze end, and its page must have been
    received on this site no later than the action.
    """
    for proof in chains.values():
        if proof['kind'] != 'hardware_witness':
            continue
        spans = proof['span'][0] <= freeze_until < proof['span'][1]
        if spans and proof['lower'] > freeze_until and proof['received_at'] <= at:
            return proof
    return None


def evaluate(db, site, at, freeze_until):
    """Pure evaluation of the evidence available at instant ``at``."""
    _ensure_tables(db)
    try:
        rows = _eligible_rows(db, site, at)
    except sqlite3.OperationalError:
        rows = []
    chains = _chain_proofs(rows)
    witness = _witness_release(chains, freeze_until, at)
    if witness is not None:
        return 'open', 'hardware_witness_proof', chains, witness
    independent = sorted((c for c in chains.values() if c['kind'] == 'ntp'),
                         key=lambda c: c['root'])
    # "Past the freeze boundary" means the earliest real minute the interval
    # allows is strictly beyond freeze_until: lower == freeze_until would still
    # permit an action inside the forbidden minute.
    proving = [c for c in independent if c['lower'] > freeze_until]
    if len(proving) >= 2:
        return 'open', 'two_independent_chains_past_freeze', chains, None
    reason = ('no_trusted_timing_chain' if not independent
              else 'chains_not_past_freeze' if not proving
              else 'only_one_independent_chain_past_freeze')
    return 'hold', reason, chains, None


def open_window(db, site, node, freeze_until, at):
    """Decide whether planned maintenance on ``node`` may start at tick ``at``.

    The decision for one node, freeze window and action tick is made once:
    identical concurrent requests observe the same pinned decision instead of
    racing on newer or older pages.  A later action tick is a new request and
    is evaluated against whatever evidence exists then, while every prior
    decision remains on record and can never be rewritten.
    """
    _ensure_tables(db)
    pinned = db.execute('SELECT decision,reason,evidence FROM maintenance_windows '
                        'WHERE site=? AND node=? AND freeze_until=? AND at=?',
                        (site, node, freeze_until, at)).fetchone()
    if pinned is not None:
        return {'site': site, 'node': node, 'decision': pinned[0],
                'reason': pinned[1], 'pinned': True,
                'evidence': json.loads(pinned[2])}
    decision, reason, chains, witness = evaluate(db, site, at, freeze_until)
    evidence = {
        'at': at, 'freeze_until': freeze_until,
        'chains': [{'root': c['root'], 'kind': c['kind'], 'proven_lower_minute': c['lower'],
                    'sources': c['sources'], 'tick_span': list(c['span'])}
                   for c in sorted(chains.values(), key=lambda c: c['root'])],
    }
    with db:
        if witness is not None:
            evidence['witness'] = {'root': witness['root'], 'sources': witness['sources'],
                                   'tick_span': list(witness['span']),
                                   'proven_lower_minute': witness['lower']}
            calibration = db.execute('SELECT chain FROM time_root_calibrations '
                                     'WHERE site=? AND root=?', (site, witness['root'])).fetchone()
            db.execute('INSERT INTO witness_loans VALUES(?,?,?,?,?,?,?)',
                       (site, node, freeze_until, witness['sources'][0], witness['root'], at,
                        calibration[0] if calibration else None))
        db.execute('INSERT INTO maintenance_windows VALUES(?,?,?,?,?,?,?)',
                   (site, node, freeze_until, at, decision, reason,
                    json.dumps(evidence, sort_keys=True)))
    return {'site': site, 'node': node, 'decision': decision, 'reason': reason,
            'pinned': False, 'evidence': evidence}


def audit_early_stop(db, site, node, freeze_until, stopped_at, reason,
                     remediation, recorded_at=None):
    """Record an out-of-window stop; audits never rewrite history.

    If a witness signature (or any other proof) only arrives after the node
    was already stopped, the event stays an out-of-window incident: there is no
    back-dating it into a timely release.  A valid release recorded before the
    stop means the stop was authorized and no incident is raised.
    """
    _ensure_tables(db)
    recorded_at = stopped_at if recorded_at is None else recorded_at
    pinned = db.execute('SELECT decision,at FROM maintenance_windows '
                        'WHERE site=? AND node=? AND freeze_until=? AND at<=? '
                        'ORDER BY at DESC LIMIT 1',
                        (site, node, freeze_until, stopped_at)).fetchone()
    if pinned is not None and pinned[0] == 'open' and pinned[1] <= stopped_at:
        return {'subject': node, 'decision': 'authorized_stop',
                'evidence': {'site': site, 'freeze_until': freeze_until,
                             'released_at': pinned[1], 'stopped_at': stopped_at}}
    existing = db.execute('SELECT 1 FROM maintenance_incidents '
                          'WHERE site=? AND node=? AND freeze_until=? AND stopped_at=?',
                          (site, node, freeze_until, stopped_at)).fetchone()
    if existing is not None:
        return {'subject': node, 'decision': 'incident_already_recorded',
                'evidence': {'site': site, 'freeze_until': freeze_until,
                             'stopped_at': stopped_at}}
    with db:
        db.execute('INSERT INTO maintenance_incidents VALUES(?,?,?,?,?,?,?)',
                   (site, node, freeze_until, stopped_at, reason, remediation, recorded_at))
    return {'subject': node, 'decision': 'out_of_window_incident',
            'evidence': {'site': site, 'freeze_until': freeze_until,
                         'stopped_at': stopped_at, 'reason': reason,
                         'remediation': remediation, 'recorded_at': recorded_at}}
