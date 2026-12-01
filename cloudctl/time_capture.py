"""Capture site clock reports.

A report page is only raw evidence: it preserves the original digest and
signature, the device identity, the upstream timing ancestry, the local
sampled tick (with its power-cycle generation), the claimed error bound and
the arrival order.  Capturing a page never, by itself, authorizes anything;
admission decisions live in :mod:`cloudctl.maintenance_window`.

Trust rules enforced here:

* local sampling ticks must be strictly monotonic within a generation, and a
  power-cycle restart opens a new generation that is recorded separately;
* late pages from an old generation, an old tick, or the same page id with
  different content are rejected, so history cannot be rewritten;
* signatures only prove which device produced the reading -- they never prove
  that two devices are independent (independence comes from the registered
  timing ancestry, see :func:`register_time_root`).
"""
import hashlib
import hmac
import json

SIGNING_SECRET = 'site-time-key'
CORE_KEYS = ('site', 'source', 'sampled_tick', 'reported_minute')
OPTIONAL_KEYS = ('generation', 'error_bound', 'root', 'chain', 'signature', 'site_receipt')
ALL_KEYS = set(CORE_KEYS) | set(OPTIONAL_KEYS)


def _canonical_payload(row):
    payload = {k: v for k, v in row.items() if k != 'signature'}
    return json.dumps(payload, sort_keys=True, separators=(',', ':')).encode()


def sign_row(row, secret=SIGNING_SECRET):
    """Return the signature a field device would put on ``row``.

    The signature covers every factual field (identity, ancestry, tick,
    generation, reading and error bound) but not the signature itself.
    """
    return hmac.new(secret.encode(), _canonical_payload(row), hashlib.sha256).hexdigest()


def _ensure_tables(db):
    db.execute('CREATE TABLE IF NOT EXISTS clock_pages ('
               'id TEXT PRIMARY KEY,digest TEXT NOT NULL,'
               'received_at INTEGER NOT NULL,arrival_seq INTEGER NOT NULL UNIQUE)')
    db.execute('CREATE TABLE IF NOT EXISTS clock_rows ('
               'page_id TEXT,line_no INTEGER,site TEXT,source TEXT,'
               'generation INTEGER NOT NULL,sampled_tick INTEGER NOT NULL,'
               'reported_minute INTEGER NOT NULL,error_bound INTEGER,'
               'root TEXT,chain TEXT,signature TEXT,site_receipt INTEGER,'
               'received_at INTEGER NOT NULL,arrival_seq INTEGER NOT NULL,'
               'PRIMARY KEY(page_id,line_no))')
    db.execute('CREATE TABLE IF NOT EXISTS clock_source_state ('
               'site TEXT,source TEXT,generation INTEGER NOT NULL,'
               'last_tick INTEGER NOT NULL,PRIMARY KEY(site,source))')
    db.execute('CREATE TABLE IF NOT EXISTS clock_restarts ('
               'site TEXT,source TEXT,generation INTEGER NOT NULL,'
               'observed_at INTEGER NOT NULL,page_id TEXT,'
               'PRIMARY KEY(site,source,generation))')
    db.execute('CREATE TABLE IF NOT EXISTS time_root_calibrations ('
               'site TEXT,root TEXT,kind TEXT NOT NULL,max_error INTEGER NOT NULL,'
               'registered_at INTEGER NOT NULL,chain TEXT,'
               'PRIMARY KEY(site,root))')


def register_time_root(db, site, root, kind, max_error, registered_at, chain=None):
    """Register a trusted upstream timing ancestor and its calibration chain.

    ``kind`` is ``'ntp'`` for an upstream time service or ``'hardware_witness'``
    for a portable hardware clock with its own independent ancestor.  A reading
    whose root has no registered calibration, or whose calibration was only
    registered after the decision instant, can never release a freeze.
    """
    if kind not in ('ntp', 'hardware_witness') or not isinstance(max_error, int) or max_error < 0:
        raise ValueError('invalid_time_root')
    _ensure_tables(db)
    chain_json = json.dumps(list(chain) if chain else [root], sort_keys=True)
    with db:
        db.execute('INSERT OR REPLACE INTO time_root_calibrations VALUES(?,?,?,?,?,?)',
                   (site, root, kind, max_error, registered_at, chain_json))
    return {'site': site, 'root': root, 'kind': kind, 'max_error': max_error}


def _validate_row(row):
    if not isinstance(row, dict) or not set(row) <= ALL_KEYS or any(k not in row for k in CORE_KEYS):
        raise ValueError('invalid_clock_page')
    if any(not isinstance(row[k], int) or row[k] < 0
           for k in ('sampled_tick', 'reported_minute')):
        raise ValueError('invalid_clock_page')
    generation = row.get('generation', 0)
    if not isinstance(generation, int) or generation < 0:
        raise ValueError('invalid_clock_page')
    error_bound = row.get('error_bound')
    if error_bound is not None and (not isinstance(error_bound, int) or error_bound < 0):
        raise ValueError('invalid_clock_page')
    root = row.get('root')
    chain = row.get('chain')
    if root is not None:
        if not isinstance(root, str) or not root:
            raise ValueError('invalid_clock_page')
        if chain is None:
            chain = [root]
        if not isinstance(chain, list) or not chain or not all(isinstance(x, str) for x in chain) or chain[-1] != root:
            raise ValueError('invalid_clock_page')
    elif chain is not None:
        raise ValueError('invalid_clock_page')
    site_receipt = row.get('site_receipt')
    if site_receipt is not None and not isinstance(site_receipt, bool):
        raise ValueError('invalid_clock_page')
    signature = row.get('signature')
    if signature is not None:
        if not isinstance(signature, str) or not hmac.compare_digest(signature, sign_row(row)):
            raise ValueError('bad_signature')
    return generation, error_bound, root, chain


def import_page(db, page_id, rows, received_at):
    """Persist a clock report page and enforce the local tick discipline.

    Pages are immutable evidence: a replayed page id with the same content is
    acknowledged, while the same id carrying different content is a conflict.
    Ticks must advance strictly within a generation; a generation jump is a
    recorded power-cycle restart, and anything older is rejected as stale.
    """
    _ensure_tables(db)
    if not isinstance(rows, list) or not rows:
        raise ValueError('invalid_clock_page')
    validated = [_validate_row(r) for r in rows]
    digest = hashlib.sha256(
        json.dumps(rows, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    old = db.execute('SELECT digest FROM clock_pages WHERE id=?', (page_id,)).fetchone()
    if old:
        if old[0] != digest:
            raise ValueError('clock_page_conflict')
        return {'status': 'replayed'}

    # Validate the monotonic / generation discipline for every row before
    # writing anything, so a bad page cannot leave partial evidence behind.
    proposed = {}
    restarts = []
    for row, (generation, _error_bound, _root, _chain) in zip(rows, validated):
        key = (row['site'], row['source'])
        state = db.execute('SELECT generation,last_tick FROM clock_source_state WHERE site=? AND source=?',
                           key).fetchone()
        if state is None:
            seen_gen, seen_tick = generation, row['sampled_tick']
            if generation > 0:
                restarts.append((key, generation))
        else:
            cur_gen, cur_tick = state
            if generation < cur_gen:
                raise ValueError('stale_generation')
            if generation == cur_gen and row['sampled_tick'] <= cur_tick:
                raise ValueError('stale_tick')
            seen_gen, seen_tick = generation, row['sampled_tick']
            if generation > cur_gen:
                restarts.append((key, generation))
        pending = proposed.get(key)
        if pending is not None:
            pend_gen, pend_tick = pending
            if generation < pend_gen or (generation == pend_gen and row['sampled_tick'] <= pend_tick):
                raise ValueError('stale_tick')
            if generation > pend_gen:
                restarts.append((key, generation))
        proposed[key] = (seen_gen, seen_tick)

    with db:
        seq = db.execute('SELECT COALESCE(MAX(arrival_seq),0)+1 FROM clock_pages').fetchone()[0]
        db.execute('INSERT INTO clock_pages VALUES(?,?,?,?)', (page_id, digest, received_at, seq))
        for line_no, (row, (generation, error_bound, root, chain)) in enumerate(zip(rows, validated), 1):
            db.execute('INSERT INTO clock_rows VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                       (page_id, line_no, row['site'], row['source'], generation,
                        row['sampled_tick'], row['reported_minute'], error_bound,
                        root, json.dumps(chain) if chain is not None else None,
                        row.get('signature'),
                        1 if row.get('site_receipt') else None,
                        received_at, seq))
        for (site, source), (generation, tick) in proposed.items():
            state = db.execute('SELECT generation FROM clock_source_state WHERE site=? AND source=?',
                               (site, source)).fetchone()
            if state is None:
                db.execute('INSERT INTO clock_source_state VALUES(?,?,?,?)',
                           (site, source, generation, tick))
            elif generation > state[0]:
                db.execute('UPDATE clock_source_state SET generation=?,last_tick=? WHERE site=? AND source=?',
                           (generation, tick, site, source))
            else:
                db.execute('UPDATE clock_source_state SET last_tick=? WHERE site=? AND source=?',
                           (tick, site, source))
        for (site, source), generation in set(restarts):
            db.execute('INSERT OR IGNORE INTO clock_restarts VALUES(?,?,?,?,?)',
                       (site, source, generation, received_at, page_id))
    return {'status': 'captured', 'arrival_seq': seq}
