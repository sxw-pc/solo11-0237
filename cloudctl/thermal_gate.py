"""Cooling evidence evaluation: header ticket and branch-level two-minute proof."""
import sqlite3

from .cooling_capture import balance, corrected_reading

BRANCH_FLOW_MIN = 45
RETURN_TEMP_MAX = 30
RESTORE_FLOW_MIN = 60
RESTORE_TEMP_MAX = 27
SAMPLE_WINDOW = 2
HEADER_FLOW_MIN = 80
HEADER_TEMP_MAX = 30


def release(db, loop, at):
    """Header (main-loop) ticket under the calibration effective at ``at``."""
    db.execute('CREATE TABLE IF NOT EXISTS thermal_releases (loop TEXT,at INTEGER,flow_lpm INTEGER,temp_c INTEGER)')
    try:
        row = db.execute(
            'SELECT meter,tick,flow_lpm,temp_c FROM cooling_rows WHERE loop=? ORDER BY tick DESC LIMIT 1',
            (loop,)).fetchone()
    except sqlite3.OperationalError:
        row = None
    if not row:
        return {'decision': 'hold', 'loop': loop}
    corrected = corrected_reading(db, row[0], row[1], at)
    flow_lpm, temp_c = corrected['corrected_flow'], corrected['temp_c']
    if flow_lpm < HEADER_FLOW_MIN or temp_c > HEADER_TEMP_MAX:
        return {'decision': 'hold', 'loop': loop}
    with db:
        db.execute('INSERT INTO thermal_releases VALUES (?,?,?,?)', (loop, at, flow_lpm, temp_c))
    return {'decision': 'released', 'loop': loop, 'flow_lpm': flow_lpm,
            'cal_id': corrected['cal_id']}


def evaluate_branch(db, branch_meter, at, topology_id=None, flow_min=BRANCH_FLOW_MIN, temp_max=RETURN_TEMP_MAX):
    """Two-minute evidence window on the actual branch feeding a cabinet.

    Every loaded cabinet needs its own branch >= 45 L/min and return <= 30 C for
    the whole permitted interval.  Both ``at`` and ``at-1`` must carry fresh
    samples: a missing sample fails with missing_sample instead of inheriting
    the previous minute's good reading.
    """
    samples, reasons = [], []
    for tick in (at - 1, at):
        r = corrected_reading(db, branch_meter, tick, at)
        if r is None:
            reasons.append('missing_sample:t%d' % tick)
            continue
        samples.append(r)
        if r['corrected_flow'] < flow_min:
            reasons.append('flow_below_min:t%d' % tick)
        if r['temp_c'] > temp_max:
            reasons.append('return_temp_high:t%d' % tick)
    result = {'branch_meter': branch_meter, 'at': at, 'decision': 'permit' if not reasons else 'hold',
              'reasons': reasons, 'samples': samples,
              'flow_min': flow_min, 'temp_max': temp_max, 'cal_id': None}
    if samples:
        result['cal_id'] = samples[-1]['cal_id']
    if topology_id and not reasons:
        b = balance(db, topology_id, at, at)
        result['balance'] = b
        if b['numeric_fault']:
            result['decision'] = 'hold'
            result['reasons'].extend(b['reasons'])
    return result
