import sqlite3
import tempfile
import unittest
from pathlib import Path

from cloudctl import store
from cloudctl.time_capture import import_page, register_time_root, sign_row
from cloudctl.maintenance_window import open_window, audit_early_stop
from cloudctl import supply


SITE = 'site1'
FREEZE = 60


def fresh_db():
    db = sqlite3.connect(':memory:')
    db.row_factory = sqlite3.Row
    return db


def schema_db():
    tmp = tempfile.TemporaryDirectory()
    path = str(Path(tmp.name) / 'state.sqlite')
    store.init(path)
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    return tmp, db


def signed(rows):
    """Attach the field-device signature each row must carry."""
    out = []
    for row in rows:
        row = dict(row)
        row['signature'] = sign_row(row)
        out.append(row)
    return out


def page(db, page_id, rows, received_at):
    return import_page(db, page_id, signed(rows), received_at)


def ntp_row(source, root, tick, minute, bound, generation=0):
    return {'site': SITE, 'source': source, 'sampled_tick': tick,
            'reported_minute': minute, 'generation': generation,
            'error_bound': bound, 'root': root, 'chain': [source, root]}


def roots(db, registered_at=0):
    register_time_root(db, SITE, 'X', 'ntp', 1, registered_at)
    register_time_root(db, SITE, 'Y', 'ntp', 1, registered_at)


class SharedAncestorTests(unittest.TestCase):
    def setUp(self):
        self.db = fresh_db()
        roots(self.db)

    def test_shared_grandparent_clock_cannot_vote_itself_open(self):
        # Real minute 56: ntp-a and ntp-c both follow upstream X and run 5
        # minutes fast; ntp-b follows the independent upstream Y.
        page(self.db, 'p56', [
            ntp_row('ntp-a', 'X', 56, 61, 1),
            ntp_row('ntp-c', 'X', 56, 61, 1),
            ntp_row('ntp-b', 'Y', 56, 56, 1),
        ], 56)
        decision = open_window(self.db, SITE, 'nA', FREEZE, 56)
        self.assertEqual(decision['decision'], 'hold')
        # X collapses to a single chain; its two devices are not two votes.
        chain_roots = sorted(c['root'] for c in decision['evidence']['chains'])
        self.assertEqual(chain_roots, ['X', 'Y'])
        x_chain = next(c for c in decision['evidence']['chains'] if c['root'] == 'X')
        self.assertEqual(x_chain['sources'], ['ntp-a', 'ntp-c'])
        self.assertEqual(x_chain['proven_lower_minute'], 60)

    def test_maximum_median_and_majority_all_fail_but_lower_bound_holds(self):
        page(self.db, 'p56', [
            ntp_row('ntp-a', 'X', 56, 61, 1),
            ntp_row('ntp-c', 'X', 56, 61, 1),
            ntp_row('ntp-b', 'Y', 56, 56, 1),
        ], 56)
        self.assertEqual(open_window(self.db, SITE, 'nA', FREEZE, 56)['decision'], 'hold')
        # Conservative path: both independent chains must prove past minute 60.
        page(self.db, 'p66', [
            ntp_row('ntp-a', 'X', 66, 71, 1),
            ntp_row('ntp-b', 'Y', 66, 66, 1),
            ntp_row('ntp-c', 'X', 66, 71, 1),
        ], 66)
        decision = open_window(self.db, SITE, 'nA', FREEZE, 66)
        self.assertEqual(decision['decision'], 'open')
        self.assertEqual(decision['reason'], 'two_independent_chains_past_freeze')

    def test_pretty_reading_without_trust_materials_never_releases(self):
        # No signature, no ancestry, no error bound: pretty numbers only.
        import_page(self.db, 'bare', [
            {'site': SITE, 'source': 'rogue', 'sampled_tick': 56, 'reported_minute': 99},
        ], 56)
        decision = open_window(self.db, SITE, 'nA', FREEZE, 56)
        self.assertEqual(decision['decision'], 'hold')
        self.assertEqual(decision['reason'], 'no_trusted_timing_chain')

    def test_tampered_signature_is_rejected(self):
        rows = signed([ntp_row('ntp-a', 'X', 56, 61, 1)])
        rows[0]['reported_minute'] = 62
        with self.assertRaises(ValueError):
            import_page(self.db, 'tampered', rows, 56)

    def test_possible_upper_bound_is_not_a_release(self):
        # X claims 61 +/- 2: real time could be anywhere in [59, 63], so the
        # chain has not *proven* that minute 60 has passed.
        page(self.db, 'loose', [
            ntp_row('ntp-a', 'X', 56, 61, 2),
            ntp_row('ntp-b', 'Y', 56, 56, 1),
        ], 56)
        decision = open_window(self.db, SITE, 'nA', FREEZE, 56)
        self.assertEqual(decision['decision'], 'hold')
        self.assertEqual(decision['reason'], 'chains_not_past_freeze')


class ConservativePathTests(unittest.TestCase):
    def setUp(self):
        self.db = fresh_db()
        roots(self.db)

    def test_conservative_crew_waits_for_two_independent_proofs(self):
        page(self.db, 'p56', [
            ntp_row('ntp-a', 'X', 56, 61, 1),
            ntp_row('ntp-c', 'X', 56, 61, 1),
            ntp_row('ntp-b', 'Y', 56, 56, 1),
        ], 56)
        self.assertEqual(open_window(self.db, SITE, 'nA', FREEZE, 56)['decision'], 'hold')
        # At tick 61 X alone proves past 60; one independent chain is not enough.
        page(self.db, 'p61', [
            ntp_row('ntp-a', 'X', 61, 67, 1),
            ntp_row('ntp-b', 'Y', 61, 61, 1),
        ], 61)
        decision61 = open_window(self.db, SITE, 'nA', FREEZE, 61)
        self.assertEqual(decision61['decision'], 'hold')
        self.assertEqual(decision61['reason'], 'only_one_independent_chain_past_freeze')
        page(self.db, 'p62', [
            ntp_row('ntp-a', 'X', 62, 67, 1),
            ntp_row('ntp-b', 'Y', 62, 63, 1),
        ], 62)
        decision = open_window(self.db, SITE, 'nA', FREEZE, 62)
        self.assertEqual(decision['decision'], 'open')
        # The conservative path occupies no hardware witness resource.
        loans = self.db.execute('SELECT COUNT(*) FROM witness_loans').fetchone()[0]
        self.assertEqual(loans, 0)

    def test_concurrent_requests_share_one_unique_decision(self):
        page(self.db, 'p56', [
            ntp_row('ntp-a', 'X', 56, 61, 1),
            ntp_row('ntp-b', 'Y', 56, 56, 1),
        ], 56)
        first = open_window(self.db, SITE, 'nA', FREEZE, 56)
        # A later page must not let a second officer reopen the same action
        # request: concurrent submissions for one node, window and action tick
        # converge on the single pinned decision.
        page(self.db, 'p66', [
            ntp_row('ntp-a', 'X', 66, 71, 1),
            ntp_row('ntp-b', 'Y', 66, 66, 1),
        ], 66)
        second = open_window(self.db, SITE, 'nA', FREEZE, 56)
        self.assertEqual(second['decision'], 'hold')
        self.assertTrue(second['pinned'])
        self.assertEqual(second['evidence']['at'], first['evidence']['at'])
        rows = self.db.execute('SELECT COUNT(*) FROM maintenance_windows '
                               'WHERE node=? AND freeze_until=? AND at=?',
                               ('nA', FREEZE, 56)).fetchone()[0]
        self.assertEqual(rows, 1)
        # A genuinely later action tick is a new request, evaluated afresh.
        later = open_window(self.db, SITE, 'nA', FREEZE, 66)
        self.assertEqual(later['decision'], 'open')
        self.assertFalse(later['pinned'])


class HardwareWitnessTests(unittest.TestCase):
    def setUp(self):
        self.db = fresh_db()
        roots(self.db)
        # Independent grandparent Z with a narrow hardware calibration chain.
        register_time_root(self.db, SITE, 'Z', 'hardware_witness', 0, 56,
                           chain=['hw-witness', 'Z'])

    def _witness_pages(self):
        page(self.db, 'p56', [
            ntp_row('ntp-a', 'X', 56, 61, 1),
            ntp_row('ntp-c', 'X', 56, 61, 1),
            ntp_row('ntp-b', 'Y', 56, 56, 1),
        ], 56)

    def test_fast_crew_witness_proves_action_is_after_freeze(self):
        self._witness_pages()
        self.assertEqual(open_window(self.db, SITE, 'nA', FREEZE, 56)['decision'], 'hold')
        page(self.db, 'w60', [
            {'site': SITE, 'source': 'hw-witness', 'sampled_tick': 60,
             'reported_minute': 60, 'error_bound': 0, 'root': 'Z',
             'chain': ['hw-witness', 'Z'], 'site_receipt': True},
        ], 60)
        page(self.db, 'w61', [
            {'site': SITE, 'source': 'hw-witness', 'sampled_tick': 61,
             'reported_minute': 61, 'error_bound': 0, 'root': 'Z',
             'chain': ['hw-witness', 'Z'], 'site_receipt': True},
        ], 61)
        decision = open_window(self.db, SITE, 'nA', FREEZE, 61)
        self.assertEqual(decision['decision'], 'open')
        self.assertEqual(decision['reason'], 'hardware_witness_proof')
        loan = self.db.execute('SELECT source,root,calibration_chain FROM witness_loans').fetchone()
        self.assertEqual(tuple(loan[:2]), ('hw-witness', 'Z'))
        self.assertIn('Z', loan[2])

    def test_witness_interval_must_straddle_boundary_ticks(self):
        self._witness_pages()
        # Both readings are on or after the boundary: they cannot prove when an
        # action at 61 actually began.
        page(self.db, 'w61', [
            {'site': SITE, 'source': 'hw-witness', 'sampled_tick': 61,
             'reported_minute': 61, 'error_bound': 0, 'root': 'Z',
             'chain': ['hw-witness', 'Z'], 'site_receipt': True},
        ], 61)
        page(self.db, 'w62', [
            {'site': SITE, 'source': 'hw-witness', 'sampled_tick': 62,
             'reported_minute': 62, 'error_bound': 0, 'root': 'Z',
             'chain': ['hw-witness', 'Z'], 'site_receipt': True},
        ], 62)
        self.assertEqual(open_window(self.db, SITE, 'nA', FREEZE, 62)['decision'], 'hold')

    def test_witness_without_site_receipt_cannot_release(self):
        self._witness_pages()
        page(self.db, 'w60', [
            {'site': SITE, 'source': 'hw-witness', 'sampled_tick': 60,
             'reported_minute': 60, 'error_bound': 0, 'root': 'Z',
             'chain': ['hw-witness', 'Z']},
        ], 60)
        page(self.db, 'w61', [
            {'site': SITE, 'source': 'hw-witness', 'sampled_tick': 61,
             'reported_minute': 61, 'error_bound': 0, 'root': 'Z',
             'chain': ['hw-witness', 'Z']},
        ], 61)
        decision = open_window(self.db, SITE, 'nA', FREEZE, 61)
        self.assertEqual(decision['decision'], 'hold')

    def test_witness_from_another_site_cannot_be_borrowed(self):
        self._witness_pages()
        import_page(self.db, 'foreign', signed([
            {'site': 'site-other', 'source': 'hw-witness', 'sampled_tick': 60,
             'reported_minute': 60, 'error_bound': 0, 'root': 'Z',
             'chain': ['hw-witness', 'Z'], 'site_receipt': True},
            {'site': 'site-other', 'source': 'hw-witness', 'sampled_tick': 61,
             'reported_minute': 61, 'error_bound': 0, 'root': 'Z',
             'chain': ['hw-witness', 'Z'], 'site_receipt': True},
        ]), 61)
        decision = open_window(self.db, SITE, 'nA', FREEZE, 61)
        self.assertEqual(decision['decision'], 'hold')

    def test_late_witness_after_early_stop_is_an_audit_incident(self):
        self._witness_pages()
        hold = open_window(self.db, SITE, 'nA', FREEZE, 56)
        self.assertEqual(hold['decision'], 'hold')
        # The node was wrongly stopped at 56; the witness only lands at 61.
        page(self.db, 'w60', [
            {'site': SITE, 'source': 'hw-witness', 'sampled_tick': 60,
             'reported_minute': 60, 'error_bound': 0, 'root': 'Z',
             'chain': ['hw-witness', 'Z'], 'site_receipt': True},
        ], 60)
        page(self.db, 'w61', [
            {'site': SITE, 'source': 'hw-witness', 'sampled_tick': 61,
             'reported_minute': 61, 'error_bound': 0, 'root': 'Z',
             'chain': ['hw-witness', 'Z'], 'site_receipt': True},
        ], 61)
        verdict = audit_early_stop(self.db, SITE, 'nA', FREEZE, 56,
                                   'frozen_node_stopped_early', 'customer_credit_and_replica_recovery',
                                   recorded_at=61)
        self.assertEqual(verdict['decision'], 'out_of_window_incident')
        incident = self.db.execute('SELECT reason,remediation FROM maintenance_incidents').fetchone()
        self.assertEqual(incident[0], 'frozen_node_stopped_early')
        # The witness may admit a genuinely new request at 61, but it can never
        # backdate the stop that already happened at 56: the incident survives.
        self.assertEqual(open_window(self.db, SITE, 'nA', FREEZE, 61)['decision'], 'open')
        persisted = self.db.execute('SELECT COUNT(*) FROM maintenance_incidents '
                                    'WHERE node=? AND stopped_at=?', ('nA', 56)).fetchone()[0]
        self.assertEqual(persisted, 1)
        audit = audit_early_stop(self.db, SITE, 'nA', FREEZE, 56,
                                 'duplicate_report', 'none', recorded_at=62)
        self.assertEqual(audit['decision'], 'incident_already_recorded')
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM maintenance_incidents').fetchone()[0], 1)


class EvidencePreservationTests(unittest.TestCase):
    def setUp(self):
        self.db = fresh_db()
        roots(self.db)

    def test_page_keeps_signature_identity_ancestry_bound_and_arrival_order(self):
        rows = signed([ntp_row('ntp-a', 'X', 56, 61, 1)])
        import_page(self.db, 'first', rows, 100)
        import_page(self.db, 'second', signed([ntp_row('ntp-b', 'Y', 57, 57, 2)]), 101)
        page = self.db.execute('SELECT digest,received_at,arrival_seq FROM clock_pages '
                               'ORDER BY arrival_seq').fetchall()
        self.assertEqual([tuple(x) for x in page],
                         [(page[0][0], 100, 1), (page[1][0], 101, 2)])
        # Pages arriving out of real-time order still keep their arrival order.
        import_page(self.db, 'late', signed([ntp_row('ntp-a', 'X', 58, 63, 1)]), 99)
        late = self.db.execute('SELECT received_at,arrival_seq FROM clock_pages WHERE id=?',
                               ('late',)).fetchone()
        self.assertEqual(tuple(late), (99, 3))
        stored = self.db.execute('SELECT source,root,chain,error_bound,signature '
                                 'FROM clock_rows WHERE page_id=?', ('first',)).fetchone()
        self.assertEqual(stored['source'], 'ntp-a')
        self.assertEqual(stored['root'], 'X')
        self.assertIn('X', stored['chain'])
        self.assertEqual(stored['error_bound'], 1)
        self.assertEqual(stored['signature'], rows[0]['signature'])

    def test_extra_device_under_same_root_adds_no_independence(self):
        # Two devices on X, one on Y: still only two chains, and one proving
        # chain cannot release no matter how many X devices are attached.
        page(self.db, 'p62', [
            ntp_row('ntp-a', 'X', 62, 67, 1),
            ntp_row('ntp-c', 'X', 62, 67, 1),
            ntp_row('ntp-d', 'X', 62, 67, 1),
            ntp_row('ntp-b', 'Y', 62, 61, 1),
        ], 62)
        decision = open_window(self.db, SITE, 'nA', FREEZE, 62)
        self.assertEqual(decision['decision'], 'hold')
        self.assertEqual(decision['reason'], 'only_one_independent_chain_past_freeze')
        roots_list = sorted(c['root'] for c in decision['evidence']['chains'])
        self.assertEqual(roots_list, ['X', 'Y'])

    def test_unsigned_and_unregistered_roots_are_retained_but_ignored(self):
        import_page(self.db, 'unsigned', [
            {'site': SITE, 'source': 'ntp-a', 'sampled_tick': 62,
             'reported_minute': 99, 'error_bound': 0, 'root': 'X',
             'chain': ['ntp-a', 'X']},
        ], 62)
        register_time_root(self.db, SITE, 'Q', 'ntp', 0, 0)
        page(self.db, 'known', [
            ntp_row('ntp-b', 'Q', 62, 63, 1),
        ], 62)
        # The unsigned row stays in the evidence store...
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM clock_rows').fetchone()[0], 2)
        # ...but only the registered, signed chain can participate, and one
        # chain alone can never release.
        decision = open_window(self.db, SITE, 'nA', FREEZE, 62)
        self.assertEqual(decision['decision'], 'hold')
        self.assertEqual([c['root'] for c in decision['evidence']['chains']], ['Q'])


class RestartAndMonotonicityTests(unittest.TestCase):
    def setUp(self):
        self.db = fresh_db()
        roots(self.db)

    def test_power_cycle_opens_recorded_generation_and_late_pages_are_rejected(self):
        page(self.db, 'p55', [ntp_row('ntp-a', 'X', 55, 60, 1)], 55)
        # Power loss: the counter restarts at zero under generation 1.
        page(self.db, 'p0g1', [ntp_row('ntp-a', 'X', 0, 5, 1, generation=1)], 56)
        restart = self.db.execute('SELECT generation,page_id FROM clock_restarts '
                                  'WHERE source=?', ('ntp-a',)).fetchone()
        self.assertEqual(tuple(restart), (1, 'p0g1'))
        # A late page from the old generation cannot rewrite the timeline.
        with self.assertRaises(ValueError):
            page(self.db, 'late-old', [ntp_row('ntp-a', 'X', 56, 61, 1, generation=0)], 57)
        # Ticks inside a generation must advance.
        with self.assertRaises(ValueError):
            page(self.db, 'repeat', [ntp_row('ntp-a', 'X', 0, 5, 1, generation=1)], 57)

    def test_same_page_id_with_different_content_is_conflict(self):
        page(self.db, 'p56', [ntp_row('ntp-a', 'X', 56, 61, 1)], 56)
        with self.assertRaises(ValueError):
            page(self.db, 'p56', [ntp_row('ntp-a', 'X', 56, 62, 1)], 57)
        self.assertEqual(page(self.db, 'p56', [ntp_row('ntp-a', 'X', 56, 61, 1)], 58)['status'],
                         'replayed')

    def test_negative_ticks_are_rejected(self):
        with self.assertRaises(ValueError):
            page(self.db, 'neg', [ntp_row('ntp-a', 'X', -1, 0, 1)], 56)

    def test_restart_inside_one_batch_is_recorded_per_generation(self):
        # A single page carrying the last pre-restart tick and the first
        # post-restart tick must leave a restart row for the new generation.
        page(self.db, 'batch', [
            ntp_row('ntp-a', 'X', 55, 60, 1, generation=0),
            ntp_row('ntp-a', 'X', 0, 5, 1, generation=1),
        ], 56)
        restart = self.db.execute('SELECT generation,page_id FROM clock_restarts '
                                  'WHERE site=? AND source=?', (SITE, 'ntp-a')).fetchone()
        self.assertEqual(tuple(restart), (1, 'batch'))
        state = self.db.execute('SELECT generation,last_tick FROM clock_source_state '
                                'WHERE source=?', ('ntp-a',)).fetchone()
        self.assertEqual(tuple(state), (1, 0))

    def test_post_restart_generation_is_used_for_later_decisions(self):
        page(self.db, 'p56', [
            ntp_row('ntp-a', 'X', 56, 61, 1),
            ntp_row('ntp-b', 'Y', 56, 56, 1),
        ], 56)
        self.assertEqual(open_window(self.db, SITE, 'nA', FREEZE, 56)['decision'], 'hold')
        page(self.db, 'p0g1', [
            ntp_row('ntp-a', 'X', 0, 6, 1, generation=1),
            ntp_row('ntp-b', 'Y', 0, 6, 1, generation=1),
        ], 57)
        page(self.db, 'p55g1', [
            ntp_row('ntp-a', 'X', 55, 62, 1, generation=1),
            ntp_row('ntp-b', 'Y', 55, 62, 1, generation=1),
        ], 61)
        decision = open_window(self.db, SITE, 'nA', FREEZE, 61)
        self.assertEqual(decision['decision'], 'open')
        # Span only covers post-restart generation-1 ticks; generation-0 rows
        # are excluded entirely from the decision evidence.
        for chain in decision['evidence']['chains']:
            self.assertEqual(chain['tick_span'], [0, 55])
            self.assertEqual(chain['proven_lower_minute'], 61)


class LateCalibrationTests(unittest.TestCase):
    def test_calibration_registered_after_decision_cannot_backfill_release(self):
        db = fresh_db()
        # Only X is trusted up front; Y is calibrated later.
        register_time_root(db, SITE, 'X', 'ntp', 1, 0)
        page(db, 'p56', [
            ntp_row('ntp-a', 'X', 56, 62, 1),
            ntp_row('ntp-b', 'Y', 56, 56, 1),
        ], 56)
        # X alone proves past 60, but Y has no calibration registered yet.
        self.assertEqual(open_window(db, SITE, 'nA', FREEZE, 56)['reason'],
                         'only_one_independent_chain_past_freeze')
        register_time_root(db, SITE, 'Y', 'ntp', 1, 60)
        # Re-evaluating at the same historical tick still cannot use Y.
        second = open_window(db, SITE, 'nB', FREEZE, 56)
        self.assertEqual(second['decision'], 'hold')
        self.assertEqual(second['reason'], 'only_one_independent_chain_past_freeze')
        # At tick 61 the now-registered Y chain participates normally, and
        # both independent chains prove real time is strictly past minute 60.
        page(db, 'p61', [
            ntp_row('ntp-a', 'X', 61, 67, 1),
            ntp_row('ntp-b', 'Y', 61, 62, 1),
        ], 61)
        third = open_window(db, SITE, 'nC', FREEZE, 61)
        self.assertEqual(third['decision'], 'open')


class SupplySeparationTests(unittest.TestCase):
    def setUp(self):
        self.tmp, self.db = schema_db()
        roots(self.db)
        self.db.execute('INSERT INTO nodes VALUES(?,?,?,?,?,?)',
                        ('nA', 'cpu', 'a', 8, 0, 1))
        self.db.execute('INSERT INTO placements VALUES(?,?,?,?)', ('d1', 'nA', 1, 'active'))

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def test_held_maintenance_does_not_touch_node_or_replicas(self):
        page(self.db, 'p56', [
            ntp_row('ntp-a', 'X', 56, 61, 1),
            ntp_row('ntp-b', 'Y', 56, 56, 1),
        ], 56)
        result = supply.maintenance(self.db, {
            'id': 'nA', 'site': SITE, 'freeze_until': FREEZE, 'at': 56})
        self.assertEqual(result['decision'], 'maintenance_hold')
        node = self.db.execute('SELECT healthy FROM nodes WHERE id=?', ('nA',)).fetchone()
        self.assertEqual(node[0], 1)
        placement = self.db.execute('SELECT status FROM placements').fetchone()
        self.assertEqual(placement[0], 'active')

    def test_planned_maintenance_cannot_enter_through_fault_isolation(self):
        result = supply.fail(self.db, {'id': 'nA', 'reason': 'planned_maintenance'})
        self.assertEqual(result['decision'], 'maintenance_gate_required')
        self.assertEqual(self.db.execute('SELECT healthy FROM nodes WHERE id=?', ('nA',)).fetchone()[0], 1)
        self.assertEqual(self.db.execute('SELECT status FROM placements').fetchone()[0], 'active')

    def test_real_hardware_fault_still_isolates_immediately_with_reason(self):
        result = supply.fail(self.db, {'id': 'nA', 'reason': 'power_supply_failure'})
        self.assertEqual(result['decision'], 'isolated')
        self.assertEqual(result['evidence']['reason'], 'power_supply_failure')
        self.assertEqual(self.db.execute('SELECT healthy FROM nodes WHERE id=?', ('nA',)).fetchone()[0], 0)
        self.assertEqual(self.db.execute('SELECT status FROM placements').fetchone()[0], 'at_risk')

    def test_admitted_maintenance_takes_node_down_on_shared_evidence(self):
        page(self.db, 'p62', [
            ntp_row('ntp-a', 'X', 62, 67, 1),
            ntp_row('ntp-b', 'Y', 62, 63, 1),
        ], 62)
        result = supply.maintenance(self.db, {
            'id': 'nA', 'site': SITE, 'freeze_until': FREEZE, 'at': 62})
        self.assertEqual(result['decision'], 'maintenance_open')
        self.assertEqual(self.db.execute('SELECT healthy FROM nodes WHERE id=?', ('nA',)).fetchone()[0], 0)
        # Maintenance downtime cites the same chain evidence as the window record.
        self.assertEqual(result['evidence']['evidence']['freeze_until'], FREEZE)


if __name__ == '__main__':
    unittest.main()
