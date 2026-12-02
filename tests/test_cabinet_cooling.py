import json
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

from cloudctl import cooling_capture, thermal_gate
from cloudctl.cabinet_gate import (
    apply_command, case_summary, permit, record_shutdown_minutes,
    register_cabinet, review_permit, send_command,
)
from cloudctl.cooling_capture import (
    balance, corrected_reading, import_calibration, import_page, import_topology,
)


def flow(meter, loop, tick, f, t):
    return {'meter': meter, 'loop': loop, 'tick': tick, 'flow_lpm': f, 'temp_c': t}


class CabinetCoolingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.tmp.name) / 'cooling.sqlite')
        self.db = sqlite3.connect(self.path)
        self.topology = [
            {'meter': 'main', 'role': 'main', 'loop': 'L1'},
            {'meter': 'A', 'role': 'branch', 'loop': 'A'},
            {'meter': 'B', 'role': 'branch', 'loop': 'B'},
            {'meter': 'RET', 'role': 'return', 'loop': 'R1'},
            {'meter': 'BP', 'role': 'bypass', 'loop': 'X1'},
        ]
        self.links = [
            {'parent': 'main', 'child': 'A'},
            {'parent': 'main', 'child': 'B'},
            {'parent': 'main', 'child': 'BP'},
        ]
        import_topology(self.db, 'topo1', self.topology, self.links, 1)
        register_cabinet(self.db, 'cabinet-A', 'A', 'L1', 'topo1')
        register_cabinet(self.db, 'cabinet-B', 'B', 'L1', 'topo1')

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def reopen(self):
        self.db.close()
        self.db = sqlite3.connect(self.path)
        return self.db

    def page(self, tick, main_f, a_f, b_f, ret_f=None, bp_f=0,
             temps=(24, 25, 29), received_at=None):
        rows = [
            flow('main', 'L1', tick, main_f, temps[0]),
            flow('A', 'A', tick, a_f, temps[1]),
            flow('B', 'B', tick, b_f, temps[2]),
        ]
        if ret_f is not None:
            rows.append(flow('RET', 'R1', tick, ret_f, temps[0]))
        if bp_f:
            rows.append(flow('BP', 'X1', tick, bp_f, temps[0]))
        return import_page(self.db, 'page%d' % tick, rows,
                           received_at if received_at is not None else tick + 1)

    # 1. Branch-responsible decision: header ticket alone cannot permit a cabinet.
    def test_header_ticket_cannot_permit_short_branch(self):
        self.page(9, 100, 70, 30, ret_f=100)
        self.page(10, 100, 70, 30, ret_f=100)
        # The header itself looks healthy and still gets a loop ticket.
        self.assertEqual(thermal_gate.release(self.db, 'L1', 10)['decision'], 'released')
        decision = permit(self.db, 'cabinet-B', 10)
        self.assertEqual(decision['decision'], 'hold')
        self.assertIn('flow_below_min:t10', decision['reason'])
        # A stays safe on its own 70 L/min branch.
        self.assertEqual(permit(self.db, 'cabinet-A', 10)['decision'], 'permit')

    # 2. A branch gap cannot inherit the previous good reading.
    def test_missing_sample_holds_instead_of_inheriting_good_reading(self):
        self.page(9, 100, 50, 50, ret_f=100, temps=(24, 25, 26))
        self.page(10, 100, 50, 50, ret_f=100, temps=(24, 25, 26))
        # At minute 10 the two fresh good samples permit B.
        self.assertEqual(permit(self.db, 'cabinet-B', 10)['decision'], 'permit')
        # The B meter goes silent on tick 11; only A reports.
        import_page(self.db, 'page11A', [flow('main', 'L1', 11, 50, 24),
                                         flow('A', 'A', 11, 50, 25)], 12)
        gap = permit(self.db, 'cabinet-B', 11)
        self.assertEqual(gap['decision'], 'hold')
        self.assertIn('missing_sample:t11', gap['reason'])
        # The meter comes back on tick 12, but the window still contains the gap.
        import_page(self.db, 'page12B', [flow('B', 'B', 12, 50, 26)], 13)
        still_gap = permit(self.db, 'cabinet-B', 12)
        self.assertEqual(still_gap['decision'], 'hold')
        self.assertIn('missing_sample:t11', still_gap['reason'])
        # Two fresh consecutive samples after the outage restore service; the
        # pre-outage good readings were never inherited.
        import_page(self.db, 'page13B', [flow('B', 'B', 13, 50, 26)], 14)
        self.assertEqual(permit(self.db, 'cabinet-B', 13)['decision'], 'permit')

    # 3. Sum check alone cannot prove a branch safe under an opposite split.
    def test_sum_equality_does_not_prove_branch_safety(self):
        # 70 + 30 == 100, the books balance, yet B is still unsafe on its branch.
        self.page(9, 100, 70, 30, ret_f=100)
        self.page(10, 100, 70, 30, ret_f=100)
        self.assertEqual(balance(self.db, 'topo1', 10, at=11)['ok'], True)
        register_cabinet(self.db, 'cab-B2', 'B', 'L1', None)
        self.assertEqual(permit(self.db, 'cab-B2', 10)['decision'], 'hold')
        register_cabinet(self.db, 'cab-A2', 'A', 'L1', None)
        self.assertEqual(permit(self.db, 'cab-A2', 10)['decision'], 'permit')

    # 4. Late common calibration: one shared offset for header and every branch.
    def test_late_common_calibration_moves_all_meters_together(self):
        meters = ['main', 'A', 'B', 'RET', 'BP']
        self.page(9, 100, 70, 30, ret_f=100, bp_f=10, received_at=10)
        # Calibration page arriving at minute 11: every meter over-reads by 5.
        import_calibration(self.db, 'cal11', meters, -5, 11)
        rb = corrected_reading(self.db, 'B', 9, at=11)
        ra = corrected_reading(self.db, 'A', 9, at=11)
        rm = corrected_reading(self.db, 'main', 9, at=11)
        self.assertEqual((rb['corrected_flow'], ra['corrected_flow'], rm['corrected_flow']),
                         (25, 65, 95))
        # The offset cannot be cherry-picked per branch: only one stored value exists.
        self.assertEqual({rb['offset_lpm'], ra['offset_lpm'], rm['offset_lpm']}, {-5})
        # Before the calibration arrived, minute-9 decisions used raw readings.
        before = permit(self.db, 'cabinet-B', 9)
        self.assertIn('flow_below_min:t9', before['reason'])
        # Both later pages arrive after the calibration, so the shared offset applies.
        self.page(10, 100, 70, 30, ret_f=100, bp_f=10, received_at=12)
        self.page(11, 100, 70, 30, ret_f=100, bp_f=10, received_at=13)
        # A's own branch still clears 45 after the honest correction (70-5=65).
        decision_a = permit(self.db, 'cabinet-A', 11)
        self.assertEqual(decision_a['decision'], 'permit')
        # The header ticket is now calibrated too: 100-5=95 still clears its 80 floor.
        header = thermal_gate.release(self.db, 'L1', 12)
        self.assertEqual(header['decision'], 'released')
        self.assertEqual(header['flow_lpm'], 95)
        self.assertEqual(header['cal_id'], 'cal11')
        # A second, stronger common batch offset drags every branch below 45 at once.
        import_calibration(self.db, 'cal13', meters, -30, 14)
        self.page(12, 100, 70, 30, ret_f=100, bp_f=10, received_at=14)
        self.page(13, 100, 70, 30, ret_f=100, bp_f=10, received_at=15)
        self.page(14, 100, 70, 30, ret_f=100, bp_f=10, received_at=15)
        dragged = permit(self.db, 'cabinet-A', 14)
        self.assertEqual(dragged['decision'], 'hold')
        self.assertIn('flow_below_min:t14', dragged['reason'])
        # The same shared offset pulls the header to 70, below its 80 L/min floor.
        self.assertEqual(thermal_gate.release(self.db, 'L1', 15)['decision'], 'hold')
        # Same-id different-content calibration is rejected, never overwritten.
        with self.assertRaises(ValueError):
            import_calibration(self.db, 'cal11', meters, +2, 11)
        self.assertEqual(import_calibration(self.db, 'cal11', meters, -5, 11)['status'],
                         'replayed')

    # 5. Physical conservation: return and bypass are never fresh supply.
    def test_balance_detects_split_and_return_loop_faults(self):
        self.page(9, 100, 70, 30, ret_f=100)
        self.page(10, 100, 60, 30, ret_f=95, bp_f=0)
        b = balance(self.db, 'topo1', 10, at=11)
        self.assertFalse(b['ok'])
        self.assertIn('supply_split_imbalance', b['reasons'])
        self.assertIn('return_loop_imbalance', b['reasons'])
        # A branch permit cannot be signed while the pipe layout itself fails.
        decision = permit(self.db, 'cabinet-A', 10)
        self.assertEqual(decision['decision'], 'hold')
        self.assertIn('supply_split_imbalance', decision['reason'])
        # Bypass water is excluded from supply, and the return meter cannot add feed.
        self.page(11, 100, 60, 30, ret_f=100, bp_f=10, received_at=12)
        b = balance(self.db, 'topo1', 11, at=12)
        self.assertTrue(b['ok'])
        self.assertEqual((b['main_flow'], b['branch_flow'], b['bypass_flow'], b['return_flow']),
                         (100, 90, 10, 100))

    def test_return_meter_alone_cannot_count_as_supply(self):
        # A large return reading never inflates branch supply.
        self.page(9, 100, 70, 30, ret_f=100)
        import_page(self.db, 'ret-only9', [flow('RET', 'R1', 9, 500, 24)], 10)
        b = balance(self.db, 'topo1', 9, at=10)
        self.assertEqual(b['branch_flow'], 100)
        self.assertEqual(b['return_flow'], 100)
        self.assertTrue(b['ok'])
        self.assertEqual(permit(self.db, 'cabinet-B', 9)['decision'], 'hold')

    # 6/7. Handling one: isolate B, A may resume only after receipt + two fresh minutes.
    def test_isolation_plan_gates_a_on_receipt_and_post_receipt_proof(self):
        self.page(9, 100, 70, 30, ret_f=100)
        self.page(10, 100, 70, 30, ret_f=100)
        send_command(self.db, 'cmd-vb', 'cabinet-B', 'valve_close', 11)
        # Minute 10, no receipt yet: B cannot be isolated and A is not signed early.
        self.assertEqual(permit(self.db, 'cabinet-A', 10, plan='isolate')['reason'],
                         'valve_receipt_missing')
        apply_command(self.db, 'cmd-vb', 11)
        # Minute 11, receipt exists but the window only has pre-receipt samples.
        early = permit(self.db, 'cabinet-A', 11, plan='isolate')
        self.assertEqual(early['decision'], 'hold')
        self.assertIn('post_receipt_proof_pending', early['reason'])
        # One post-receipt minute arrives: the next minute's window still contains
        # one pre-receipt reading, so the two post-receipt minutes are not complete.
        self.page(11, 100, 70, 0, ret_f=100, bp_f=30, received_at=12)
        one = permit(self.db, 'cabinet-A', 12, plan='isolate')
        self.assertEqual(one['decision'], 'hold')
        self.assertIn('post_receipt_proof_pending', one['reason'])
        # B remains shut down; its closed branch can never satisfy the flow floor.
        self.page(12, 100, 70, 0, ret_f=100, bp_f=30, received_at=13)
        b12 = permit(self.db, 'cabinet-B', 12, plan='isolate')
        self.assertEqual(b12['decision'], 'hold')
        self.assertIn('flow_below_min:t12', b12['reason'])
        # A now has two consecutive post-receipt minutes >= 45 and runs alone.
        self.page(13, 100, 70, 0, ret_f=100, bp_f=30, received_at=14)
        a13 = permit(self.db, 'cabinet-A', 13, plan='isolate')
        self.assertEqual(a13['decision'], 'permit')
        self.assertEqual(a13['reason'], 'branch_proof_ok')
        summary = case_summary(self.db)
        self.assertEqual(summary['serving_cabinets'], ['cabinet-A'])
        self.assertGreaterEqual(summary['shutdown_minutes'].get('cabinet-B', 0), 1)
        self.assertEqual(summary['pump_minutes'], 0)

    # 8. Handling two: repaired backup pump, both branches >= 60, return <= 27 together.
    def test_backup_pump_plan_requires_both_branches_under_same_calibration(self):
        self.page(9, 100, 60, 40, ret_f=100)
        self.page(10, 100, 60, 40, ret_f=100)
        send_command(self.db, 'cmd-pump', 'cabinet-A', 'pump_start', 11)
        # No receipt means nothing changes, even though a request exists.
        self.assertEqual(permit(self.db, 'cabinet-B', 10, plan='backup_pump')['reason'],
                         'pump_receipt_missing')
        apply_command(self.db, 'cmd-pump', 11)
        # Pump receipt alone does not restore service; B still measures only 40.
        self.page(11, 110, 70, 40, ret_f=110, temps=(24, 25, 28), received_at=12)
        blocked = permit(self.db, 'cabinet-B', 11, plan='backup_pump')
        self.assertEqual(blocked['decision'], 'hold')
        self.assertIn('flow_below_min', blocked['reason'])
        # Header 110 cannot be used to top B up: B is judged on its own branch.
        self.assertIn('B:', blocked['reason'])
        # One good post-receipt minute still fails the two-minute recovery rule:
        # the window still contains the sub-standard tick-11 branch reading.
        self.page(12, 120, 60, 60, ret_f=120, temps=(25, 27, 27), received_at=13)
        still = permit(self.db, 'cabinet-A', 12, plan='backup_pump')
        self.assertEqual(still['decision'], 'hold')
        self.assertIn('flow_below_min', still['reason'])
        # Two consecutive minutes at 60+/27 C under the same condition restore both.
        self.page(13, 120, 60, 60, ret_f=120, temps=(25, 27, 27), received_at=14)
        ok = permit(self.db, 'cabinet-A', 13, plan='backup_pump')
        self.assertEqual(ok['decision'], 'permit')
        okb = permit(self.db, 'cabinet-B', 13, plan='backup_pump')
        self.assertEqual(okb['decision'], 'permit')
        summary = case_summary(self.db)
        self.assertEqual(summary['serving_cabinets'], ['cabinet-A', 'cabinet-B'])
        self.assertGreaterEqual(summary['pump_minutes'], 1)

    def test_pump_plan_rejects_mixed_calibration_conditions(self):
        self.page(9, 100, 60, 60, ret_f=100, temps=(25, 27, 27))
        self.page(10, 100, 60, 60, ret_f=100, temps=(25, 27, 27))
        # Only branch A carries the new calibration: the branches are not judged
        # under one common condition.
        import_calibration(self.db, 'cal-a', ['A'], 0, 10)
        send_command(self.db, 'cmd-pump2', 'cabinet-A', 'pump_start', 10)
        apply_command(self.db, 'cmd-pump2', 10)
        decision = permit(self.db, 'cabinet-A', 10, plan='backup_pump')
        self.assertEqual(decision['decision'], 'hold')
        self.assertIn('calibration_condition_mixed', decision['reason'])

    # 9. Wrongly signed minute-10 ticket: withdraw into an incident, keep the record.
    def test_missigned_ticket_is_withdrawn_not_overwritten(self):
        self.page(9, 100, 70, 30, ret_f=100)
        # The corrected engine itself refuses B on the branch evidence.
        self.assertEqual(permit(self.db, 'cabinet-B', 9)['decision'], 'hold')
        # Simulate the previously signed header-derived permit (incident input).
        with self.db:
            self.db.execute(
                'INSERT OR REPLACE INTO cabinet_permits VALUES (?,?,?,?,?,?)',
                ('cabinet-B', 9, 'permit', 'legacy_header_ticket',
                 cooling_capture.canonical_digest(['legacy', 9]), 'legacy'))
        review = review_permit(self.db, 'cabinet-B', 9, raised_at=10)
        self.assertEqual(review['decision'], 'withdrawn')
        self.assertTrue(review['incident_id'].startswith('inc:'))
        # The signed row itself survives; only a withdrawal marker is appended.
        row = self.db.execute(
            'SELECT decision FROM cabinet_permits WHERE cabinet=? AND at=9',
            ('cabinet-B',)).fetchone()
        self.assertEqual(row[0], 'permit')
        marker = self.db.execute(
            'SELECT reason,incident_id FROM withdrawn_tickets WHERE cabinet=? AND at=9',
            ('cabinet-B',)).fetchone()
        self.assertIn('flow_below_min', marker[0])
        self.assertEqual(marker[1], review['incident_id'])
        incident = self.db.execute(
            'SELECT status,reasons_json FROM incidents WHERE id=?',
            (review['incident_id'],)).fetchone()
        self.assertEqual(incident[0], 'open')
        self.assertTrue(any('flow_below_min' in r for r in json.loads(incident[1])))
        # No new permit while the branch proof remains absent.
        self.page(10, 100, 70, 30, ret_f=100)
        self.assertEqual(permit(self.db, 'cabinet-B', 10)['decision'], 'hold')
        # Recovery evidence closes the incident without rewriting the old ticket.
        self.page(11, 100, 50, 50, ret_f=100, temps=(24, 25, 26), received_at=12)
        self.page(12, 100, 50, 50, ret_f=100, temps=(24, 25, 26), received_at=13)
        self.assertEqual(permit(self.db, 'cabinet-B', 12)['decision'], 'permit')
        self.assertEqual(self.db.execute(
            "SELECT status FROM incidents WHERE id=?", (review['incident_id'],)).fetchone()[0],
            'closed')
        self.assertEqual(self.db.execute(
            'SELECT decision FROM cabinet_permits WHERE cabinet=? AND at=9',
            ('cabinet-B',)).fetchone()[0], 'permit')

    # 10. Idempotency and conflicts across pages, commands, receipts and decisions.
    def test_replays_are_idempotent_and_conflicts_are_rejected(self):
        rows9 = [flow('main', 'L1', 9, 100, 24), flow('A', 'A', 9, 70, 25),
                 flow('B', 'B', 9, 60, 27), flow('RET', 'R1', 9, 100, 24)]
        self.assertEqual(import_page(self.db, 'p9', rows9, 10)['status'], 'captured')
        self.assertEqual(import_page(self.db, 'p9', rows9, 10)['status'], 'replayed')
        with self.assertRaises(ValueError):
            import_page(self.db, 'p9', [flow('main', 'L1', 9, 90, 24)], 10)
        self.assertEqual(send_command(self.db, 'c1', 'cabinet-B', 'valve_close', 10)['status'],
                         'requested')
        self.assertEqual(send_command(self.db, 'c1', 'cabinet-B', 'valve_close', 10)['status'],
                         'replayed')
        with self.assertRaises(ValueError):
            send_command(self.db, 'c1', 'cabinet-B', 'pump_start', 10)
        self.assertEqual(apply_command(self.db, 'c1', 11)['status'], 'applied')
        self.assertEqual(apply_command(self.db, 'c1', 11)['status'], 'replayed')
        with self.assertRaises(ValueError):
            apply_command(self.db, 'c1', 12)
        rows10 = [flow('main', 'L1', 10, 100, 24), flow('A', 'A', 10, 70, 25),
                  flow('B', 'B', 10, 60, 27), flow('RET', 'R1', 10, 100, 24)]
        import_page(self.db, 'p10', rows10, 11)
        first = permit(self.db, 'cabinet-A', 10)
        again = permit(self.db, 'cabinet-A', 10)
        self.assertEqual(again['status'], 'replayed')
        self.assertEqual(first['decision'], again['decision'])
        self.assertEqual(self.db.execute(
            'SELECT COUNT(*) FROM cabinet_permits WHERE cabinet=? AND at=10',
            ('cabinet-A',)).fetchone()[0], 1)

    # 11. Two operators concurrently resubmit: one unique explainable decision.
    def test_concurrent_resolves_to_one_unique_decision(self):
        self.page(9, 100, 50, 50, ret_f=100, temps=(24, 25, 27))
        self.page(10, 100, 50, 50, ret_f=100, temps=(24, 25, 27))
        errors = []

        def worker(kind):
            conn = sqlite3.connect(self.path, timeout=10)
            try:
                if kind == 'command':
                    send_command(conn, 'cmd-x', 'cabinet-A', 'valve_close', 11)
                    send_command(conn, 'cmd-x', 'cabinet-A', 'valve_close', 11)
                else:
                    permit(conn, 'cabinet-A', 10)
                    permit(conn, 'cabinet-A', 10)
            except Exception as exc:  # pragma: no cover - failure path
                errors.append(exc)
            finally:
                conn.close()

        threads = [threading.Thread(target=worker, args=(k,))
                   for k in ('command', 'permit', 'permit', 'command')]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(self.db.execute(
            'SELECT COUNT(*) FROM commands WHERE command_id=?', ('cmd-x',)).fetchone()[0], 1)
        self.assertEqual(self.db.execute(
            'SELECT COUNT(*) FROM cabinet_permits WHERE cabinet=? AND at=10',
            ('cabinet-A',)).fetchone()[0], 1)
        row = self.db.execute(
            'SELECT decision,reason FROM cabinet_permits WHERE cabinet=? AND at=10',
            ('cabinet-A',)).fetchone()
        self.assertEqual(row[0], 'permit')
        self.assertEqual(row[1], 'branch_proof_ok')

    # 12. Every evidence class survives a restart and stays traceable.
    def test_full_audit_trail_survives_restart(self):
        self.page(9, 100, 70, 30, ret_f=100)
        import_calibration(self.db, 'cal1', ['main', 'A', 'B'], -5, 10)
        send_command(self.db, 'cmd-z', 'cabinet-B', 'valve_close', 10)
        apply_command(self.db, 'cmd-z', 11)
        # Materialise the correction evidence before the connection is closed.
        corrected_reading(self.db, 'B', 9, at=11)
        permit(self.db, 'cabinet-B', 10, plan='isolate')
        record_shutdown_minutes(self.db, 'cabinet-B', 10, 'isolation')
        before = {
            'pages': self.db.execute('SELECT id,digest FROM cooling_pages').fetchall(),
            'corrections': self.db.execute(
                'SELECT meter,tick,cal_id,raw_flow,corrected_flow FROM cooling_corrections ORDER BY meter').fetchall(),
            'commands': self.db.execute('SELECT command_id,cabinet,kind FROM commands').fetchall(),
            'receipts': self.db.execute('SELECT command_id,applied_at FROM command_receipts').fetchall(),
            'permits': self.db.execute('SELECT cabinet,at,decision,reason FROM cabinet_permits').fetchall(),
            'shutdown': self.db.execute('SELECT cabinet,tick,reason FROM shutdown_minutes').fetchall(),
        }
        db = self.reopen()
        after = {
            'pages': db.execute('SELECT id,digest FROM cooling_pages').fetchall(),
            'corrections': db.execute(
                'SELECT meter,tick,cal_id,raw_flow,corrected_flow FROM cooling_corrections ORDER BY meter').fetchall(),
            'commands': db.execute('SELECT command_id,cabinet,kind FROM commands').fetchall(),
            'receipts': db.execute('SELECT command_id,applied_at FROM command_receipts').fetchall(),
            'permits': db.execute('SELECT cabinet,at,decision,reason FROM cabinet_permits').fetchall(),
            'shutdown': db.execute('SELECT cabinet,tick,reason FROM shutdown_minutes').fetchall(),
        }
        self.assertEqual(before, after)
        # Replayed inputs after restart stay idempotent and the decision is unchanged.
        rows = [flow('main', 'L1', 9, 100, 24), flow('A', 'A', 9, 70, 25),
                flow('B', 'B', 9, 30, 29), flow('RET', 'R1', 9, 100, 24)]
        self.assertEqual(import_page(db, 'page9', rows, 10)['status'], 'replayed')
        self.assertEqual(permit(db, 'cabinet-B', 10, plan='isolate')['status'], 'replayed')
        # Raw page, calibration, correction and ticket all line up by meter+tick.
        correction = db.execute(
            'SELECT raw_flow,corrected_flow,cal_id FROM cooling_corrections WHERE meter=? AND tick=9',
            ('B',)).fetchone()
        self.assertEqual(correction, (30, 25, 'cal1'))


if __name__ == '__main__':
    unittest.main()
