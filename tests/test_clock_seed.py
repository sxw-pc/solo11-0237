import sqlite3
import unittest

from cloudctl.time_capture import import_page
from cloudctl.maintenance_window import open_window


class ClockSeedTests(unittest.TestCase):
    def test_fast_source_cannot_open_frozen_window(self):
        db = sqlite3.connect(':memory:')
        db.row_factory = sqlite3.Row
        self.assertEqual(open_window(db, 'site1', 'nA', 60, 56)['decision'], 'hold')
        import_page(db, 'clock56', [
            {'site': 'site1', 'source': 'ntp-a', 'sampled_tick': 56, 'reported_minute': 61},
            {'site': 'site1', 'source': 'ntp-b', 'sampled_tick': 56, 'reported_minute': 56},
        ], 56)
        # A bare fast reading has no signature, trusted ancestry or error
        # bound: it is retained as evidence but can never release the freeze.
        decision = open_window(db, 'site1', 'nA', 60, 56)
        self.assertEqual(decision['decision'], 'hold')
        self.assertEqual(decision['reason'], 'no_trusted_timing_chain')
        row = db.execute('SELECT source,reported_minute FROM clock_rows ORDER BY line_no').fetchall()
        self.assertEqual([tuple(x) for x in row], [('ntp-a', 61), ('ntp-b', 56)])
