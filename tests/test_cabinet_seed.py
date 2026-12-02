import sqlite3
import unittest

from cloudctl.cooling_capture import import_page, import_topology
from cloudctl.cabinet_gate import permit, register_cabinet


class CabinetSeedTests(unittest.TestCase):
    def test_branch_evidence_gates_cabinet_permit(self):
        db = sqlite3.connect(':memory:')
        rows = [
            {'meter': 'main', 'loop': 'L1', 'tick': 9, 'flow_lpm': 100, 'temp_c': 24},
            {'meter': 'A', 'loop': 'A', 'tick': 9, 'flow_lpm': 70, 'temp_c': 25},
            {'meter': 'B', 'loop': 'B', 'tick': 9, 'flow_lpm': 30, 'temp_c': 29},
        ]
        import_page(db, 'page9', rows, 10)
        import_topology(db, 'topo1', [
            {'meter': 'main', 'role': 'main', 'loop': 'L1'},
            {'meter': 'A', 'role': 'branch', 'loop': 'A'},
            {'meter': 'B', 'role': 'branch', 'loop': 'B'},
        ], [{'parent': 'main', 'child': 'A'}, {'parent': 'main', 'child': 'B'}], 10)
        register_cabinet(db, 'cabinet-B', 'B', 'L1', 'topo1')
        # B's branch only carries 30 L/min: the shared header ticket can no
        # longer make cabinet B safe.
        self.assertEqual(permit(db, 'cabinet-B', 10)['decision'], 'hold')
        self.assertEqual(db.execute('SELECT decision FROM cabinet_permits WHERE cabinet=? AND at=10',
                                    ('cabinet-B',)).fetchone()[0], 'hold')
