"""Fast deterministic checks for stage 6.2 failure controller.

The 15-process acceptance test is deliberately a separate explicit command,
not repeated each time the whole unit test suite runs.
"""
from __future__ import annotations

import unittest
from types import SimpleNamespace
from stage6_failure_lab import (validate_failure, initial_seed_index,
                                choose_reader, choose_unknown_target)


class FakeProcess:
    def __init__(self, alive=True):
        self.alive=alive
    def poll(self):
        return None if self.alive else 9

class FakePeer:
    def __init__(self, idx, *, alive=True, known=()):
        self.p=FakeProcess(alive)
        self.ready={'name':f'N{idx:02d}', 'node_id':f'id{idx}'}
        self.known=list(known)
    def call(self, cmd, **kwargs):
        assert cmd=='status'
        return {'known_node_ids':self.known}

class Stage6FailureTests(unittest.TestCase):
    def test_seed_roles(self):
        self.assertEqual(initial_seed_index('star'),0)
        self.assertEqual(initial_seed_index('ring'),1)
    def test_unknown_scheme_rejected(self):
        with self.assertRaises(ValueError):
            initial_seed_index('tree')
    def test_failure_validation(self):
        validate_failure(15,'ring','seed',1.5)
        validate_failure(12,'star','keeper',1.5)
        with self.assertRaises(ValueError):
            validate_failure(15,'star','relay',1.5)
    def test_invalid_scale_rejected(self):
        with self.assertRaises(ValueError):
            validate_failure(5,'ring','keeper',1.5)
    def test_reader_is_not_replica_or_failed(self):
        peers=[FakePeer(i) for i in range(5)]
        chosen=choose_reader(peers,{'id0','id1','id2'}, {3},random_seed=3)
        self.assertEqual(chosen,4)
    def test_reader_without_candidate_rejected(self):
        peers=[FakePeer(i) for i in range(4)]
        with self.assertRaises(RuntimeError):
            choose_reader(peers, {'id0','id1','id2'}, {3}, random_seed=3)
    def test_unknown_target_excludes_dead_and_known(self):
        peers=[FakePeer(i, known={'id2'}) for i in range(5)]
        peers[3].p.alive=False
        self.assertEqual(choose_unknown_target(peers,reader=0,down=1),4)
    def test_no_unknown_target_fails_explicitly(self):
        peers=[FakePeer(i,known={'id1','id2'}) for i in range(3)]
        with self.assertRaises(RuntimeError):
            choose_unknown_target(peers,reader=0,down=2)

if __name__=='__main__':
    unittest.main()
