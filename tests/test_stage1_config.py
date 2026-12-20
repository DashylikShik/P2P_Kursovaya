import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from protocol import *
from node import load_config

class StageOne(unittest.TestCase):
    def test_config_ports(self):
        a,b=[load_config(f'configs/node_{s}.json') for s in 'ab']
        self.assertEqual((a['host'],a['port']),(b['peer_host'],b['peer_port']))
        self.assertEqual((b['host'],b['port']),(a['peer_host'],a['peer_port']))

    def test_rejects_invalid_configs(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'bad.json'
            for name,v in [('port',False),('host',''),('socket_timeout',-1),('max_frame_payload',65537)]:
                p.write_text(json.dumps(dict(load_config('configs/node_a.json'),**{name:v})))
                with self.assertRaises(ValueError):
                    load_config(p)

    def test_timeout(self):
        sock=Mock()
        sock.recv.side_effect=TimeoutError()
        with self.assertRaises(TimeoutError):
            read_frame(sock)

    def test_flags(self):
        for kind,bits in [(PING,0),(PONG,1),(ERROR,3)]:
            self.assertEqual(HEADER.unpack(make_frame(kind,{})[:24])[2],bits)
        sock=Mock()
        sock.recv.return_value=HEADER.pack(1,PING,4,bytes(16),2)
        with self.assertRaises(ValueError):
            read_frame(sock)

    def test_clean_eof_distinct_from_truncation(self):
        sock=Mock()
        sock.recv.side_effect=[b'',b'x',b'']
        self.assertIsNone(read_frame(sock,allow_eof=True))
        with self.assertRaises(ConnectionError):
            read_frame(sock,allow_eof=True)
