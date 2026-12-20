from unittest import TestCase
from unittest.mock import Mock, patch
from lab_address import lab_host
from tunnel_network import TunnelNode
from transport import send_ping

class ReviewTests(TestCase):
    def test_private_lan(self):
        self.assertTrue(lab_host('192.168.1.5'))
        self.assertFalse(lab_host('0.0.0.0'))
        self.assertFalse(lab_host('not-ip'))

    def test_explicit_destination(self):
        cfg=dict(host='192.168.1.3',node_name='A',protocol_version=1,
                 socket_timeout=5,max_frame_payload=65536)
        with patch('transport.socket.create_connection',side_effect=OSError) as connect:
            with self.assertRaises(OSError):
                send_ping(cfg,5002,'192.168.1.4')
            connect.assert_called_once_with(('192.168.1.4',5002),timeout=5)

    def test_absent_destination_blocks_create(self):
        node=Mock()
        node.get_record.side_effect=LookupError()
        node.resolve_destination=lambda key: TunnelNode.resolve_destination(node,key)
        with self.assertRaises(LookupError):
            TunnelNode.create_tunnel_to(node,b'x'*32,[])
        node.create_tunnel.assert_not_called()
