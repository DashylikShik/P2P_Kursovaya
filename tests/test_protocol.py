"""Автоматические тесты для этапа 1: python -m unittest discover -s tests -v."""
import json
import random
import struct
import unittest
import uuid

from protocol import (HEADER, PING, PONG, make_frame, read_frame)
from transport import check_pong


class ChunkedSocket:
    """Имитирует TCP, возвращая маленькие куски общего потока."""
    def __init__(self, data, sizes=(1, 3, 7, 2, 11)):
        self.data = data
        self.offset = 0
        self.sizes = sizes
        self.calls = 0

    def recv(self, count):
        if self.offset >= len(self.data):
            return b''
        limit = self.sizes[self.calls % len(self.sizes)]
        self.calls += 1
        n = min(count, limit, len(self.data) - self.offset)
        result = self.data[self.offset:self.offset+n]
        self.offset += n
        return result


class ProtocolTests(unittest.TestCase):
    def test_header_is_24_bytes(self):
        self.assertEqual(HEADER.size, 24)

    def test_100_frames_with_random_splits_and_coalescing(self):
        rng = random.Random(42)
        ids = [uuid.uuid4().bytes for _ in range(100)]
        frames = [make_frame(PING, {'i': i, 'text': 'х' * rng.randrange(0, 200)},
                             request_id=ids[i]) for i in range(100)]
        stream = ChunkedSocket(b''.join(frames), sizes=(1, 5, 2, 23, 101, 3, 1000))
        for i in range(100):
            result = read_frame(stream)
            self.assertEqual(result['payload']['i'], i)
            self.assertEqual(result['request_id'], ids[i])
        self.assertEqual(stream.offset, len(b''.join(frames)))

    def test_rejects_oversized_payload_before_reading_it(self):
        header = HEADER.pack(1, PING, 0, uuid.uuid4().bytes, 65537)
        with self.assertRaisesRegex(ValueError, 'payload_length'):
            read_frame(ChunkedSocket(header))

    def test_rejects_wrong_version(self):
        data = make_frame(PING, {}, version=2)
        with self.assertRaisesRegex(ValueError, 'верс'):
            read_frame(ChunkedSocket(data))

    def test_rejects_unknown_type(self):
        header = HEADER.pack(1, 88, 0, uuid.uuid4().bytes, 2)
        with self.assertRaisesRegex(ValueError, 'тип'):
            read_frame(ChunkedSocket(header + b'{}'))

    def test_rejects_partial_header(self):
        with self.assertRaises(ConnectionError):
            read_frame(ChunkedSocket(b'\x01\x01'))

    def test_rejects_partial_payload(self):
        data = make_frame(PING, {'data': '12345'})
        with self.assertRaises(ConnectionError):
            read_frame(ChunkedSocket(data[:-2]))

    def test_rejects_bad_json(self):
        data = HEADER.pack(1, PING, 0, uuid.uuid4().bytes, 4) + b'bad!'
        with self.assertRaisesRegex(ValueError, 'JSON'):
            read_frame(ChunkedSocket(data))

    def test_request_id_correspondence(self):
        request_id = uuid.uuid4().bytes
        self.assertIsNone(check_pong({'type': PONG, 'request_id': request_id}, request_id))
        with self.assertRaisesRegex(ValueError, 'не соответствует'):
            check_pong({'type': PONG, 'request_id': uuid.uuid4().bytes}, request_id)

    def test_rejects_oversized_outgoing_payload(self):
        with self.assertRaisesRegex(ValueError, 'длин'):
            make_frame(PING, {'text': 'x' * 66000})


if __name__ == '__main__':
    unittest.main()
