"""Формат кадров учебного P2P-протокола (этап 1)."""
import json
import struct
import uuid

HEADER = struct.Struct('!BBH16sI')  # 1+1+2+16+4 = 24 байта
PING = 1
PONG = 2
FIND_NODE_REQUEST = 3
FIND_NODE_RESPONSE = 4
STORE_REQUEST = 5
STORE_RESPONSE = 6
FIND_VALUE_REQUEST = 7
FIND_VALUE_RESPONSE = 8
TUNNEL_CREATE = 9
TUNNEL_CREATED = 10
TUNNEL_DESTROY = 11
TUNNEL_DESTROYED = 12
TUNNEL_RELAY = 13
TUNNEL_RELAYED = 14
TUNNEL_BUILD = TUNNEL_CREATE
TUNNEL_BUILD_OK = TUNNEL_CREATED
TUNNEL_CLOSE = TUNNEL_DESTROY
TUNNEL_DATA = TUNNEL_RELAY
TUNNEL_ACK = TUNNEL_RELAYED
TUNNEL_BUILD_FAIL = 15
APP_MESSAGE = 16
APP_ACK = 17
FLAG_RESPONSE = 1
FLAG_ERROR = 2
FLAG_FRAGMENT = 4
ERROR = 255
RESPONSES = {PONG, FIND_NODE_RESPONSE, STORE_RESPONSE, FIND_VALUE_RESPONSE,
             TUNNEL_CREATED, TUNNEL_DESTROYED, TUNNEL_RELAYED, APP_ACK}
def frame_flags(kind):
    if kind in (ERROR, TUNNEL_BUILD_FAIL):
        return FLAG_RESPONSE | FLAG_ERROR
    return FLAG_RESPONSE if kind in RESPONSES else 0

KNOWN_TYPES = {PING, PONG, FIND_NODE_REQUEST, FIND_NODE_RESPONSE,
               STORE_REQUEST, STORE_RESPONSE, FIND_VALUE_REQUEST, FIND_VALUE_RESPONSE,
               TUNNEL_CREATE, TUNNEL_CREATED, TUNNEL_DESTROY, TUNNEL_DESTROYED,
               TUNNEL_RELAY, TUNNEL_RELAYED, TUNNEL_BUILD_FAIL, APP_MESSAGE, APP_ACK, ERROR}


def make_frame(message_type, payload, *, request_id=None, version=1, max_payload=65536):
    """Преобразовать словарь payload в кадр: заголовок + JSON-байты."""
    if message_type not in KNOWN_TYPES:
        raise ValueError('Неизвестный тип сообщения')
    if request_id is None:
        request_id = uuid.uuid4().bytes
    if not isinstance(request_id, bytes) or len(request_id) != 16:
        raise ValueError('request_id должен содержать 16 байт')
    data = json.dumps(payload, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    if len(data) > min(max_payload, 65536):
        raise ValueError('Превышена максимальная длина payload')
    header = HEADER.pack(version, message_type, frame_flags(message_type), request_id, len(data))
    return header + data


def recv_exact(sock, count, *, allow_eof=False):
    """Прочитать ровно count байт: один recv() НЕ гарантирует весь кадр."""
    chunks = []
    remaining = count
    while remaining:
        part = sock.recv(remaining)
        if not part and allow_eof and remaining == count:
            return None
        if not part:
            raise ConnectionError('Соединение закрыто до окончания кадра')
        chunks.append(part)
        remaining -= len(part)
    return b''.join(chunks)


def read_frame(sock, *, version=1, max_payload=65536, allow_eof=False):
    """Прочитать и проверить один кадр из TCP-потока."""
    header = recv_exact(sock, HEADER.size, allow_eof=allow_eof)
    if header is None:
        return None
    received_version, message_type, flags, request_id, length = HEADER.unpack(header)
    if received_version != version:
        raise ValueError('Неподдерживаемая версия протокола')
    if message_type not in KNOWN_TYPES:
        raise ValueError('Неизвестный тип кадра')
    if flags != frame_flags(message_type):
        raise ValueError('Неподдерживаемые флаги кадра')
    if length > min(max_payload, 65536):  # проверяем ДО чтения payload
        raise ValueError('payload_length превышает установленный лимит')
    raw = recv_exact(sock, length)
    try:
        payload = json.loads(raw.decode('utf-8'))
    except (ValueError, UnicodeError) as exc:
        raise ValueError('Некорректный JSON payload') from exc
    if not isinstance(payload, dict):
        raise ValueError('payload должен быть JSON-объектом')
    return {'type': message_type, 'request_id': request_id, 'payload': payload}
