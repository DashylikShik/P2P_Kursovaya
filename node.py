"""Точка входа: отдельный процесс = отдельный узел."""
import argparse
import json
import threading
import queue
import math
from pathlib import Path
from transport import listen, send_ping


def load_config(path):
    cfg = Path(path)
    if not cfg.is_absolute() and not cfg.exists():
        cfg = Path(__file__).resolve().parent / cfg
    config = json.loads(cfg.read_text(encoding='utf-8-sig'))
    if not isinstance(config, dict):
        raise ValueError('Ожидается объект JSON')
    for field in ('host', 'peer_host', 'node_name'):
        if not isinstance(config.get(field), str) or not config[field].strip():
            raise ValueError(field)
    for field in ('port', 'peer_port', 'max_frame_payload', 'protocol_version'):
        v = config.get(field)
        if type(v) is not int or not 1 <= v <= 65535 + (field == 'max_frame_payload'):
            raise ValueError(field)
    if config['protocol_version'] != 1:
        raise ValueError('protocol_version')
    for field in ('socket_timeout', 'accept_timeout'):
        v = config.get(field)
        if type(v) not in (int, float) or not math.isfinite(v) or v <= 0:
            raise ValueError(field)
    return config


def main():
    parser = argparse.ArgumentParser(description='Учебный P2P-узел, этап 1')
    parser.add_argument('--config', required=True, help='Путь к JSON-конфигурации узла')
    args = parser.parse_args()
    try:
        config = load_config(args.config)
    except (OSError, ValueError) as exc:
        parser.error(f'Проверьте файл {args.config} и параметры: {exc}')

    stop = threading.Event()
    ready = queue.Queue()
    def serve():
        try:
            listen(config, stop, ready)
        except OSError as exc:
            ready.put(exc)
    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    status = ready.get(timeout=config['socket_timeout'])
    if isinstance(status, OSError):
        parser.error(f'Не удалось открыть порт: {status}')
    print("Команды: ping, ping ПОРТ, ping АДРЕС ПОРТ, exit")
    try:
        while True:
            command = input(f"[{config['node_name']}] > ").strip().lower()
            if command == 'exit':
                break
            if command == 'ping':
                command = f"ping {config['peer_port']}"
            if command.startswith('ping '):
                try:
                    args_ping = command.split()[1:]
                    if len(args_ping) not in (1, 2):
                        raise ValueError('ping [АДРЕС] ПОРТ')
                    send_ping(config, int(args_ping[-1]), args_ping[0] if len(args_ping)==2 else None)
                except (ValueError, OSError, KeyError, IndexError) as exc:
                    print('Ошибка отправки:', exc)
            elif command:
                print('Неизвестная команда. Используй: ping [АДРЕС] ПОРТ или exit')
    except (KeyboardInterrupt, EOFError):
        pass
    finally:
        stop.set()
        thread.join(timeout=1)
        print(f"Узел {config['node_name']} остановлен")


if __name__ == '__main__':
    main()
