"""Capture ONLY this test's own IPv4 loopback connection using TShark."""
import argparse
import concurrent.futures
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile
import time
from scripts.tls_nodes import provision, SECRET_MARKER
from tls_channel import server_tls_context, client_tls_context
from tls_demo_service import one_server_connection, one_client_connection


def tshark_path():
    exe=shutil.which('tshark')
    if exe:
        return exe
    path=Path(os.environ.get('ProgramFiles','C:/Program Files'))/'Wireshark'/'tshark.exe'
    if path.is_file():
        return str(path)
    raise SystemExit('Не найден tshark.exe. Проверьте компоненты TShark и Npcap в Wireshark.')


def inspect(exe, path, port):
    def frames(filt):
        cmd=[exe,'-n','-r',str(path),'-d',f'tcp.port=={port},tls','-Y',filt,'-T','fields','-e','frame.number']
        return subprocess.check_output(cmd,text=True,timeout=20).splitlines()
    total=frames('frame')
    if not total or len(total)!=len(frames(f'ip.addr==127.0.0.1 && tcp.port=={port}')):
        raise RuntimeError('Захват пуст или содержит посторонний трафик')
    checks={'client_hello':bool(frames('tls.handshake.type==1')),
            'server_hello':bool(frames('tls.handshake.type==2')),
            'encrypted_records':bool(frames('tls.record.content_type==23 || tls.record.opaque_type==23')),
            'no_marker':SECRET_MARKER.encode() not in path.read_bytes()}
    if not all(checks.values()):
        raise RuntimeError(str(checks))
    return dict(port=port,packets=len(total),checks=checks)


def exchange(listener, info):
    aid, ca=info['A']
    bid, cb=info['B']
    def serve():
        raw,_=listener.accept()
        return one_server_connection(raw,server_tls_context(ca),bid.node_id)
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        server=pool.submit(serve)
        client=one_client_connection('127.0.0.1',listener.getsockname()[1],client_tls_context(cb),
                                     aid.node_id,SECRET_MARKER,aid.public_key_bytes)
        reply=server.result(timeout=10)
        if client.version!='TLSv1.3' or reply.version!='TLSv1.3':
            raise RuntimeError('TLS 1.3 required')
        return client.version


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--exchange-only',action='store_true',help='Проверить обмен без создания pcap')
    args=ap.parse_args()
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as listener:
        info=provision(Path(tmp))
        listener.bind(('127.0.0.1',0))
        listener.listen(1)
        listener.settimeout(10)
        if args.exchange_only:
            print(exchange(listener,info),'PING/PONG OK. Capture disabled.')
            return
        exe=tshark_path()
        listing=subprocess.check_output([exe,'-D'],timeout=15).decode(errors='replace')
        interfaces=[m.group(1) for line in listing.splitlines()
                    if (m:=re.match(r'^(\d+)\.\s+(?:\S*NPF_Loopback|lo|lo0)(?:\s|$)',line,re.I))]
        if len(interfaces)!=1:
            raise SystemExit('Не удалось однозначно выбрать loopback. Используйте ручной способ из USERGUIDE.md.')
        folder=Path('results')/datetime.now(timezone.utc).strftime('tls_%Y%m%d_%H%M%S_%f')
        folder.mkdir(parents=True)
        port=listener.getsockname()[1]
        path=folder/'tls.pcap'
        cmd=[exe,'-n','-i',interfaces[0],'-f',f'tcp and src host 127.0.0.1 and dst host 127.0.0.1 and port {port}',
             '-a','duration:8','-F','pcap','-w',str(path)]
        with (folder/'capture.log').open('wb') as log:
            cap=subprocess.Popen(cmd,stdout=log,stderr=subprocess.STDOUT)
            try:
                time.sleep(2)
                if cap.poll() is not None:
                    raise RuntimeError(f'Проверьте {folder}/capture.log')
                version=exchange(listener,info)
                if cap.wait(timeout=18):
                    raise RuntimeError(f'Ошибка захвата. Проверьте {folder}/capture.log')
            finally:
                if cap.poll() is None:
                    cap.terminate()
                    cap.wait(timeout=10)
        summary=inspect(exe,path,port)
        summary.update(tls=version,exchange='PING/PONG')
        (folder/'checks.json').write_text(json.dumps(summary,indent=2),encoding='utf8')
        print('PASS',path,summary)

if __name__=='__main__':
    main()
