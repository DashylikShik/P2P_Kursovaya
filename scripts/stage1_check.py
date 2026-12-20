"""Exercise the interactive node over one real TCP stream from another process."""
import argparse
import json
import os
import socket
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from node import load_config
from protocol import HEADER, PING, make_frame, read_frame
from transport import check_pong, options


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--config',default='configs/node_b.json')
    args=ap.parse_args()
    cfg=load_config(args.config)
    out=Path('results')/datetime.now(timezone.utc).strftime('stage1_%Y%m%d_%H%M%S_%f')
    out.mkdir(parents=True)
    print(out)
    report=dict(config=cfg,client_pid=os.getpid(),frames=[],success=False)
    with (out/'server.log').open('w',encoding='utf8') as log:
        proc=subprocess.Popen([sys.executable,'-u','node.py','--config',args.config],
            stdin=subprocess.PIPE,stdout=log,stderr=subprocess.STDOUT,env=dict(os.environ,PYTHONUTF8='1'))
        report['server_pid']=proc.pid
        try:
            end=time.monotonic()+cfg['socket_timeout']
            while 'Слушаю' not in (out/'server.log').read_text(encoding='utf8',errors='replace'):
                if proc.poll() is not None or time.monotonic()>=end:
                    raise RuntimeError('Проверьте server.log и занятость порта')
                time.sleep(.02)
            addr=(cfg['host'],cfg['port'])
            with socket.create_connection(addr,timeout=cfg['socket_timeout']) as sock:
                for i in range(0,100,4):
                    batch=[]
                    for j in range(i,i+4):
                        rid=uuid.uuid4().bytes
                        data=make_frame(PING,{'i':j,'text':'я'*(j+1)},request_id=rid,**options(cfg))
                        batch.append((rid,data))
                    first=batch[0][1]
                    sock.sendall(first[:3])
                    sock.sendall(first[3:HEADER.size+2])
                    sock.sendall(first[HEADER.size+2:]+b''.join(data for _,data in batch[1:]))
                    for rid,data in batch:
                        reply=read_frame(sock,**options(cfg))
                        check_pong(reply,rid)
                        if reply['payload']['from']!=cfg['node_name']:
                            raise ValueError('Wrong peer')
                        report['frames'].append(dict(id=rid.hex(),bytes=len(data),pong=reply['request_id'].hex()))
            with socket.create_connection(addr,timeout=cfg['socket_timeout']) as sock:
                sock.sendall(HEADER.pack(1,PING,0,uuid.uuid4().bytes,65537))
                sock.settimeout(min(2,cfg['socket_timeout']/2))
                try:
                    if sock.recv(1):
                        raise ValueError('Oversized frame accepted')
                except ConnectionResetError:
                    pass
            report['oversize_rejected']='payload_length' in (out/'server.log').read_text(encoding='utf8')
            report['success']=len(report['frames'])==100 and report['oversize_rejected']
        finally:
            try:
                proc.communicate(b'exit\n',timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            report['returncode']=proc.returncode
            report['success']=report['success'] and proc.returncode==0
            (out/'report.json').write_text(json.dumps(report,indent=2),encoding='utf8')
    if not report['success']:
        raise SystemExit(1)
    print('PASS: 100/100 PONG, 65537 rejected')

if __name__=='__main__':
    main()
