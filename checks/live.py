"""Fresh independent processes. Controller uses explicit commands over private pipes."""
import argparse
import csv
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import queue
import re
import subprocess
import sys
import tempfile
import threading
import time
from uuid import uuid4

from stage6_process_lab import ManagedPeer, bootstrap_pairs, make_peer_configs
from checks.capture_tls import tshark_path

ROOT=Path(__file__).resolve().parents[1]
HELP="""Команды стенда. Имена N00…N14 или полные NodeID. Числа задаются отдельно.
  nodes | table | find auto | find N08 | find missing
  store target или store N03 [TTL] [R] | get [ключ] | lose [число] | stop N08
  open [N01 N02] | send фраза | capture фраза | replay | fail 1 новая фраза
  tune ALPHA TIMEOUT | add | raw | close | help | exit
  Показ по шагам: table, find auto, store target, lose, open, send Привет, replay,
  fail 1 Снова на связи. Введите каждую команду отдельно."""


class Peer(ManagedPeer):
    def __init__(self,info,folder):
        name=info['name']
        self.events=(folder/(name+'_events.jsonl')).open('a',encoding='utf8')
        self.stderr_file=(folder/(name+'_stderr.log')).open('a',encoding='utf8')
        self.p=subprocess.Popen([sys.executable,'-u','-m','checks.live_worker','--config',str(info['config_path'])],
             cwd=ROOT,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=self.stderr_file,
             encoding='utf8',env=dict(os.environ,PYTHONUTF8='1'),bufsize=1)
        self.queue=queue.Queue()
        self._lock=threading.Lock()
        self._reader=threading.Thread(target=self._read,daemon=True)
        self._reader.start()
        try:
            self.ready=self.queue.get(timeout=15)
            if self.ready.get('node_id')!=info['node_id']:
                raise RuntimeError('Unexpected identity')
            self._record('ready',{},self.ready)
        except BaseException:
            self.kill()
            raise


def need(ok,message):
    if not ok:
        raise ValueError(message)


class Lab:
    def __init__(self,args,private):
        self.args=args
        self.folder=ROOT/'results'/('live_'+uuid4().hex[:8])
        self.folder.mkdir(parents=True)
        self.private=private
        self.log=self.folder/'measurements.csv'
        with self.log.open('w',encoding='utf-8-sig',newline='') as f:
            csv.writer(f).writerow(['tunnel_id','message_id','route','ack_verified','recovery_count','worker_ms'])
        self.peers={}
        self.ids={}
        self.route=[]
        self.holders=[]
        self.seq=0
        self.key=None
        self.alpha=3
        self.timeout=args.timeout

    def start(self):
        started=time.monotonic()
        print('Запуск. Журналы:',self.folder,flush=True)
        self.configs=make_peer_configs(self.private,16,self.timeout)
        for i in range(15):
            self.spawn(i)
        for i,j in bootstrap_pairs(15,self.args.scheme):
            self.join(f'N{i:02}',f'N{j:02}')
        for i,p in enumerate(self.peers.values()):
            p.call('lookup_node',target=self.peers[f'N{(i+7)%15:02}'].ready['node_id'])
        print('READY 15 |',self.args.scheme,'| mTLS 1.3 | k =',self.args.k,'| ALPHA = 3 |',
              round(time.monotonic()-started,2),'s')
        print('N00',self.peers['N00'].ready['node_id'])
        print(HELP)

    def spawn(self,i):
        info=self.configs[i]
        path=info['config_path']
        cfg=json.loads(path.read_bytes())
        cfg.update(host=self.args.host,k=self.args.k)
        path.write_text(json.dumps(cfg),encoding='utf8')
        p=Peer(info,self.folder)
        self.peers[info['name']]=p
        self.ids[info['node_id']]=info['name']

    def join(self,name,seed):
        s=self.peers[seed].ready
        self.peers[name].call('join',seeds=[{k:s[k] for k in ('host','port','public_key','node_id')}])

    def active(self):
        return [k for k,p in self.peers.items() if p.p.poll() is None]

    def name(self,x):
        key=self.ids.get(x.lower(),x.upper())
        need(key in self.peers,'Неизвестный участник')
        return key

    def stop(self,name):
        need(name in self.active() and name!='N00','Нужен работающий узел кроме N00')
        p=self.peers[name]
        p.close()
        need(p.p.poll() is not None,'Процесс не завершён')
        print('STOP',name,'PID',p.p.pid)

    def get(self,key):
        need(key and re.fullmatch('[0-9a-fA-F]{64}',key),'Нужен ключ из STORE')
        reader=next((x for x in self.active() if x not in self.holders),None)
        need(reader,'Нет доступного читателя')
        r=self.peers[reader].call('lookup_value',key=key)
        print('FIND_VALUE',reader,'found =',r['found'],'RPC =',r['rpc_count'],'version =',r.get('record_sequence'))
        return r['found']

    def send(self,message):
        need(self.route and message,'Сначала open, затем send и текст')
        need(len(message.encode())<=2048,'Текст больше лимита приложения 2048 байт')
        start=time.monotonic()
        r=self.peers['N00'].call('tunnel_send',message=message,wait=90)
        self.route=[self.ids[x] for x in r['route']]
        self.tid=r['tunnel_id']
        hashes=self.received()
        need(r['ack_verified'] and r['delivered'] and hashes and hashes[-1]==hashlib.sha256(message.encode()).hexdigest(),'Нет подтверждения доставки')
        for x in self.route[1:-1]:
            need(self.peers[x].call('tunnel_messages',tunnel_id=self.tid)['count']==0,'Relay received application data')
        event=json.loads((self.folder/'N00_events.jsonl').read_text(encoding='utf8').splitlines()[-1])
        need(event['operation']=='tunnel_send' and event['response']['result']['message_id']==r['message_id'],'Неверная строка журнала')
        with self.log.open('a',encoding='utf8',newline='') as f:
            csv.writer(f).writerow([self.tid,r['message_id'],'-'.join(self.route),r['ack_verified'],r['recovery_count'],event['response']['elapsed_ms']])
        print('ACTIVE',' → '.join(self.route),'tunnel_id =',self.tid)
        print('message_id =',r['message_id'],'ACK = True | SHA256 совпал | сообщений у адресата:',len(hashes))
        if r['discovery_reports']:
            print('DHT recovery RPC =',r['discovery_reports'][-1]['find_node_rpc'])
        print('Контроль с проверкой журналов, мс:',round(1000*(time.monotonic()-start),2))

    def received(self):
        return self.peers[self.route[-1]].call('tunnel_messages',tunnel_id=self.tid)['sha256']

    def capture(self,text):
        need(self.route and len(text.encode())>=8,'Нужен открытый туннель и маркер от 8 байт')
        exe=tshark_path()
        listing=subprocess.check_output([exe,'-D'],timeout=10).decode(errors='replace')
        ifaces=[m[1] for l in listing.splitlines() if (m:=re.match(r'^(\d+)\.\s+(?:\S*NPF_Loopback|lo|lo0)(?:\s|$)',l,re.I))]
        need(len(ifaces)==1,'Проверьте Npcap loopback')
        port=self.peers[self.route[1]].ready['port']
        host=self.args.host
        path=self.folder/(uuid4().hex[:8]+'.pcap')
        cmd=[exe,'-n','-i',ifaces[0],'-f',f'tcp and src host {host} and dst host {host} and port {port}',
             '-a','duration:8','-F','pcap','-w',str(path)]
        with subprocess.Popen(cmd) as cap:
            try:
                time.sleep(2)
                need(cap.poll() is None,'Захват не начался')
                self.send(text)
                need(cap.wait(timeout=15)==0,'Ошибка TShark')
            finally:
                if cap.poll() is None:
                    cap.terminate()
        frames=subprocess.check_output([exe,'-n','-r',str(path),'-d',f'tcp.port=={port},tls','-Y',
              'tls.record.content_type==23 || tls.record.opaque_type==23','-T','fields','-e','frame.number'],timeout=15)
        print('PCAP',path,'tcp.port ==',port)
        need(frames.strip() and text.encode() not in path.read_bytes(),'Нет TLS-записей или маркер виден')
        print('TLS frames =',len(frames.splitlines()),'| marker_found = False')

    def command(self,line):
        parts=line.strip().split()
        if not parts:
            return
        cmd,*a=parts
        src=self.peers['N00']
        if cmd=='raw':
            print(self.log)
            print(self.log.read_text(encoding='utf-8-sig'))
        elif cmd=='nodes':
            for n,p in self.peers.items():
                print(n,p.p.pid,self.args.host,p.ready['port'],p.ready['node_id'],'UP' if n in self.active() else 'DOWN')
        elif cmd=='table':
            s=src.call('status')
            print('N00 contacts =',s['contact_count'],'buckets =',s['buckets'])
            print('Нет в таблице:',[n for n in self.active()[1:] if self.peers[n].ready['node_id'] not in s['known_node_ids']])
        elif cmd=='find':
            s=src.call('status')['known_node_ids']
            x=a[0]
            if x=='auto':
                x=next((n for n in self.active()[1:] if self.peers[n].ready['node_id'] not in s),None)
                need(x,'Нет неизвестной цели, выберите имя')
            if x=='missing':
                x='00'*32
            target=x.lower() if re.fullmatch('[0-9a-fA-F]{64}',x) else self.peers[self.name(x)].ready['node_id']
            print('target',self.ids.get(target,'unknown'),target,'known_before =',target in s)
            result=src.call('lookup_node',target=target)
            self.target=self.ids.get(target) if result['found'] else None
            print(result)
            return result['found']
        elif cmd=='store':
            need(not self.route,'Закройте действующий туннель командой close')
            dest=getattr(self,'target',None) if a[0]=='target' else self.name(a[0])
            need(dest!='N00' and dest in self.active(),'Нужен работающий адресат кроме N00')
            ttl=int(a[1]) if len(a)>1 else 240
            copies=int(a[2]) if len(a)>2 else 3
            self.seq+=1
            r=self.peers[dest].call('store',seq=self.seq,ttl=ttl,copies=copies,wait=90)
            self.key=r['key']
            self.dest=dest
            self.holders=[self.ids[x['node_id']] for x in r['acknowledgements'] if x['ack']]
            print('STORE',dest,'key =',self.key,'TTL =',ttl,'version =',self.seq)
            print('holders =',self.holders,'ACK =',r['ack_count'],'/',copies,'success =',r['succeeded'])
            return r['succeeded'] and r['ack_count']==copies
        elif cmd=='get':
            self.get(a[0] if a else self.key)
        elif cmd=='lose':
            count=int(a[0]) if a else 1
            choices=[x for x in self.holders if x in self.active() and x not in ('N00',self.dest)]
            need(1<=count<=len(choices),'Недостаточно хранителей без отправителя и адресата. Используйте stop ИМЯ или выберите другую запись.')
            for x in choices[:count]:
                self.stop(x)
            return self.get(self.key)
        elif cmd=='stop':
            self.stop(self.name(a[0]))
        elif cmd=='open':
            need(self.key and not self.route,'Сначала store или close')
            relays=[self.name(x) for x in a] if a else [n for n in self.active()[1:] if n!=self.dest][:2]
            need(2<=len(relays)<=6 and all(n in self.active() for n in relays),'Нужно 2–6 доступных ретрансляторов')
            r=src.call('open',relays=[self.peers[n].ready for n in relays],target=self.peers[self.dest].ready['node_id'],wait=90)
            self.route=['N00',*relays,self.dest]
            self.tid=r['tid']
            print(r['state'],' → '.join(self.route),self.tid,'| порт первого посредника',self.peers[relays[0]].ready['port'])
        elif cmd in ('send','capture'):
            (self.send if cmd=='send' else self.capture)(line.split(maxsplit=1)[1])
        elif cmd=='replay':
            need(self.route,'Сначала open и send')
            relay=self.peers[self.route[1]]
            before=self.received()
            need(before,'Нужно отправить сообщение')
            rejected=relay.call('guard')['rejected']
            src.call('repeat')
            delta=relay.call('guard')['rejected']-rejected
            same=self.received()==before
            print('replay rejected +',delta,'delivery unchanged =',same)
            need(delta==1 and same,'Блокировка не подтверждена')
        elif cmd=='fail':
            index=int(a[0])
            need(1<=index<len(self.route)-1,'Неверный номер посредника')
            message=line.split(maxsplit=2)[2]
            need(len(message.encode())<=2048,'Слишком длинная фраза')
            old=self.tid
            print('Было ACTIVE:', ' → '.join(self.route))
            self.stop(self.route[index])
            self.send(message)
            need(self.tid!=old,'Маршрут не заменён')
            events=src.call('tunnel_status')['events']
            print('События:',[e['event'] for e in events][-7:])
            print('fresh tunnel = True')
        elif cmd=='tune':
            alpha,timeout=int(a[0]),float(a[1])
            need(1<=alpha<=8 and .1<=timeout<=10,'ALPHA 1–8, timeout 0.1–10')
            print('N00',src.call('tune',alpha=alpha,timeout=timeout))
        elif cmd=='add':
            need('N15' not in self.peers,'N15 уже добавлен')
            self.spawn(15)
            self.join('N15','N00')
            print(self.peers['N15'].call('status'))
        elif cmd=='close':
            print(src.call('tunnel_close'))
            self.route=[]
        else:
            print(HELP)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--scheme',choices=['star','ring'],default='ring')
    parser.add_argument('--host',default='127.0.0.1')
    parser.add_argument('--k',type=int,choices=range(1,9),default=3)
    parser.add_argument('--timeout',type=float,default=1.5)
    parser.add_argument('--auto',action='store_true')
    parser.add_argument('--phrase',default='Сеть передаёт сообщение')
    a=parser.parse_args()
    need(ipaddress.IPv4Address(a.host).is_loopback and .1<=a.timeout<=10,'Только loopback, timeout 0.1–10')
    with tempfile.TemporaryDirectory() as private:
        lab=Lab(a,Path(private))
        try:
            lab.start()
            if a.auto:
                for step in ['table','find auto','store target','lose','open','send '+a.phrase,'replay','fail 1 '+a.phrase+' 2','raw','close']:
                    print('P2P>',step,flush=True)
                    need(lab.command(step) is not False,'Проверка не пройдена: '+step)
                print('LIVE PASS')
                return
            while True:
                line=input('P2P> ').strip()
                if line=='exit':
                    break
                try:
                    lab.command(line)
                except (IndexError,ValueError,RuntimeError,OSError) as exc:
                    print('Не выполнено:',exc)
        except (EOFError,KeyboardInterrupt):
            if a.auto:
                raise
        finally:
            for p in lab.peers.values():
                p.close()


if __name__=='__main__':
    main()
