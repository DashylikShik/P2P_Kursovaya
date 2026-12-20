"""One CMD menu. Never report a failed child process as a passed step."""
import os
import subprocess
import sys
import json
import time
import tempfile
from pathlib import Path
from uuid import uuid4

ROOT=Path(__file__).resolve().parents[1]
GROUPS={
'1':('Кадры TCP','scripts.stage1_check|checks.limits --size 65536|checks.limits --size 65537'),
'2':('Идентичность и поиск','scripts.identity_demo --name A|scripts.identity_demo --name A|scripts.routing_demo|scripts.dht_demo|scripts.dht_maintenance_demo|scripts.bootstrap_compare --scheme both --runs 3|checks.candidate'),
'3':('Хранение и реплики','scripts.records_demo|scripts.network_records_demo|scripts.replication_demo|scripts.republish_demo'),
'4':('Защита TLS и повторы','scripts.tls_nodes demo|scripts.secure_dht_demo|scripts.replay_demo|checks.limits|checks.capture_tls --exchange-only'),
'5':('Маршрут и доставка','scripts.tunnel_model_demo|scripts.tunnel_network_demo|scripts.tunnel_relay_demo|scripts.tunnel_recovery_demo|scripts.tunnel_dht_recovery_demo'),
'6':('Свежие 8 запусков на 15 процессах','scripts.stage6_series_demo --schemes star ring --scenarios cold keeper seed relay --nodes 15 --runs 1'),
'7':('Журнал двух сохранённых серий','checks.stage78|checks.verify78'),
'8':('Таблицы и графики сохранённой серии','checks.stage78|checks.stats8|checks.plot78'),
'q':('Сквозной прогон без пауз','checks.live --auto'),
't':('Основные тесты и проверки стенда','unittest discover -s tests -p test_*.py -v|checks.live_regression'),
'v':('Сверка ручного опыта Windows и pcap','checks.verify_live'),
'f':('Свежие 40 запусков на 15 процессах','scripts.stage6_series_demo --schemes star ring --scenarios cold keeper seed relay --nodes 15 --runs 5'),
'c':('Отдельный захват PING/PONG через TShark','checks.capture_tls'),
'l':('Живой стенд для защиты','checks.live'),
'a':('Тесты и этапы 1–8 с 8 новыми запусками',''),
'b':('Тесты и этапы 1–8 с 40 новыми запусками',''),
}

for stage in '123456':
    GROUPS['t'+stage]=('Тесты этапа '+stage,'checks.stage_tests '+stage)

def run(choice):
    with tempfile.TemporaryDirectory() as private:
        return execute(choice,private)

def execute(choice,private):
    plan={'a':'t123456q78v','b':'t12345fq78v'}.get(choice,[choice])
    if choice=='l':
        return subprocess.call([sys.executable,'-m','checks.live'],cwd=ROOT)
    folder=ROOT/'results'/('demo_'+uuid4().hex[:8])
    folder.mkdir(parents=True)
    env=dict(os.environ,PYTHONUTF8='1',PYTHONUNBUFFERED='1',LOCALAPPDATA=private)
    report=[]
    print('Журнал:',folder,flush=True)
    for code in plan:
        title,commands=GROUPS[code]
        print('\n===',title,'===',flush=True)
        for cmd in commands.split('|'):
            if code in ('6','f'):
                cmd+=' --output '+folder.relative_to(ROOT).as_posix()
            start=time.monotonic()
            print('py -m',cmd,flush=True)
            log=folder/f'{len(report)+1:02}_{cmd.split()[0]}.txt'
            with log.open('w',encoding='utf8') as file:
                with subprocess.Popen([sys.executable,'-m',*cmd.split()],env=env,cwd=ROOT,
                       stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,encoding='utf8',errors='replace') as child:
                    for line in child.stdout:
                        file.write(line)
                        print(line,end='',flush=True)
                rc=child.returncode
            if cmd.startswith('unittest') and 'Ran 0 tests' in log.read_text(encoding='utf8'):
                rc=1
            report.append({'command':cmd,'exit_code':rc,'seconds':round(time.monotonic()-start,3),'log':log.name})
            (folder/'summary.json').write_text(json.dumps(report,indent=2),encoding='utf8')
            print('OK' if not rc else 'ОШИБКА',log.name,flush=True)
        if os.name=='nt' and choice==code and code in ('7','8') and not any(r['exit_code'] for r in report):
            os.startfile(ROOT/'analysis78'/('index.html' if code=='7' else 'statistics.html'))
    bad=[r['log'] for r in report if r['exit_code']]
    print('Команд:',len(report),'Ошибок:',len(bad),*bad,'\nЖурнал:',folder)
    return int(bool(bad))

def main():
    if len(sys.argv)>1:
        key=sys.argv[1].lower()
        if key not in GROUPS:
            raise SystemExit('Откройте меню без аргументов.')
        return run(key)
    while True:
        print('\nP2P   |   Запуск из CMD')
        for k in 'lqt12345678abfcv':
            print(' ',k.upper(),GROUPS[k][0])
        print('  T1 … T6 — тесты отдельного этапа. 7 и 8 включают свои проверки.')
        key=input('0 — выход. Выберите пункт: ').strip().lower()
        if key=='0':
            return 0
        if key in GROUPS:
            run(key)
        else:
            print('Используйте цифры или латинские буквы.')
if __name__=='__main__':
    raise SystemExit(main())
