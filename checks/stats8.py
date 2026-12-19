"""Validate the saved Windows statistics and create a local HTML report."""
from collections import Counter
import csv
from html import escape
from pathlib import Path
from checks.stage78 import AFTER, OUT, read, summarize, extract
from checks.audit import audit

LABELS = {
    'convergence_ms':'Холодная сходимость', 'elapsed_ms':'Поиск DHT',
    'rpc_count':'RPC на поиск', 'iterations':'Раунды на поиск',
    'open_ms':'Открытие с поиском адресата', 'first_ms':'Первая отправка',
    'active_ms':'Отправка по активному туннелю', 'recovery_ms':'Восстановление с доставкой'
}
SCENARIOS = {'cold':'Холодный старт', 'keeper':'Отказ хранителя',
             'seed':'Отказ начального узла', 'relay':'Отказ ретранслятора'}


def check(condition,label):
    if not condition:
        raise ValueError(label)


def validate():
    audit(AFTER)
    runs = extract(AFTER)
    lookup = read(AFTER/'lookups.csv')
    expected = Counter((s,c,i) for s in ('star','ring') for c in SCENARIOS for i in range(1,6))
    original = read(AFTER/'runs.csv')
    check(expected==Counter((r['scheme'],r['scenario'],int(r['repetition'])) for r in original),'Run plan')
    check(all(r['ok'] for r in runs),'Expected the fixed reference series')
    check(Counter((r['scheme'],int(r['repetition'])) for r in lookup)==
          Counter({(s,i):30 for s in ('ring','star') for i in range(1,6)}),'Lookups per run')
    saved = read(OUT/'statistics.csv')
    check(len(saved)==16,'Row count')
    rows = {(r['metric'],r['scheme']):r for r in saved}
    for metric,scheme,*values in summarize(AFTER,runs):
        row=rows[metric,scheme]
        check([row[k] for k in ('n','min','max','median','mean','p95')]==list(map(str,values)),(metric,scheme))
    equivalents={'active_send':'active_ms','open_including_lookup':'open_ms',
                 'first_send':'first_ms','recovery_with_delivery':'recovery_ms'}
    for ref in read(AFTER/'tunnel_summary.csv'):
        r=rows[equivalents[ref['metric']],ref['scheme']]
        check(r['n']==ref['n'] and all(r[k]==ref[k+'_ms'] for k in
              ('min','max','median','mean','p95')),ref['metric'])
    return rows, original, lookup


def table(head,body):
    def row(tag,items):
        return '<tr>'+''.join(f'<{tag}>{escape(str(v))}</{tag}>' for v in items)+'</tr>'
    return '<div><table><thead>'+row('th',head)+'</thead><tbody>'+''.join(row('td',r) for r in body)+'</tbody></table></div>'


def main():
    stats,runs,queries=validate()
    outcomes=[]
    for scheme in ('star','ring'):
        for scenario,label in SCENARIOS.items():
            group=[r for r in runs if r['scheme']==scheme and r['scenario']==scenario]
            count=sum(r['success']=='True' for r in group)
            outcomes.append([scheme,scenario,len(group),count,count/len(group)])
        group=[r for r in queries if r['scheme']==scheme]
        count=sum(r['found']=='True' for r in group)
        outcomes.append([scheme,'lookup',len(group),count,count/len(group)])
    with (OUT/'success.csv').open('w',encoding='utf-8-sig',newline='') as f:
        csv.writer(f).writerows([['scheme','scenario','n','success','fraction'],*outcomes])
    def num(value):
        return f'{float(value):.3f}'.rstrip('0').rstrip('.').replace('.',',') if value else '—'
    head=['Показатель','Схема','n','Мин.','Макс.','Медиана','Среднее','P95']
    body=[]
    for key,label in LABELS.items():
        for s in ('star','ring'):
            r=stats[key,s]
            body.append([label,s.title(),*[num(r[k]) for k in ['n','min','max','median','mean','p95']]])
    percent=[]
    for key,label in [*SCENARIOS.items(),('lookup','Отдельные поиски')]:
        percent.append([label,*[f'{cnt} из {n} · {rate:.0%}' for s,c,n,cnt,rate in outcomes if c==key]])
    doc="""<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Статистика испытаний P2P</title><style>
body{font:16px/1.55 system-ui;margin:auto;max-width:1060px;padding:24px;color:#152f47;background:#f3f6f9}
a{color:#006961}header{background:#122e47;color:white;border-radius:12px;padding:22px;margin-top:18px}
h1{margin:0;font-size:clamp(23px,4vw,36px)}h2{margin:30px 0 8px}div{overflow:auto}
table{width:100%;border-collapse:collapse;font-variant-numeric:tabular-nums;background:white;white-space:nowrap}
td,th{padding:9px;text-align:right}td:first-child,th:first-child{text-align:left}
th{background:#195477;color:white}tr:nth-child(even){background:#e5eff3}img{width:100%;border-radius:8px}
@media print{body{font-size:10pt}a{display:none}table{font-size:8pt}td,th{padding:3px}img,table{break-inside:avoid}}
</style><a href="index.html">← Журнал испытаний</a>
<header>ЭТАП 8 · WINDOWS · 15 УЗЛОВ<h1>Сравнение Star и Ring</h1>Серия после исправлений · 40 запусков · 300 поисков · 300 отправок по активному туннелю</header>
<h2>Успешность</h2>Первые четыре строки учитывают запуски. Последняя показывает запросы внутри десяти холодных запусков."""
    doc+=table(['Сценарий','Star','Ring'],percent)
    doc+='<h2>Длительность и число операций</h2><p>Время указано в миллисекундах. RPC и раунды измерены в штуках на один поиск. P95 — значение с рангом ⌈0,95 × n⌉. При n меньше 20 показан прочерк.</p>'
    doc+=table(head,body)
    doc+="""
<p><a href="statistics.csv">Таблица измерений CSV</a> · <a href="success.csv">Доли успеха CSV</a></p>
<h2>Поиск и доставка</h2><img src="means.png" alt="Средние задержки в двух схемах">
<p>Среднее время поиска у Star меньше на 5,055 мс при одинаковом среднем числе RPC. Отправки измерены по таймеру процесса отправителя. Первое сообщение выделено отдельно. Между отправками сохраняется прикладной туннель, а каждый RPC устанавливает новое TLS-соединение.</p>
<h2>Замена ретранслятора</h2><img src="recovery.png" alt="Время до доставки после отказа по пяти повторам">
<p>У Ring среднее время восстановления меньше на 296,195 мс, а медиана больше на 18,596 мс. В первом и пятом повторах Star восстановление заняло больше трёх секунд. Пяти повторов на схему недостаточно для общего вывода о превосходстве одной схемы.</p>
<p>Первая серия с двумя сбоями сохранена в журнале отдельно. Поиски и сообщения внутри одного запуска связаны общей сетью. Результаты относятся к стенду на одном компьютере.</p></html>"""
    (OUT/'statistics.html').write_text(doc,encoding='utf8')
    print('Stage 8 OK | 16 metric rows | 300 lookups | 300 active messages')


if __name__=='__main__':
    main()
