"""Cross-check exported rows against individual raw reports."""
import json
from checks.stage78 import BEFORE, AFTER, OUT, read


def main():
    text=(OUT/'index.html').read_text(encoding='utf-8')
    data,_=json.JSONDecoder().raw_decode(text.split('const data=',1)[1])
    if len(data)!=2:
        raise ValueError('Series count')
    for folder,rows in zip((BEFORE,AFTER),data):
        originals=read(folder/'runs.csv')
        if len(rows)!=len(originals) or len(rows)!=40:
            raise ValueError('Incomplete series')
        failed=[]
        for i,(r,src) in enumerate(zip(rows,originals),1):
            path=folder/'raw_runs'/src['report_path'].replace(chr(92),'/').split('/')[-2]/'report.json'
            d=json.loads(path.read_bytes())
            if ((OUT/r['path']).resolve()!=path or d['success']!=r['ok'] or r['number']!=i
                    or r['checks']!=d['checks'] or r['scheme']!=d['scheme']
                    or r['scenario']!=src['scenario'] or d['elapsed_ms']!=r['ms']):
                raise ValueError(path)
            if not r['ok']:
                failed.append(i)
        print(folder.name,len(rows),'verified | failures:',failed)


if __name__=='__main__':
    main()
