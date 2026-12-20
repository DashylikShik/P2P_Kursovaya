"""Optional Chromium end-to-end check of the offline viewer."""
from playwright.sync_api import sync_playwright
from checks.stage78 import OUT, BEFORE, AFTER, read


def verify():
    with sync_playwright() as pw:
        browser=pw.chromium.launch()
        p=browser.new_page(viewport={'width':1160,'height':750})
        p.goto((OUT/'index.html').as_uri())
        matched=0
        for seq,source in [('1',AFTER),('0',BEFORE)]:
            p.select_option('#series',seq)
            p.select_option('#status','')
            reports=p.locator('details').evaluate_all("ds=>ds.map(d=>[d.className,d.querySelector('a').href])")
            rows=read(source/'runs.csv')
            assert len(reports)==len(rows)==40
            for (status,url),row in zip(reports,rows):
                assert (status=='bad')==(row['success']=='False')
                original=source/'raw_runs'/row['report_path'].replace(chr(92),'/').split('/')[-2]/'report.json'
                assert original.is_file() and original.as_uri()==url
                matched+=1
            p.select_option('#status','0')
            assert p.locator('details').count()==(2 if seq=='0' else 0)
        p.select_option('#scheme','ring')
        p.select_option('#scenario','relay')
        assert p.locator('details').count()==1
        p.locator('summary').click()
        assert 'recovery_delivery' in p.locator('details').inner_text()
        print('Matched reports:',matched,'| Failures before: 14, 40 | Failures after: 0')
        browser.close()


if __name__=='__main__':
    verify()
