"""Draw the stage 8 charts from archived CSV."""
import matplotlib.pyplot as plt
from checks.stage78 import OUT, AFTER, read


def plot():
    stats = read(OUT/'statistics.csv')
    raw = read(AFTER/'runs.csv')
    fig,axes = plt.subplots(2,2,figsize=(10,5.1),layout='constrained')
    for ax,key,title in zip(axes.flat,['elapsed_ms','open_ms','first_ms','active_ms'],
                            ['Поиск DHT','Открытие с поиском адресата','Первая отправка','Активный туннель']):
        rows=sorted([r for r in stats if r['metric']==key],key=lambda r:r['scheme'],reverse=True)
        vals=[float(r['mean']) for r in rows]
        bars=ax.barh(['Star','Ring'],vals,color=['#19588a','#008478'],height=.56)
        ax.bar_label(bars,labels=[f'{v:.2f}'.replace('.',',') for v in vals],padding=4)
        ax.set(xlim=(0,190),title=title+'  ·  n = '+rows[0]['n'],xlabel='Среднее время, мс')
        ax.invert_yaxis()
        ax.spines[:].set_visible(False)
    fig.savefig(OUT/'means.png',dpi=180)
    plt.close(fig)
    fig,ax=plt.subplots(figsize=(9,3.2),layout='constrained')
    for scheme,color,offset in [('star','#19588a',-.18),('ring','#008478',.18)]:
        rows=[r for r in raw if r['scheme']==scheme and r['scenario']=='relay']
        ax.bar([int(r['repetition'])+offset for r in rows],[float(r['relay_recovery_ms'])/1000 for r in rows],
               width=.35,label=scheme.title(),color=color)
    ax.legend(frameon=False,ncol=2,loc='upper center')
    ax.set(ylim=(0,4.2),xticks=range(1,6),xlabel='Номер повтора',ylabel='Восстановление с доставкой, с')
    ax.spines[:].set_visible(False)
    fig.savefig(OUT/'recovery.png',dpi=180)
    plt.close(fig)


if __name__=='__main__':
    plot()
