"""IJIS r1 Figure 3 (redrawn). Values: Table 13 (blind holdout) and Table 14 (CSIC same 50+50 sample; rule 1/50 from
paper/analysis/ijis_r1_paired_stats.py). Usage: python paper/figures_ijis/make_fig3.py paper/figures_ijis/fig3_generalization.png"""
import sys, matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
out=sys.argv[1]
NAVY,PURP,ORNG,GRN,GREY='#1f4e79','#7b3f9e','#cc8a2e','#1e7145','#9aa7b3'
plt.rcParams.update({'font.family':'DejaVu Sans','font.size':6.2,'axes.linewidth':0.8})
fig,(ax1,ax2)=plt.subplots(1,2,figsize=(4.82,2.255),dpi=400,gridspec_kw={'width_ratios':[1.25,1]})
fig.subplots_adjust(left=0.16,right=0.965,top=0.88,bottom=0.2,wspace=0.55)
# (a) independent-agent blind holdout: 18 attacks, 12 benign (research/fin_api_runs/blind-*)
rows=[('Sig. rule',0,0,None),('Behav. rule',9,1,NAVY),('Context rule',13,1,NAVY),('DeepSeek-16b',6,0,ORNG),
      ('Llama-8b',15,1,PURP),('Qwen-14b',17,2,PURP),('GPT-5',16,0,GRN)]
y=list(range(len(rows)))[::-1]
for yy,(lab,k,fp,c) in zip(y,rows):
    v=100*k/18
    if k: ax1.barh(yy,v,color=c,height=0.6)
    ax1.text(v+2,yy+0.14,f'{k}/18',fontweight='bold',fontsize=6.4,va='center')
    ax1.text(v+2,yy-0.22,f'FP {fp}/12',color='#555555',fontsize=5.2,va='center')
ax1.set_yticks(y); ax1.set_yticklabels([r[0] for r in rows])
ax1.set_xlim(0,100); ax1.set_ylim(-0.6,6.6); ax1.set_xticks([0,20,40,60,80,100])
ax1.set_xlabel('Attack recall, blind holdout (%)')
ax1.set_title('(a) Independent-agent blind holdout',fontweight='bold',fontsize=7)
ax1.grid(axis='x',color='#e6e6e6',lw=0.5); ax1.set_axisbelow(True)
for s in ('top','right'): ax1.spines[s].set_visible(False)
# (b) CSIC-2010, the same 50 + 50 GET requests (research/csic_runs; rule recomputed on the same sample)
rows2=[('Sig. rule',1,GREY),('Qwen-14b',14,PURP),('GPT-5',18,GRN)]
y2=[2,1,0]
for yy,(lab,k,c) in zip(y2,rows2):
    v=100*k/50
    ax2.barh(yy,v,color=c,height=0.5)
    ax2.text(v+1.2,yy+0.12,f'{k}/50',fontweight='bold',fontsize=6.4,va='center')
    ax2.text(v+1.2,yy-0.17,'FP 0/50',color='#555555',fontsize=5.2,va='center')
ax2.set_yticks(y2); ax2.set_yticklabels([r[0] for r in rows2])
ax2.set_xlim(0,50); ax2.set_xticks([0,10,20,30,40,50])
ax2.set_xlabel('Attack recall, GET-only (%)')
ax2.set_title('(b) CSIC-2010 (same 50+50)',fontweight='bold',fontsize=7)
ax2.text(0,-0.85,'Ref.: Sig. rule on separate\n500+500 sample, 51/500 = 10.2%',fontsize=4.8,color='#555555',va='center')
ax2.set_ylim(-1.3,2.6)
ax2.grid(axis='x',color='#e6e6e6',lw=0.5); ax2.set_axisbelow(True)
for s in ('top','right'): ax2.spines[s].set_visible(False)
fig.savefig(out,dpi=400,bbox_inches=None,facecolor='white')
