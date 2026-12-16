"""IJIS r1 Figure 2: relabel "(Section 5.3.5)" -> "(Section 5.3)" in the original PNG; nothing else changes.
Input: the original Figure 2 PNG (word/media/image2.png of the v1 manuscript, SHA-256 prefix given in paper/IJIS_R1_CHANGES_KO.md).
Usage: python paper/figures_ijis/fig2_patch.py <original fig2 png> paper/figures_ijis/fig2_detection_dichotomy.png <DejaVuSans-Bold.ttf>"""
import sys
from PIL import Image, ImageDraw, ImageFont
import numpy as np
src,dst,font=sys.argv[1],sys.argv[2],sys.argv[3]
im=Image.open(src).convert('RGBA'); a=np.array(im)
# locate the panel caption line: dark pixels in band y 845..905, x 25..1100
y0,y1,x0,x1=840,910,25,1150
band=a[y0:y1,x0:x1,:3].astype(int)
dark=(band.sum(axis=2)<300)
ys,xs=np.where(dark)
by0,by1,bx0,bx1=ys.min()+y0,ys.max()+y0,xs.min()+x0,xs.max()+x0
print('text bbox',bx0,by0,bx1,by1)
bg=tuple(a[by0-6,bx1+40])
col=tuple(int(c) for c in np.median(band[dark],axis=0))+(255,)
print('bg',bg,'col',col)
old='Successful autonomous attacks (Section 5.3.5)'
best=None
for sz in range(20,60):
    f=ImageFont.truetype(font,sz); l,t,r,b=f.getbbox(old)
    if best is None or abs((r-l)-(bx1-bx0))<best[0]: best=(abs((r-l)-(bx1-bx0)),sz,l,t)
_,sz,l,t=best; print('font size',sz)
d=ImageDraw.Draw(im)
d.rectangle([bx0-4,by0-4,bx1+4,by1+4],fill=bg)
f=ImageFont.truetype(font,sz)
d.text((bx0-l,by0-t),'Successful autonomous attacks (Section 5.3)',font=f,fill=col)
im.save(dst,dpi=(399.9992,399.9992))
