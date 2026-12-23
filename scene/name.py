"""The name as projected light: letters, a glow made of lines, streaks falling off them, and what lands on the wall below."""
import numpy as np
from PIL import Image,ImageDraw,ImageFont,ImageFilter
EM=252; PX,PT,PB=int(EM*.55),int(EM*.55),int(EM*1.15)                       # three times the page's size
F=ImageFont.truetype("tex/sora700.ttf",EM); sp=-.01*EM
def mask(words):
    x=PX; ims=[]
    for w in words:
        im=Image.new("L",SIZE,0); d=ImageDraw.Draw(im)
        for ch in w: d.text((x,BASE),ch,font=F,fill=255,anchor="ls"); x+=F.getlength(ch)+sp
        ims.append(np.asarray(im).astype(float)/255)
    return ims,x
wid=sum(F.getlength(c)+sp for c in "Shadowfax"); BASE=PT+int(EM*.76); SIZE=(int(wid+PX*2),PT+EM+PB)
(A,B),end=mask(("Shadow","fax")); M=np.clip(A+B,0,1); h,w=M.shape; yy,xx=np.mgrid[0:h,0:w].astype(float)
def blur(a,rx,ry):
    k=lambda r:np.exp(-(np.arange(-int(3*r)-1,int(3*r)+2)/r)**2/2)
    for ax,r in ((1,rx),(0,ry)):
        if r<=0: continue
        q=k(r); q/=q.sum(); n=a.shape[ax]+len(q); a=np.fft.irfft(np.fft.rfft(a,n,axis=ax)*np.fft.rfft(q,n).reshape((-1,1) if ax==0 else (1,-1)),n,axis=ax); o=len(q)//2; a=np.take(a,range(o,o+M.shape[ax]),axis=ax)
    return a
e=EM; P=e*.0405; ln=.5+.5*np.cos(2*np.pi*yy/P); line=np.clip(ln*1.5-.25,0,1)      # bright lines, dark gaps
t=np.clip((yy-(BASE-.74*e))/(.74*e),0,1)[...,None]
C=lambda *c:np.array(c,float)/255
hotA=C(128,244,222)*(1-t)+C(250,255,254)*t; hotB=C(50,205,184)*(1-t)+C(150,246,228)*t
core=(A[...,None]*hotA+B[...,None]*hotB); hotT=A[...,None]*C(74,206,184)+B[...,None]*C(34,176,154); core=core*(.52+.48*line[...,None])+hotT*(.48-.48*line[...,None])
rim=np.clip(M-blur(M,e*.022,e*.022),0,1)*1.6; rim=np.clip(rim,0,1)[...,None]; core=core*(1-.55*rim)+(A[...,None]*C(84,226,202)+B[...,None]*C(36,190,166))*.55*rim                 # hot in the middle, coloured at the edge
near=blur(M,e*.030,e*.024); mid=blur(M,e*.11,e*.07); far=blur(M,e*.30,e*.15); wide=blur(M,e*.42,e*.24)
glow=near*.50+mid*(.18+.50*line)+far*(.05+.62*line)+wide*(.10+.10*line)
# Streaks: what is at the foot of each letter, pulled down and thinned out.
foot=np.clip(M-np.roll(M,-int(e*.03),0),0,1); foot=blur(foot,e*.012,0); L=int(e*.50); s=np.zeros_like(M); acc=np.zeros_like(M)
for y in range(1,h): acc[y]=np.maximum(acc[y-1]*np.exp(-1/(e*.13)),foot[y])
st=acc*(yy>BASE-.02*e)*(.35+.65*line)*np.clip(1-(yy-BASE)/(e*.62),0,1); st=blur(st,e*.010,0)
teal=C(38,196,172); light=glow[...,None]*teal*1.0+st[...,None]*C(70,225,200)*.55+(near*near)[...,None]*C(90,235,212)*.35
# The wall under it.
dx,dy=int(e*.13),int(e*.27); sh=np.roll(np.roll(blur(M,e*.052,e*.052),dy,0),dx,1); sh[:dy]=0; ramp=np.clip((xx-w*.30)/(w*.42),0,1)**1.2
light=light+(sh*.272)[...,None]*C(30,150,132)
E=np.minimum(np.minimum(xx,w-1-xx)/(e*.30),np.minimum(yy,h-1-yy)/(e*.25)).clip(0,1); E=E*E*(3-2*E)
rgb=1-np.exp(-1.15*light); rgb=(rgb*(1-M[...,None])+np.maximum(core,rgb*M[...,None]))*E[...,None]; rgb=np.clip(rgb,0,1)
a=rgb.max(2); a=np.maximum(a,M*E); c=np.where(a[...,None]>.004,rgb/np.maximum(a,.004)[...,None],0)
rng=np.random.default_rng(3); a=np.clip(a+rng.normal(0,.003,a.shape)*(a>.01),0,1)
im=Image.fromarray((np.concatenate([c,a[...,None]],2)*255).clip(0,255).astype("uint8"),"RGBA"); im.save("../frontend/src/scene/name.webp",quality=80,method=6,alpha_quality=80)
