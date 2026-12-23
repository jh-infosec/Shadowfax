"""Renders to the pictures the dashboard ships (webp)."""
import numpy as np, os
from PIL import Image, ImageFilter
O="../frontend/src/scene/"; os.makedirs(O,exist_ok=True)
def additive(src,dst,gain=1.0,floor=5):
    """Light on black, as a picture that can lie over anything."""
    a=np.asarray(Image.open(src).convert("RGB").filter(ImageFilter.GaussianBlur(.8))).astype(float); a=np.clip((a-floor)*gain,0,255); m=a.max(2,keepdims=True); m=np.where(m<7,0,m); c=np.where(m>0,a/np.maximum(m,1)*255,0); Image.fromarray(np.concatenate([c,m],2).astype("uint8"),"RGBA").save(dst)
def save(im,name,q=84,size=None):
    if size: im=im.resize(size,Image.LANCZOS)
    im.save(O+name,quality=q,method=6,alpha_quality=92); print(name,im.size,os.path.getsize(O+name)//1024,"KB")
def crop(src,win,px,x0,x1,y0,y1,m=0):
    """A piece of a render, in ring radii: win is the camera's window."""
    im=Image.open(src); W=lambda x:(x-win[0])*px; H=lambda y:(win[3]-y)*px; return im.crop(tuple(round(v) for v in (W(x0)-m,H(y1)-m,W(x1)+m,H(y0)+m)))
f=lambda n:"out/F_"+n+".png"
import sys
for n in sys.argv[1:]:
    if n=="up": save(Image.open(f("up")),"switch-on.webp",88,(180,210))
    if n=="down": save(Image.open(f("down")),"switch-off.webp",88,(180,210))
    s=9/(9-.135); d=.05
    if n=="card":
        x0,x1,y0,y1=(-3.96-.846)*s,(-3.96+.846)*s,(-.70-.81)*s,(-.70+.81)*s; px=520; m=12/440*(x1-x0)*px
        im=crop(f("card"),[-4.90,-3.02,-1.60,.20],px,x0,x1,y0,y1,m); print("card px",im.size,"margin",m); save(im,"panel.webp",86,(928,round(im.size[1]*928/im.size[0])))
    if n=="plate":
        s2=9/(9-.155); x0,x1,y0,y1=(-3.96-.6925)*s2,(-3.96+.6925)*s2,(-1.24-.089)*s2,(-1.24+.089)*s2; m=4/356*(x1-x0)*520
        save(crop(f("plate"),[-4.80,-3.18,-1.36,-1.12],520,x0,x1,y0,y1,m),"plate.webp",88)
    if n=="dome":
        # Glass shows most of the room at its edge and least in the middle.
        additive(f("dome"),"out/dome_a.png",1.0,4); a=np.asarray(Image.open("out/dome_a.png").filter(ImageFilter.GaussianBlur(1.6))).astype(float); h=a.shape[0]; yy,xx=np.mgrid[0:h,0:h]; r=np.hypot(xx-h/2,yy-h/2)/(h/1.6); k=np.clip((r-.22)/.36,0,1); a[...,3]*=(.18+.74*k**1.2); Image.fromarray(a.astype("uint8"),"RGBA").save("out/dome_a.png"); save(Image.open("out/dome_a.png"),"dome.webp",84)
    if n=="ring":
        a=np.asarray(Image.open(f("ring")))
        save(Image.fromarray(a.astype("uint8"),"RGBA"),"ring.webp",86)
    if n=="term": save(Image.open(f("term")),"terminal.webp",86)
    if n=="cables": save(Image.open(f("cables")),"cables.webp",82)
    if n=="wall":
        # Past the post it's out of focus, as a lens held on the ring would have it.
        im=Image.open(f("wall")).convert("RGB"); px=im.size[0]/11.6; x=round((7.4+1.875)*px); rack=im.crop((x-40,0,im.size[0],im.size[1])); a=np.asarray(rack).astype(float); hot=np.clip(a-170,0,85)*2.4
        soft=np.asarray(rack.filter(ImageFilter.GaussianBlur(9))).astype(float)*.62+np.asarray(Image.fromarray(hot.astype("uint8")).filter(ImageFilter.GaussianBlur(7))).astype(float)*1.3; soft=Image.fromarray(np.clip(soft,0,255).astype("uint8")).crop((40,0,rack.size[0],im.size[1])); m=Image.new("L",soft.size,255)
        for i in range(8): m.paste(int(255*i/8),(i,0,i+1,im.size[1]))
        im.paste(soft,(x,0),m); a=np.asarray(im).astype(float); a+=np.random.default_rng(7).normal(0,1.5,a.shape[:2])[...,None]; save(Image.fromarray(np.clip(a,0,255).astype("uint8")),"wall.webp",88)
for n,size in (("ring",420),("dome",300)): save(Image.open(O+n+".webp"),n+"-small.webp",86,(size,size))
