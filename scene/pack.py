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
    if n=="inside":
        # White, as strong as the light is; the page gives it its colour. Nothing under the ring.
        a=np.asarray(Image.open(f("inside")).convert("L")).astype(float); h,w=a.shape; p=w/11.6; yy,xx=np.mgrid[0:h,0:w]; r=np.hypot(xx/p-7.4,yy/p-2.7); a=np.clip((a-3)*1.04,0,255)*np.clip((r-1.03)/.02,0,1)
        a=255*np.clip((a-44)/206,0,1)**1.25      # only the cables: the page adds the haze round them itself, smoother
        im=Image.fromarray(np.dstack([np.full((h,w,3),255,"uint8"),a.astype("uint8")]),"RGBA").resize((2784,round(h*2784/w)),Image.LANCZOS); im.save(O+"inside.webp",quality=10,method=6,alpha_quality=72); print("inside.webp",im.size,os.path.getsize(O+"inside.webp")//1024,"KB")
    if n=="wall":
        # Past the post it's out of focus, as a lens held on the ring would have it.
        im=Image.open(f("wall")).convert("RGB"); px=im.size[0]/11.6; x=round((7.4+1.875)*px); rack=im.crop((x-40,0,im.size[0],im.size[1])); a=np.asarray(rack).astype(float); hot=np.clip(a-170,0,85)*2.4
        soft=np.asarray(rack.filter(ImageFilter.GaussianBlur(9))).astype(float)*.62+np.asarray(Image.fromarray(hot.astype("uint8")).filter(ImageFilter.GaussianBlur(7))).astype(float)*1.3; soft=Image.fromarray(np.clip(soft,0,255).astype("uint8")).crop((40,0,rack.size[0],im.size[1])); m=Image.new("L",soft.size,255)
        for i in range(8): m.paste(int(255*i/8),(i,0,i+1,im.size[1]))
        im.paste(soft,(x,0),m); a=np.asarray(im).astype(float); a+=np.random.default_rng(7).normal(0,1.5,a.shape[:2])[...,None]; save(Image.fromarray(np.clip(a,0,255).astype("uint8")),"wall.webp",88)
for n in sys.argv[1:]:
    if n=="kit":
        for k,w in (("frame",1360),("beam",2400),("plate",550),("strip",1540),("slot",600),("key",480),("dkey",480),("lampc",480),("lamph",480),("lampm",480),("lampl",480),("lampi",480),("drop",124),("seat",640),("dkeyin",480),("sign",900)):
            im=Image.open("out/K_"+k+".png")
            if k=="beam": im=im.crop((0,0,im.size[0],round(im.size[1]*.825)))      # the page draws the shadow under it
            save(im,"kit-"+k+".webp",88,(w,round(im.size[1]*w/im.size[0])) if w!=im.size[0] else None)
        a=np.asarray(Image.open("out/K_droplit.png").convert("L").resize((124,340),Image.LANCZOS)); Image.fromarray(np.dstack([np.full(a.shape+(3,),255,"uint8"),a])).save(O+"kit-droplit.webp",quality=60,method=6,alpha_quality=85)
    if n=="room":
        a=np.asarray(Image.open("out/K_room.png").convert("RGB")).astype(float); a+=np.random.default_rng(5).normal(0,1.4,a.shape[:2])[...,None]; save(Image.fromarray(np.clip(a,0,255).astype("uint8")),"room.webp",80)
    if n=="side":
        # The middle of the machine, small: two radii each way, for the sidebar.
        for src,name,al in (("cables","cables-side",88),("inside","inside-side",80)):
            im=Image.open(O+src+".webp").convert("RGBA"); p=im.size[0]/11.6; im.crop((round(5.4*p),round(.7*p),round(9.4*p),round(4.7*p))).resize((560,560),Image.LANCZOS).save(O+name+".webp",quality=84,method=6,alpha_quality=al); print(name,os.path.getsize(O+name+".webp")//1024,"KB")
for n,size in (("ring",420),("dome",300)): save(Image.open(O+n+".webp"),n+"-small.webp",86,(size,size))
