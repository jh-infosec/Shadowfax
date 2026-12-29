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
    if n=="room":
        a=np.asarray(Image.open("out/K_room.png").convert("RGB")).astype(float); a+=np.random.default_rng(5).normal(0,1.4,a.shape[:2])[...,None]; save(Image.fromarray(np.clip(a,0,255).astype("uint8")),"room.webp",80)
    if n=="side":
        # The middle of the machine, small: 2.7 radii each way, for the sidebar.
        for src,name,al in (("cables","cables-side",88),("inside","inside-side",80)):
            im=Image.open(O+src+".webp").convert("RGBA"); p=im.size[0]/11.6; im.crop((round(4.7*p),0,round(10.1*p),round(5.4*p))).resize((756,756),Image.LANCZOS).save(O+name+".webp",quality=84,method=6,alpha_quality=al); print(name,os.path.getsize(O+name+".webp")//1024,"KB")
for n,size in (("ring",420),("dome",300)): save(Image.open(O+n+".webp"),n+"-small.webp",86,(size,size))
def shade(src,box,deep):
    """The plate's own shadow on what runs under it (bar.py shade), 1 where the lamp reaches."""
    a=np.asarray(Image.open(src).convert("L").crop(box)).astype(float)/255; a=np.where(a<=.04045,a/12.92,((a+.055)/1.055)**2.4); a=np.clip(a/np.percentile(a[a>.02],92),0,1); return deep+(1-deep)*a
def light(src,box,name,blur,power,q,cast=None):
    """The light under the mark, as a mask: brightest along the middle of the cut, less towards its walls."""
    im=Image.open(src).convert("L"); im=im.crop(box) if box else im; l=np.asarray(im).astype(float)/255; n=np.asarray(im.filter(ImageFilter.GaussianBlur(blur))).astype(float)/255
    l=np.clip(l**power*np.clip(.30+.95*n,0,1),0,1); l=l*cast if cast is not None else l; l[l<.02]=0; l=(l*255).astype("uint8"); Image.fromarray(np.dstack([np.full(l.shape+(3,),255,"uint8"),l]),"RGBA").save(name,quality=q,method=6,alpha_quality=95)
def spill(src,box,name):
    """What the liquid's light does to the steel round it (v1.66.2), from the same render: the walls and the bevels that
    face it catch some, the flat of the plate none, but for the little a lens spreads."""
    im=Image.open(src).convert("L").crop(box); g=lambda a,r: np.asarray(Image.fromarray(np.clip(a,0,255).astype("uint8")).filter(ImageFilter.GaussianBlur(r))).astype(float)
    a=np.asarray(im).astype(float); floor=g((a>140)*255.,1.0)/255; walls=g(np.where(a>140,0,a),.9)/255
    l=np.clip(walls*1.7,0,.6)*(1-floor)+g(a,9)/255*.13*(1-floor); l=(np.clip(l,0,1)*255).astype("uint8")
    Image.fromarray(np.dstack([np.full(l.shape+(3,),255,"uint8"),l]),"RGBA").save(name,quality=70,method=6,alpha_quality=95)
if "console" in sys.argv[1:]:
    for part,to in (("bar","bar"),("casew","wide"),("caset","tall"),("caseo","strip"),("caseb","box"),("key","key"),("sheet","sheet"),("weave","weave"),*[("lamp"+k,"lamp"+k) for k in "chmli"]):
        im=Image.open("out/B_rest.png" if part=="bar" else f"out/C_{part}.png")
        if part=="bar": im=im.convert("RGBA"); im.paste(Image.open("out/E_steel.png").convert("RGBA").resize(im.size,Image.LANCZOS).crop((0,0,244,252)),(0,0))      # its end, with the mark
        if part in("sheet","weave"): im=im.convert("RGB")
        if part=="bar" or part.startswith("case"):      # the shadow fades out before the picture ends
            a=np.asarray(im).astype(float); h,w=a.shape[:2]; yy,xx=np.mgrid[0:h,0:w]; k=np.clip(np.minimum(np.minimum(xx,w-1-xx),np.minimum(yy,h-1-yy))/26,0,1)**1.3; a[...,3]=np.where(a[...,:3].max(2)<9,a[...,3]*k,a[...,3]); im=Image.fromarray(a.astype("uint8"),"RGBA")
        if part=="weave": im=im.resize((128,128),Image.LANCZOS)
        if part=="sheet":      # even from end to end, so every cell of a table's head matches
            a=np.asarray(im).astype(float); a*=a.mean((0,2))[a.shape[1]//2]/a.mean((0,2),keepdims=True); im=Image.fromarray(np.clip(a,0,255).astype("uint8"))
        save(im,f"con-{to}.webp",{"key":90,"sheet":82,"weave":80,"bar":88}.get(part,90 if part.startswith("lamp") else 86))
    for w in ("light","shade"): Image.open(f"out/E_{w}.png").resize((2836,252),Image.LANCZOS).save(f"out/B_{w}.png")
    light("out/B_light.png",(0,0,280,252),O+"con-mark.webp",1.6,.9,85,shade("out/B_shade.png",(0,0,280,252),.55)); spill("out/B_light.png",(0,0,280,252),O+"con-spill.webp")
if "icon" in sys.argv[1:]:
    A="../desktop/art/"; Image.open("out/I_steel.png").save(A+"icon-steel.webp",quality=92,method=6); light("out/I_light.png",None,A+"icon-light.webp",4,.9,85)
