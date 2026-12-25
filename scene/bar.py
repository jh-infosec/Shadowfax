"""The bar along the top (v1.62), as a machined surface: a height for every
quarter of a pixel, so its edges roll and the mark's walls slope. Twice: `steel`
as the room lights it, with nothing under the mark; `light` with only the light
that is under it. The page moves water through the second (Mark.jsx).
    python bar.py steel|light PX SAMPLES FILE         needs scipy, shapely, pillow"""
import sys
import numpy as np
from scipy.ndimage import distance_transform_edt as edt, gaussian_filter as blur
from PIL import Image, ImageDraw
from mark import outlines
from model import *
from bolt import bolt
what,px,spp,out=sys.argv[1],float(sys.argv[2]),int(sys.argv[3]),sys.argv[4]
u=1/260; W,H=1390,98; x0,x1=-W/2,W/2; T=30.0; DEEP=13.0; cx=x0+54.5
src=open("console.py").read(); exec(src[src.index("def lens("):src.index("def P(pts)")].replace("def lens(","def look("),globals())
Q,SS=4,2; k=Q*SS; X0,X1,Y0,Y1=x0-6,x1+6,-55,55
def sdf(polys,xa=X0,xb=X1):
    """How far inside (+) or outside (-) an outline, in pixels."""
    w,h=round((xb-xa)*k),round((Y1-Y0)*k); im=Image.new("1",(w,h)); d=ImageDraw.Draw(im)
    for p in polys: d.polygon([((x-xa)*k,(Y1-y)*k) for x,y in p],fill=1)
    m=np.asarray(im); d=((edt(m)-edt(~m))/k).astype("f4"); d=blur(d,k*.10); return d.reshape(h//SS,SS,w//SS,SS).mean((1,3))
rr=lambda a,b,c,d,r: rrect(a,b,c,d,r,10)
def roll(d,r): t=np.clip(d,0,r); return np.where(d<=0,99,r-np.sqrt(np.maximum(0,r*r-(r-t)**2)))
a,b,c,d=x0+108,x1-252,-37,37; g=13
plate=sdf([rr(x0,-H/2,x1,H/2,11)]); well=sdf([[(b,d-g),(b-g,d),(a+g,d),(a,d-g),(a,c+g),(a+g,c),(b-g,c),(b,c+g)]]); slot=sdf([rr(x1-234,-25,x1-22,25,7)])
s=np.full(plate.shape,-99,"f4"); n=round(120*Q); s[:,:n]=sdf([[(cx+x*1.16,y*1.16) for x,y in p] for p in outlines()],X0,X0+120)
z=T-roll(plate,3.0)-roll(-well,3.0)-roll(-slot,2.4)
lip=np.where(s<.8,np.maximum(s,0)**2/1.6,s-.4)*1.55; cut=np.where(s>1.9,lip+(s-1.9)*30,lip); z=z-np.where(s>0,cut,0); tag=(s>.2).astype("i4")
hh,ww=z.shape; yy=Y1-(np.arange(hh)+.5)/Q; xx=X0+(np.arange(ww)+.5)/Q; XX,YY=np.meshgrid(xx,yy)
v=np.dstack([XX*u,YY*u,np.maximum(z,T-DEEP-1)*u]).reshape(-1,3); idx=np.arange(hh*ww).reshape(hh,ww); f=np.stack([idx[1:,:-1],idx[1:,1:],idx[:-1,1:],idx[:-1,:-1]],-1).reshape(-1,4)
low=np.maximum.reduce([z[1:,:-1],z[1:,1:],z[:-1,1:],z[:-1,:-1]]).reshape(-1); keep=low>T-DEEP; f=f[keep]; tag=tag[:-1,:-1].reshape(-1)[keep]
used,inv=np.unique(f,return_inverse=True); v=v[used]; f=inv.reshape(-1,4)
me=bpy.data.meshes.new("top"); me.vertices.add(len(v)); me.vertices.foreach_set("co",v.astype("f4").ravel()); me.loops.add(len(f)*4); me.loops.foreach_set("vertex_index",f.astype("i4").ravel()); me.polygons.add(len(f)); me.polygons.foreach_set("loop_start",np.arange(0,len(f)*4,4,dtype="i4")); me.polygons.foreach_set("loop_total",np.full(len(f),4,"i4"))
for m in (steel("fr",(.47,.56,.585),.26,"x",.30,.05,pits=.06),steel("wa",(.50,.59,.61),.22,None,.15,.02)): me.materials.append(m)
me.update(); me.polygons.foreach_set("material_index",tag); me.polygons.foreach_set("use_smooth",[True]*len(f)); me.update(); o=bpy.data.objects.new("top",me); grp("kit").objects.link(o); print("faces",len(f))
P=lambda pts:[(x*u,y*u) for x,y in pts]
o=P(rr(x0+.4,-H/2+.4,x1-.4,H/2-.4,10.6)); bevelled("bk",o,5*u,"kit",M["black"],.3*u,1,holes=(P([(b+.5,d-g),(b-g,d+.5),(a+g,d+.5),(a-.5,d-g),(a-.5,c+g),(a+g,c-.5),(b-g,c-.5),(b+.5,c+g)]),),z=0)
bevelled("sd",P(rr(x0+3,-H/2+3,x1-3,H/2-3,9)),14*u,"kit",M["black"],.3*u,1,holes=(P([(b+3,d-g),(b-g,d+3),(a+g,d+3),(a-3,d-g),(a-3,c+g),(a+g,c-3),(b-g,c-3),(b+3,c+g)]),P(rr(x1-237,-28,x1-19,28,9)),P(rr(x0+6,-40,x0+103,40,8))),z=5*u)
for q,(bx,by) in enumerate([(x0+13.5,35.5),(x0+13.5,-35.5),(x0+97,35.5),(x0+97,-35.5),(x1-12.5,36.5),(x1-12.5,-36.5),(x1-243,36.5),(x1-243,-36.5)]): bolt(f"b{q}",bx,by,T,5.4,[.35,1.2,-.5,.85,.1,.7,-.3,1.0][q])
floor=P(rr(x0+8,-38,x0+101,38,6))
if what=="steel":
    bevelled("fl",floor,.4*u,"kit",plain("fl",(.003,.010,.009),.30),.05*u,1,z=(T-DEEP)*u); catch(0); room(W,H,1.35)
else:
    # White, and the page gives it its colour. The room is out.
    bevelled("fl",floor,.4*u,"kit",glow("fl",(1,1,1),1.0),.05*u,1,z=(T-DEEP)*u); world(0); S.view_settings.view_transform="Standard"
look(W,H,14)
if what=="light": S.render.use_border=True; S.render.border_min_x=0; S.render.border_max_x=.10; S.render.border_min_y=0; S.render.border_max_y=1
_set=S.view_settings
render(out,spp,alpha=what=="steel") if what=="steel" else None
if what=="light":
    render.__globals__["S"]=S; import types
    code=open("model.py").read(); i=code.index("def render("); j=code.index("def seat("); exec(code[i:j].replace('S.view_settings.view_transform="AgX"','S.view_settings.view_transform="Standard"').replace('S.view_settings.look="AgX - High Contrast"','S.view_settings.look="None"'),globals()); render(out,spp,alpha=False)
