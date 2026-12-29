"""The bar along the top (v1.62), as a machined surface: a height for every
fraction of a pixel, so its edges roll and the mark's walls stand straight. In
two parts, since the mark wants a finer grid: `rest` is the whole bar without
it, and `eye` the end the mark is cut into, dark steel with a seam (v1.66.2);
pack.py puts the one on the other. `steel` is how the room lights it, `light`
only the light from under the mark, `shade` the plate's shadow on what's under
it. The page runs the liquid through the last two (Mark.jsx).
    python bar.py rest|eye steel|light|shade PX SAMPLES FILE         needs scipy, shapely, pillow"""
import sys
import numpy as np
from scipy.ndimage import distance_transform_edt as edt, gaussian_filter as blur
from PIL import Image, ImageDraw
from mark import mark, outlines
from model import *
from bolt import bolt
part,what,px,spp,out=sys.argv[1],sys.argv[2],float(sys.argv[3]),int(sys.argv[4]),sys.argv[5]; eye=part=="eye"
u=1/260; W,H=1390,98; x0,x1=-W/2,W/2; T=30.0; DEEP=6.0; cx=x0+54.5
src=open("console.py").read(); exec(src[src.index("def lens("):src.index("def P(pts)")].replace("def lens(","def look("),globals())
Q,SS=(9 if eye else 4),2; k=Q*SS; X0,X1,Y0,Y1=x0-6,(x0+134 if eye else x1+6),-55,55
def sdf(polys,xa=X0,xb=X1):
    """How far inside (+) or outside (-) an outline, in pixels."""
    w,h=round((xb-xa)*k),round((Y1-Y0)*k); im=Image.new("1",(w,h)); d=ImageDraw.Draw(im)
    for p in polys: d.polygon([((x-xa)*k,(Y1-y)*k) for x,y in p],fill=1)
    m=np.asarray(im); d=((edt(m)-edt(~m))/k).astype("f4"); d=blur(d,k*.05); return d.reshape(h//SS,SS,w//SS,SS).mean((1,3))
rr=lambda a,b,c,d,r: rrect(a,b,c,d,r,10)
def roll(d,r): t=np.clip(d,0,r); return np.where(d<=0,99,r-np.sqrt(np.maximum(0,r*r-(r-t)**2)))
a,b,c,d=x0+108,x1-252,-37,37; g=13
plate=sdf([rr(x0,-H/2,x1,H/2,11)]); well=sdf([[(b,d-g),(b-g,d),(a+g,d),(a,d-g),(a,c+g),(a+g,c),(b-g,c),(b,c+g)]]); slot=sdf([rr(x1-234,-25,x1-22,25,7)])
z=T-roll(plate,3.0)-roll(-well,3.0)-roll(-slot,2.4); tag=np.zeros(z.shape,"i4"); FLOOR=99.
if eye:
    # One clean edge, a narrow round-over, and then straight down. The end of the bar is a piece of its own, with a fine seam.
    t=sdf([[(cx+x*1.02,y*1.02) for x,y in p] for p in outlines(mark().buffer(1/1.02))]); R=1.3; z=z-np.where(t>0,np.where(t<R,R-np.sqrt(np.maximum(0,R*R-np.clip(t,0,R)**2)),FLOOR),0)
    xc=X0+(np.arange(z.shape[1])+.5)/Q; tag[:,xc<x0+105.2]=1; z=z-np.where(np.abs(xc-(x0+105.2))<.35,1.2,0)[None,:]; tag=np.where((t>.02)&(t<R+.3),2,tag)
hh,ww=z.shape; yy=Y1-(np.arange(hh)+.5)/Q; xx=X0+(np.arange(ww)+.5)/Q; XX,YY=np.meshgrid(xx,yy)
v=np.dstack([XX*u,YY*u,np.maximum(z,T-DEEP-1)*u]).reshape(-1,3); idx=np.arange(hh*ww).reshape(hh,ww); f=np.stack([idx[1:,:-1],idx[1:,1:],idx[:-1,1:],idx[:-1,:-1]],-1).reshape(-1,4)
low=np.maximum.reduce([z[1:,:-1],z[1:,1:],z[:-1,1:],z[:-1,:-1]]).reshape(-1); keep=low>T-DEEP; f=f[keep]; tag=tag[:-1,:-1].reshape(-1)[keep]
used,inv=np.unique(f,return_inverse=True); v=v[used]; f=inv.reshape(-1,4)
me=bpy.data.meshes.new("top"); me.vertices.add(len(v)); me.vertices.foreach_set("co",v.astype("f4").ravel()); me.loops.add(len(f)*4); me.loops.foreach_set("vertex_index",f.astype("i4").ravel()); me.polygons.add(len(f)); me.polygons.foreach_set("loop_start",np.arange(0,len(f)*4,4,dtype="i4")); me.polygons.foreach_set("loop_total",np.full(len(f),4,"i4"))
for m in (steel("fr",(.47,.56,.585),.26,"x",.30,.05,pits=.06),steel("dk",(.040,.050,.054),.30,"x",.12,.03,pits=0,scratch=.25),steel("wa",(.70,.78,.80),.20,None,.05,.0,pits=0,scratch=0)): me.materials.append(m)
me.update(); me.polygons.foreach_set("material_index",tag); me.polygons.foreach_set("use_smooth",[True]*len(f)); me.update(); o=bpy.data.objects.new("top",me); grp("kit").objects.link(o); print("faces",len(f))
P=lambda pts:[(x*u,y*u) for x,y in pts]
o=P(rr(x0+.4,-H/2+.4,x1-.4,H/2-.4,10.6)); bevelled("bk",o,5*u,"kit",M["black"],.3*u,1,holes=(P([(b+.5,d-g),(b-g,d+.5),(a+g,d+.5),(a-.5,d-g),(a-.5,c+g),(a+g,c-.5),(b-g,c-.5),(b+.5,c+g)]),),z=0)
bevelled("sd",P(rr(x0+3,-H/2+3,x1-3,H/2-3,9)),14*u,"kit",M["black"],.3*u,1,holes=(P([(b+3,d-g),(b-g,d+3),(a+g,d+3),(a-3,d-g),(a-3,c+g),(a+g,c-3),(b-g,c-3),(b+3,c+g)]),P(rr(x1-237,-28,x1-19,28,9)),P(rr(x0+6,-40,x0+103,40,8))),z=5*u)
for q,(bx,by) in enumerate([(x0+13.5,35.5),(x0+13.5,-35.5),(x0+97,35.5),(x0+97,-35.5),(x1-12.5,36.5),(x1-12.5,-36.5),(x1-243,36.5),(x1-243,-36.5)]): bolt(f"b{q}",bx,by,T,5.4,[.35,1.2,-.5,.85,.1,.7,-.3,1.0][q])
def lamp(power):
    """Up and to the left of the mark, wide enough that a shadow starts sharp and ends soft."""
    area("mk",(cx*u-1.15,1.45,3.2),(cx*u,0,0),1.0,.8,(.86,.96,1.0),power)
floor=P(rr(x0+8,-38,x0+101,38,6))
if what=="steel":
    bevelled("fl",floor,.4*u,"kit",plain("fl",(.003,.010,.009),.30),.05*u,1,z=(T-DEEP)*u); catch(0); room(W,H,1.25); lamp(14)
elif what=="shade":
    # Plain white under it, and only the lamp: its shadow, as it falls.
    bevelled("fl",floor,.4*u,"kit",plain("fl",(.8,.8,.8),1.0,spec=0),.05*u,1,z=(T-DEEP)*u); world(.16,(1,1,1)); lamp(60); S.view_settings.view_transform="Standard"
else:
    # White, and the page gives it its colour. The room is out.
    bevelled("fl",floor,.4*u,"kit",glow("fl",(1,1,1),1.0),.05*u,1,z=(T-DEEP)*u); world(0); S.view_settings.view_transform="Standard"
look(W,H,14)
if eye: S.render.use_border=True; S.render.border_min_x=0; S.render.border_max_x=.10; S.render.border_min_y=0; S.render.border_max_y=1
_set=S.view_settings
render(out,spp,alpha=what=="steel") if what=="steel" else None
if what in("light","shade"):
    render.__globals__["S"]=S; import types
    code=open("model.py").read(); i=code.index("def render("); j=code.index("def seat("); exec(code[i:j].replace('S.view_settings.view_transform="AgX"','S.view_settings.view_transform="Standard"').replace('S.view_settings.look="AgX - High Contrast"','S.view_settings.look="None"'),globals()); render(out,spp,alpha=False)
