"""The app's icon (v1.62): the mark cut through a square of the bar's dark steel,
with its light on. A picture of the steel and one of the light under it, as the
bar is made; desktop/make_icons.py puts them together.
    python icon.py steel|light PX SAMPLES FILE [round]
With `round` it's a disc without bolts, for the README's banner (v1.69), where
the eye sits in the machine."""
import sys
import numpy as np
from scipy.ndimage import distance_transform_edt as edt, gaussian_filter as blur
from PIL import Image, ImageDraw
from mark import mark, outlines
from model import *
from bolt import bolt
what,px,spp,out=sys.argv[1],float(sys.argv[2]),int(sys.argv[3]),sys.argv[4]; disc="round" in sys.argv[5:]
u=1/260; N=112; T=30.0; DEEP=7.0; Q,SS=9,2; k=Q*SS; E=N/2+4
src=open("console.py").read(); exec(src[src.index("def lens("):src.index("def P(pts)")].replace("def lens(","def look("),globals())
def sdf(polys):
    w=round(2*E*k); im=Image.new("1",(w,w)); d=ImageDraw.Draw(im)
    for p in polys: d.polygon([((x+E)*k,(E-y)*k) for x,y in p],fill=1)
    m=np.asarray(im); d=blur(((edt(m)-edt(~m))/k).astype("f4"),k*.10); return d.reshape(w//SS,SS,w//SS,SS).mean((1,3))
def roll(d,r): t=np.clip(d,0,r); return np.where(d<=0,99,r-np.sqrt(np.maximum(0,r*r-(r-t)**2)))
s=sdf([[(x*1.24,y*1.24) for x,y in p] for p in outlines(mark(6.6,7.6).buffer(.8))]); z=T-roll(sdf([rrect(-N/2,-N/2,N/2,N/2,N/2-.01 if disc else 21,64 if disc else 16)]),5.0)
R=1.7; z=z-np.where(s>0,np.where(s<R,R-np.sqrt(np.maximum(0,R*R-np.clip(s,0,R)**2)),99),0); tag=((s>.02)&(s<R+.3)).astype("i4")
h=z.shape[0]; c=-E+(np.arange(h)+.5)/Q; XX,YY=np.meshgrid(c,-c); v=np.dstack([XX*u,YY*u,np.maximum(z,T-DEEP-1)*u]).reshape(-1,3); idx=np.arange(h*h).reshape(h,h); f=np.stack([idx[1:,:-1],idx[1:,1:],idx[:-1,1:],idx[:-1,:-1]],-1).reshape(-1,4)
low=np.maximum.reduce([z[1:,:-1],z[1:,1:],z[:-1,1:],z[:-1,:-1]]).reshape(-1); keep=low>T-DEEP; f=f[keep]; tag=tag[:-1,:-1].reshape(-1)[keep]; used,inv=np.unique(f,return_inverse=True); v=v[used]; f=inv.reshape(-1,4)
me=bpy.data.meshes.new("top"); me.vertices.add(len(v)); me.vertices.foreach_set("co",v.astype("f4").ravel()); me.loops.add(len(f)*4); me.loops.foreach_set("vertex_index",f.astype("i4").ravel()); me.polygons.add(len(f)); me.polygons.foreach_set("loop_start",np.arange(0,len(f)*4,4,dtype="i4")); me.polygons.foreach_set("loop_total",np.full(len(f),4,"i4"))
for m in (steel("fr",(.070,.086,.092),.30,"x",.14,.04,pits=.01,scratch=.3),steel("wa",(.70,.78,.80),.20,None,.05,.0,pits=0,scratch=0)): me.materials.append(m)
me.update(); me.polygons.foreach_set("material_index",tag); me.polygons.foreach_set("use_smooth",[True]*len(f)); me.update(); grp("kit").objects.link(bpy.data.objects.new("top",me))
bevelled("sd",[(x*u,y*u) for x,y in rrect(-N/2+5,-N/2+5,N/2-5,N/2-5,N/2-5.01 if disc else 17,64 if disc else 16)],16*u,"kit",M["black"],.3*u,1,z=0)
for q,(x,y) in enumerate(() if disc else ((-1,1),(1,1),(-1,-1),(1,-1))): bolt(f"b{q}",x*(N/2-14),y*(N/2-14),T,5.4,[.35,1.2,-.5,.85][q])
sq=[(x*u,y*u) for x,y in (rrect(-43.5,-30,43.5,30,6) if disc else rrect(-N/2+7,-35,N/2-7,35,6))]
if what=="steel": bevelled("fl",sq,.4*u,"kit",plain("fl",(.003,.010,.009),.30),.05*u,1,z=(T-DEEP)*u); room(N,N,1.35); look(N,N,2); render(out,spp)
else:
    bevelled("fl",sq,.4*u,"kit",glow("fl",(1,1,1),1.0),.05*u,1,z=(T-DEEP)*u); world(0); look(N,N,2); code=open("model.py").read(); i=code.index("def render("); j=code.index("def seat("); exec(code[i:j].replace('S.view_settings.view_transform="AgX"','S.view_settings.view_transform="Standard"').replace('S.view_settings.look="AgX - High Contrast"','S.view_settings.look="None"'),globals()); render(out,spp,alpha=False)
