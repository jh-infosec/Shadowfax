"""The dashboard's housings (v1.62), cut from the sign-in panel's own steel, at
its scale and under its lights: the cases, a plain key, a severity lamp, and the
sheet and the weave behind them. The bar has its own file (bar.py). CSS keeps
the corners and stretches the sides, so what wear there is sits where it may
stretch a little. Lengths are in the page's pixels, 260 to a ring radius."""
import sys
from model import *
from bolt import bolt
what,px,spp,out=sys.argv[1],float(sys.argv[2]),int(sys.argv[3]),sys.argv[4]
u=1/260
def lens(w,h,pad=0):
    w,h=(w+2*pad)*u,(h+2*pad)*u; c=bpy.data.cameras.new("c"); o=bpy.data.objects.new("c",c); COL.objects.link(o); S.camera=o; c.sensor_width=36; c.lens=36*D/max(w,h); o.location=(0,0,D); S.render.resolution_x=round(w/u*px); S.render.resolution_y=round(h/u*px); S.render.resolution_percentage=100
def catch(z=0.0,s=20):
    m=bpy.data.meshes.new("catch"); m.from_pydata([(-s,-s,z),(s,-s,z),(s,s,z),(-s,s,z)],[],[(0,1,2,3)]); add("catch",m,"kit",plain("cwh",(.5,.5,.5),.8)).is_shadow_catcher=True
def room(w,h,face=1.0,warm=1.0):
    """The sign-in's lights, moved over the part. A flat face mirrors what hangs by the lens: one soft sheet, brighter to the left, with darker gaps in it."""
    W,H=w*u,h*u; world(.022)
    area("key",(-W*.5-1.2,H*.5+3.6,3.6),(0,0,0),1.7,.8,(.80,.95,1.0),190); area("graze",(-W*.5-4,H*.5+2.6,2.6),(-W*.2,0,0),1.2,2.0,(.66,.90,.96),110); area("rim",(0,-H*.5-4,2.2),(0,0,.1),2.6,.35,(.50,.95,.90),18); area("warm",(W*.5+2.8,.7,1.6),(W*.4,0,.1),.5,1.7,(1.0,.52,.24),64*warm)
    def sheet(n,x0,x1,y0,y1,co,pw,tex=.45):
        k=card(n,((x0+x1)/2,(y0+y1)/2,8.7),((x0+x1)/2,(y0+y1)/2,0),x1-x0,y1-y0,co,1); k.data.materials[0]=soft(n,co,pw,.55,1,tex); k.visible_diffuse=False
    X,Y=W+.9,H+.5
    sheet("a",-X,-X*.42,-Y,Y,(.80,.95,1),1.30*face); sheet("b",-X*.38,X*.12,-Y,Y,(.72,.91,.97),.86*face); sheet("c",X*.16,X*.60,-Y,Y,(.72,.90,.95),.66*face); sheet("d",X*.63,X,-Y,Y,(.86,.86,.84),.58*face)
    card("softtop",(0,H*.5+3.1,2.6),(0,0,.1),W+2.4,.34,(.80,.95,1),7.0); card("softleft",(-W*.5-2.6,.8,2.0),(-W*.4,0,.1),.28,1.7,(.70,.92,1),4.6); card("softright",(W*.5+2.4,.5,1.4),(W*.4,0,.1),.34,1.3,(1,.54,.26),5.0*warm); card("low",(0,-H*.5-2.5,1.5),(0,0,.1),W+1.4,.12,(.55,1,.9),2.4)
def P(pts): return [(x*u,y*u) for x,y in pts]
def cham(x0,y0,x1,y1,c):
    """A square hole with its corners cut."""
    return [(x1,y1-c),(x1-c,y1),(x0+c,y1),(x0,y1-c),(x0,y0+c),(x0+c,y0),(x1-c,y0),(x1,y0+c)]
def case(w,h,e,bite=0,tab=0,r=12):
    """The sign-in panel's outline at any size: `bite` cut out of each side, `tab` hanging from the top."""
    x0,x1,y0,y1=-w/2,w/2,-h/2,h/2; n=9; R=rrect(x0,y0,x1,y1,r,8); tr,tl,bl,br=R[:n],R[n:2*n],R[2*n:3*n],R[3*n:]; b=e*.52; bh=h*.12
    left=[(x0,bh),(x0+b,bh-b),(x0+b,-bh+b),(x0,-bh)] if bite else []; right=[(x1,-bh),(x1-b,-bh+b),(x1-b,bh-b),(x1,bh)] if bite else []
    I=rrect(x0+e,y0+e,x1-e,y1-e,9,8); itr,itl,ibl,ibr=I[:n],I[n:2*n],I[2*n:3*n],I[3*n:]; top=[(tab[1]+tab[2],y1-e),(tab[1],y1-e-tab[2]),(tab[0],y1-e-tab[2]),(tab[0]-tab[2],y1-e)] if tab else []
    return P(tr+tl+left+bl+br+right),P(itr+top+itl+ibl+ibr)
fr=steel("fr",(.47,.56,.585),.26,"x",.30,.05,pits=.06); fy=M["frame"]
if what in ("casew","caset","caseo","caseb"):
    W,H,e,bite,tab={"casew":(1130,470,17,1,(-250,-20,8)),"caset":(268,770,17,1,(-46,46,8)),"caseo":(1130,176,17,0,0),"caseb":(420,520,17,1,(-90,40,8))}[what]
    o,i=case(W,H,e,bite,tab); d=.075; bevelled("f",o,d,"kit",fr,.010,5,holes=(i,),z=.03); bevelled("bk",o,.028,"kit",M["black"],.004,1,holes=(i,),z=0)
    for sx in (-1,1):
        for sy in (-1,1): bolt(f"s{sx}{sy}",sx*(W/2-e*.66),sy*(H/2-e*.66),.105*260,5.4,.4+sx*.5+sy*.27)
    catch(0); room(W,H,1.35); lens(W,H,14)
if what=="key":
    # Dark brushed steel with a front edge, as SIGN IN is: a cap standing out of its slot, seen from a little below.
    W,H=210,48; m=steel("cap",(.20,.235,.25),.27,"x",.08,.05,pits=-1,scratch=.35); bevelled("k",P(rrect(-W/2,-H/2,W/2,H/2,6,6)),.115,"kit",m,.009,6,z=.0); room(W*2.2,H*3,1.25,.6); lens(W,H,16)
    S.camera.location=(0,-2.5,D); S.camera.rotation_euler=(atan2(2.5,D),0,0); area("front",(0,-3.2,1.2),(0,0,0),3.0,.5,(.55,.85,.86),26)
if what=="sheet":
    # The same steel, flat, for a table's head and a card's title.
    W,H=600,40; m=steel("cap",(.20,.235,.25),.27,"x",.08,.05,pits=-1,scratch=.5); bevelled("k",P(rrect(-W/2-90,-H/2-90,W/2+90,H/2+90,6,6)),.05,"kit",m,.009,3,z=0); room(W,H*3,1.25,.5); lens(W,H,0)
if what=="weave":
    # A tile of the panel's carbon: four by four tows is 16.12 pixels; eight across, and as many down.
    W=H=8*.062/u; bevelled("k",P(rrect(-W,-H,W,H,6,6)),.01,"kit",M["twill"],.001,1,z=0); world(.05); card("all",(0,0,8.7),(0,0,0),30,30,(.75,.95,1),.35); area("key",(-6,9,14),(0,0,0),6,6,(.80,.95,1.0),420); lens(W,H,0); S.camera.data.type="ORTHO"; S.camera.data.ortho_scale=W*u
if what.startswith("lamp"):
    co={"c":(1,.012,.03),"h":(1,.20,.006),"m":(1,.62,.0),"l":(.03,.36,1),"i":(.32,.42,.46)}[what[-1]]; W,H=104,30; rim=steel("rim",(.12,.145,.155),.26,"x",.1,.05,pits=-1,scratch=.3)
    bevelled("r",P(rrect(-W/2,-H/2,W/2,H/2,8,8)),.05,"kit",rim,.010,5,holes=(P(rrect(-W/2+4,-H/2+4,W/2-4,H/2-4,5,8)),),z=0)
    m,t,o2=nodes("lens"); p=N(t,"ShaderNodeBsdfPrincipled"); L(t,p.outputs[0],o2.inputs[0]); p.inputs["Base Color"].default_value=(co[0]*.5,co[1]*.5,co[2]*.5,1); p.inputs["Roughness"].default_value=.16; p.inputs["Coat Weight"].default_value=1; p.inputs["Coat Roughness"].default_value=.04; p.inputs["Emission Color"].default_value=(*co,1)
    g=N(t,"ShaderNodeNewGeometry"); sp=N(t,"ShaderNodeSeparateXYZ"); L(t,g.outputs["Position"],sp.inputs[0]); mr=N(t,"ShaderNodeMapRange"); mr.inputs["From Min"].default_value=H/2*u; mr.inputs["From Max"].default_value=-H/2*u; mr.inputs["To Min"].default_value=.16; mr.inputs["To Max"].default_value=1.05; L(t,sp.outputs[1],mr.inputs[0]); L(t,mr.outputs[0],p.inputs["Emission Strength"])
    bevelled("l",P(rrect(-W/2+4.4,-H/2+4.4,W/2-4.4,H/2-4.4,5,8)),.044,"kit",m,.014,8,z=0); room(W*2,H*3,.55,.4); catch(0); lens(W,H,6)
render(out,spp)
