"""The room the dashboard's housings hang in (v1.57): the wall, its plates and
pipes, and the cables that feed them. 1 unit is 100 pixels."""
import sys
from model import *
what,px,spp,out=sys.argv[1],float(sys.argv[2]),int(sys.argv[3]),sys.argv[4]
def lens(w,h,dist=7.0,y=0.0):
    """Perspective, centred: the picture is exactly w by h at z=0 all the same."""
    c=bpy.data.cameras.new("c"); o=bpy.data.objects.new("c",c); COL.objects.link(o); S.camera=o; big=max(w,h); c.sensor_width=36; c.lens=36*dist/big; o.location=(0,y,dist); c.shift_y=-y/big; S.render.resolution_x=round(w*px); S.render.resolution_y=round(h*px); S.render.resolution_percentage=100
def catch(z=0.0,size=30):
    """What's behind, there only for the shadows that fall on it."""
    m=bpy.data.meshes.new("catch"); m.from_pydata([(-size,-size,z),(size,-size,z),(size,size,z),(-size,size,z)],[],[(0,1,2,3)]); o=add("catch",m,"kit",plain("cw",(.5,.5,.5),.8)); o.is_shadow_catcher=True; return o
def sun(strength=2.6,ang=.22,rx=-.62,ry=-.42):
    l=bpy.data.lights.new("sun","SUN"); l.energy=strength; l.angle=ang; l.color=(.84,.96,1); o=bpy.data.objects.new("sun",l); COL.objects.link(o); o.rotation_euler=(rx*-1 if False else -.0,0,0); o.rotation_euler=Vector((.26,-.46,-1.0)).to_track_quat("-Z","Y").to_euler()
def ortho(w,h):
    c=bpy.data.cameras.new("c"); o=bpy.data.objects.new("c",c); COL.objects.link(o); S.camera=o; c.type="ORTHO"; c.ortho_scale=max(w,h); o.location=(0,0,6); S.render.resolution_x=round(w*px); S.render.resolution_y=round(h*px); S.render.resolution_percentage=100
def light(sky=1.25,warm=1.0,strips=0,gain=1.0,lamp=170):
    """A flat face mirrors what's above it and a bevel what's to its side: bright over the top, black, then a little teal from below."""
    world(.012); card("sky",(0,.6,7.5),(0,0,0),9,2.6,(.80,.95,1),sky); card("top",(0,5.5,3.4),(0,0,0),14,1.6,(.82,.96,1),8.5); card("low",(0,-5.5,2.2),(0,0,0),14,.6,(.30,1,.84),1.5)
    card("left",(-8,1,2.6),(0,0,0),.8,5,(.72,.93,1),3.4); card("right",(8,.6,2.0),(0,0,0),.8,5,(1,.58,.30),3.0*warm); area("key",(-2.4,4.2,4.2),(0,0,0),1.6,.8,(.84,.96,1),lamp)
    for i in range(strips): card(f"st{i}",(-5+i*10/max(1,strips-1)+hsh(i,3)*.8,hsh(i,5)*2-1,7.2),(0,0,0),.25+.5*hsh(i,7),4,(.82,.95,1),(1.6+2.2*hsh(i,9))*gain)
fr=steel("fr",(.50,.57,.595),.23,"x",.75,.09,pits=.42,scratch=1.6,wave=.30,rust=.75)
dark=steel("dark",(.20,.228,.24),.27,"x",.42,.09,pits=.24,scratch=1.8,wave=.30,rust=.8); key=steel("key",(.50,.585,.605),.25,"x",.05,.06,pits=-1,scratch=1.2,wave=.12); dk=steel("dk",(.155,.18,.19),.28,"x",.05,.06,pits=-1,scratch=1.2,wave=.12)
lip=steel("lip",(.075,.09,.095),.30,None,.4,.05); bolt=steel("bolt",(.62,.68,.70),.20,None,.3,.05,scratch=.4)
def rivet(x,y,z,r=.017): lathe(f"rv{x:.2f}{y:.2f}",[(r*1.5,0),(r*1.45,.002),(r*1.05,.003),(r,.007),(r*.8,.0125),(r*.45,.0155),(0,.0165)],"kit",bolt,28,(x,y,z)); 
def hexbolt(x,y,z,r):
    lathe(f"w{x:.2f}{y:.2f}",[(r*1.75,0),(r*1.75,.008),(r*1.62,.013),(r*1.1,.013)],"kit",M["part"],48,(x,y,z)); lathe(f"wg{x:.2f}{y:.2f}",[(r*2.0,.0012),(r*1.6,.0012)],"kit",M["black"],40,(x,y,z))
    a0=hsh(int(x*10),int(y*10))*1.0; o=bevelled(f"h{x:.2f}{y:.2f}",[(r*cos(a0+i/6*tau),r*sin(a0+i/6*tau)) for i in range(6)],.034,"kit",bolt,.005,3,z=.011); o.location.x=x; o.location.y=y; o.location.z=z+.011+.017
    c=[(r*.42*cos(i/6*tau),r*.42*sin(i/6*tau)) for i in range(6)]; o=bevelled(f"hs{x:.2f}{y:.2f}",c,.003,"kit",M["black"],.0005,1,z=0); o.location=(x,y,z+.0462)
def groove(x0,y0,x1,y1,z,w=.007): bevelled(f"g{x0:.2f}{y0:.2f}{x1:.2f}",rrect(min(x0,x1)-w,min(y0,y1)-w,max(x0,x1)+w,max(y0,y1)+w,w*.8,3),.004,"kit",M["black"],.001,1,z=z)
if what=="room":
    # What the panels hang in front of: the wall, its plates and pipes, and the cables that feed them.
    W,H=19.2,10.8; wl=image_mat("rw",None,"wall_h.png",1/.10,.50,.10,.25,.30,(.020,.034,.037)); pl=steel("rp",(.060,.078,.083),.40,"x",.7,.10,pits=.3,scratch=1.2,wave=.2,rust=.6)
    m=bpy.data.meshes.new("bk"); m.from_pydata([(-14,-9,-.12),(14,-9,-.12),(14,9,-.12),(-14,9,-.12)],[],[(0,1,2,3)]); add("bk",m,"kit",wl)
    xs=[-10.5,-6.6,-3.4,.2,3.3,6.4,10.5]; ys=[-6.2,-2.9,.55,3.2,6.2]
    for a in range(6):
        for b in range(4):
            if hsh(a,b+3)<.30: continue
            X0,X1,Y0,Y1=xs[a]+.035,xs[a+1]-.035,ys[b]+.035,ys[b+1]-.035; bevelled(f"p{a}{b}",rrect(X0,Y0,X1,Y1,.05,5),.10,"kit",pl,.02,4,z=-.10); [hexbolt(x,y,.001,.042) for x in(X0+.16,X1-.16) for y in(Y0+.16,Y1-.16)]
    def run(n,pts,r,kind,z):
        P=[]; 
        for i in range(len(pts)-1):
            p0,p1,p2,p3=(Vector((*pts[max(0,min(len(pts)-1,i+d))],0)) for d in(-1,0,1,2))
            for q in range(24): u=q/24; P.append(tuple(.5*((2*p1)+(-p0+p2)*u+(2*p0-5*p1+4*p2-p3)*u*u+(-p0+3*p1-3*p2+p3)*u**3)+Vector((0,0,z))))
        if kind=="braid": braid(n,P,r,"cables")
        elif kind=="pipe": tube(n,P,r,"cables",pl,10)
        else:
            R0=resample(P,.004); tube(n+"c",R0[::8],r*.86,"cables",M["black"],4); seg=r*3.8; k=int(len(R0)*.004/seg)
            for i in range(k):
                i0=int(i*seg/.004); i1=int(((i+1)*seg-r*.22)/.004)
                if i1>=len(R0): break
                a,b=R0[i0],R0[i1]; ln=(b-a).length; lathe_on(f"{n}{i}",[(r*.8,0),(r-.006,0),(r,.006),(r,ln-.006),(r-.006,ln),(r*.8,ln)],a,b-a,"cables",M["sleeve"],24)
                if hsh(i,int(abs(pts[0][0])*7))<.36: mm=(a+b)/2; d=(b-a).normalized(); tube(f"{n}l{i}",[mm-d*ln*.24+Vector((0,0,r*.985)),mm+d*ln*.24+Vector((0,0,r*.985))],r*.066,"cables",M["led"],2)
    run("a",[(1.2,6),(1.35,4.4),(1.9,3.0),(2.1,1.2),(1.6,-1.5),(1.9,-6)],.085,"seg",.16); run("b",[(3.6,6),(3.4,4.5),(3.0,3.2),(3.25,1.3),(3.6,-1.2),(3.2,-6)],.10,"braid",.20); run("c",[(5.6,6),(6.0,4.6),(6.7,3.3),(6.35,1.0),(6.6,-2),(6.2,-6)],.085,"seg",.16); run("d",[(8.0,6),(7.7,4.6),(8.1,3.1),(8.6,1.2),(8.2,-1.4),(8.6,-6)],.11,"braid",.22)
    run("e",[(-7.2,1.75),(-4,1.62),(-1,1.78),(3,1.60),(6.5,1.76),(10,1.62)],.075,"seg",.36); run("f",[(-7.2,.98),(-3,1.10),(1,.94),(5,1.08),(10,.96)],.085,"braid",.36); run("g",[(9.32,6),(9.40,3),(9.28,0),(9.42,-3),(9.30,-6)],.075,"seg",.30); run("h",[(-6.92,6),(-6.98,2),(-6.90,-2),(-6.98,-6)],.07,"braid",.30)
    run("p1",[(-2.6,6),(-2.6,-6)],.17,"pipe",.05); run("p2",[(4.6,6),(4.6,-6)],.13,"pipe",.02)
    world(.006); sun(1.0); area("k1",(-3.5,7,5),(-1,2.5,0),2.6,1.2,(.72,.92,1),620); area("k2",(11.5,1,3.4),(7,1,0),1.2,4,(1,.50,.20),330); area("k3",(3.0,3.9,2.4),(4.4,3.0,0),.8,.5,(.30,1,.80),42); area("k4",(-6,-5.5,3),(-3,-3,0),2,.6,(.3,.9,.8),40)
    card("s1",(-3,6,6),(0,1,0),7,.7,(.8,.95,1),2.5); card("s2",(9,1,5),(5,1,0),.8,6,(1,.6,.3),2.0); lens(W,H,16,0)
render(out,spp)
