"""The dashboard's parts (v1.57): a panel's frame, the beam along the top, a
sheet of worn steel, a slot for a field, the keys, the severity lamps and the
cable a card hangs from. Each is seen from a lens above its middle, so a deep
frame shows its inner walls, and still the same width all along a side: CSS
can put it to any size, corners as they are, sides in lengths (border-image).
Their shadows are caught with them. 1 unit is 100 pixels."""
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
if what=="frame":
    # Deep: a heavy bezel standing off the wall, the glass far down inside it.
    W,H=6,4; M0=.40; t=.17; k=.36; g=.13; Z=.62; hx,hy=W/2,H/2
    o=rrect(-hx,-hy,hx,hy,.085,8); x0,x1,y0,y1=-hx+t,hx-t,-hy+t,hy-t
    def inner(d): 
        X0,X1,Y0,Y1=x0+d,x1-d,y0+d,y1-d
        return [(X1-k,Y1),(X0+k,Y1),(X0+k-g,Y1-g),(X0+g,Y1-g),(X0+g,Y1-k+g),(X0,Y1-k),(X0,Y0+k),(X0+g,Y0+k-g),(X0+g,Y0+g),(X0+k-g,Y0+g),(X0+k,Y0),(X1-k,Y0),(X1-k+g,Y0+g),(X1-g,Y0+g),(X1-g,Y0+k-g),(X1,Y0+k),(X1,Y1-k),(X1-g,Y1-k+g),(X1-g,Y1-g),(X1-k+g,Y1-g)]
    bevelled("f",o,Z-.10,"kit",fr,.030,8,holes=(inner(0),),z=.10); top=Z+.0002
    wall=steel("wl",(.20,.235,.245),.32,None,.5,.10,pits=.2,scratch=.8)
    bevelled("w",[(a*1.012,b*1.018) for a,b in inner(0)],Z-.20,"kit",wall,.012,4,holes=(inner(.035),),z=.06); bevelled("w2",[(a*1.012,b*1.018) for a,b in inner(0)],.13,"kit",lip,.014,4,holes=(inner(.085),),z=0)
    led=inner(.060); tube("led",[(a,b,.150) for a,b in led],.0085,"kit",glow("kled",(.14,1,.78),1.5),3,cyclic=True)
    c=t*.54; e=.60
    for sy in(-1,1): groove(-hx+e,sy*(hy-c),hx-e,sy*(hy-c),top-.004,.010)
    for sx in(-1,1): groove(sx*(hx-c),-hy+e,sx*(hx-c),hy-e,top-.004,.010)
    for sx in(-1,1):
        for sy in(-1,1):
            groove(sx*(hx-.545),sy*(hy-.02),sx*(hx-.545),sy*(hy-t+.02),top-.004,.006); groove(sx*(hx-.02),sy*(hy-.545),sx*(hx-t+.02),sy*(hy-.545),top-.004,.006)
            q=t*.5+.075; hexbolt(sx*(hx-q),sy*(hy-q),top-.002,.050); rivet(sx*(hx-.46),sy*(hy-c),top-.001,.021); rivet(sx*(hx-c),sy*(hy-.46),top-.001,.021)
    catch(0); light(.42,strips=4,gain=.5,lamp=0); sun(1.5); lens(W+2*M0,H+2*M0,7.5)
if what=="beam":
    # A girder: a web of plates between two flanges, its underside and its shadow showing.
    W,H=16,.80; F=.30; y0=-H/2+.06
    bevelled("b",rrect(-W/2-1,y0,W/2+1,H/2+.4,.01,2),.30,"kit",dark,.018,5); bevelled("r",rrect(-W/2-1,y0-.02,W/2+1,y0+.115,.012,3),.62,"kit",fr,.030,8); bevelled("r2",rrect(-W/2-1,H/2-.07,W/2+1,H/2+.4,.012,3),.52,"kit",fr,.026,7)
    bevelled("sh",rrect(-W/2-1,y0+.125,W/2+1,y0+.150,.002,2),.306,"kit",M["black"],.001,1)
    for i in range(33): rivet(-W/2+.25+i*.485,y0+.050,.6195,.019)
    for x in(-5.35,-1.9,1.9,5.35): bevelled(f"rib{x}",rrect(x-.045,y0+.10,x+.045,H/2-.05,.012,3),.40,"kit",fr,.016,5); [rivet(x+d,y,.299,.018) for d in(-.12,.12) for y in(y0+.215,H/2-.155)]
    for sx in(-1,1):
        for y in(y0+.235,H/2-.19): hexbolt(sx*(W/2-.17),y,.299,.052)
    light(.20,strips=7,gain=.26,lamp=22); sun(.42); lens(W,H,9.0,-2.6)
if what=="plate":
    W,H=5,9; bevelled("p",rrect(-W/2-.2,-H/2-.2,W/2+.2,H/2+.2,.01,2),.1,"kit",steel("pl",(.185,.212,.222),.29,"x",.40,.10,pits=.16,scratch=2.2,wave=.20,rust=.7),.01,2); light(.30,strips=5,gain=.34,lamp=45); ortho(W,H)
if what=="strip":
    W,H=14,.6; bevelled("p",rrect(-W/2-.2,-H/2-.2,W/2+.2,H/2+.2,.01,2),.1,"kit",steel("ps",(.27,.305,.32),.26,"x",.32,.10,pits=.12,scratch=2.2,wave=.22,rust=.6),.01,2); light(.40,strips=9,gain=.40); ortho(W,H)
if what=="slot":
    W,H=3,.8; bevelled("s",rrect(-W/2+.02,-H/2+.02,W/2-.02,H/2-.02,.06,8),.05,"kit",dark,.012,5,holes=(rrect(-W/2+.066,-H/2+.066,W/2-.066,H/2-.066,.036,8),),z=.01); light(1.3); ortho(W,H)
if what in("key","dkey","dkeyin"):
    # A key that stands up off the plate, its edges worn bright. "in" is the same key pressed: most of it gone down.
    W,H=2.4,.72; down=what=="dkeyin"; h=.085 if down else .24
    bevelled("k",rrect(-W/2+.09,-H/2+.17,W/2-.09,H/2-.13,.06,8),h,"kit",key if what=="key" else dk,.030 if down else .045,8,z=.02); bevelled("ks",rrect(-W/2+.075,-H/2+.155,W/2-.075,H/2-.115,.07,8),.05,"kit",M["black"],.01,3)
    catch(0); light(.80 if what=="key" else .20 if down else .30,strips=3,gain=.7 if what=="key" else .10 if down else .16,lamp=30 if what=="key" else 9); sun(.9 if what=="key" else .10); lens(W,H,4.5,-1.3)
if what=="seat":
    # What a key sits in: a steel collar proud of the panel, and the well inside it.
    W,H=3.2,1.2; bevelled("c",rrect(-W/2+.10,-H/2+.14,W/2-.10,H/2-.10,.13,10),.16,"kit",fr,.035,8,holes=(rrect(-W/2+.215,-H/2+.255,W/2-.215,H/2-.215,.085,10),),z=0)
    bevelled("fl",rrect(-W/2+.17,-H/2+.20,W/2-.17,H/2-.17,.10,8),.012,"kit",plain("well2",(.006,.010,.011),.6),.002,2,z=0)
    for sx in(-1,1):
        for sy in(-1,1): pass
    catch(0); light(.42,strips=3,gain=.5,lamp=40); sun(1.2); lens(W,H,5.5,-1.0)
if what=="sign":
    # The nameplate: dark steel bolted to the beam, the name cut right through it, light behind.
    W,H=4.5,1.0; c=bpy.data.curves.new("nm","FONT"); c.body="SHADOWFAX"; c.font=bpy.data.fonts.load(HERE+"/tex/sora700.ttf"); c.size=.50; c.space_character=1.07; c.align_x="CENTER"; c.align_y="CENTER"; o=bpy.data.objects.new("nm",c); COL.objects.link(o); bpy.context.view_layer.update()
    bb=[Vector(b) for b in o.bound_box]; mx=(min(b.x for b in bb)+max(b.x for b in bb))/2; my=(min(b.y for b in bb)+max(b.y for b in bb))/2; k=(W-1.50)/(max(b.x for b in bb)-min(b.x for b in bb)); ox=.32
    # A solid plate, the letters taken out of it as a cutter would, and the cut edges broken.
    bpy.data.objects.remove(o); sg=steel("sg",(.115,.135,.143),.28,"x",.16,.09,pits=.03,scratch=1.8,wave=.22,rust=.6)
    def mesh(ob):
        me=bpy.data.meshes.new_from_object(ob.evaluated_get(bpy.context.evaluated_depsgraph_get())); n=bpy.data.objects.new(ob.name+"m",me); n.matrix_world=ob.matrix_world.copy(); grp("kit").objects.link(n); bpy.data.objects.remove(ob); return n
    pl=bevelled("plate",rrect(-W/2+.12,-H/2+.15,W/2-.12,H/2-.12,.12,10),.17,"kit",sg,.020,5,z=.03); bpy.context.view_layer.update(); pl=mesh(pl)
    f=bpy.data.curves.new("cut","FONT"); f.body="SHADOWFAX"; f.font=bpy.data.fonts.load(HERE+"/tex/sora700.ttf"); f.size=.50*k; f.space_character=1.07; f.align_x="CENTER"; f.align_y="CENTER"; f.extrude=.4; f.resolution_u=9
    cu=bpy.data.objects.new("cut",f); COL.objects.link(cu); cu.location=(ox-mx*k,.015-my*k,.1); bpy.context.view_layer.update(); cu=mesh(cu)
    b=pl.modifiers.new("b","BOOLEAN"); b.operation="DIFFERENCE"; b.solver="EXACT"; b.use_self=True; b.object=cu; cu.hide_render=True
    e=pl.modifiers.new("e","BEVEL"); e.width=.0035; e.segments=2; e.limit_method="ANGLE"; e.angle_limit=1.0; e.use_clamp_overlap=True
    m,t2,o2=nodes("lt"); em=N(t2,"ShaderNodeEmission"); ge=N(t2,"ShaderNodeNewGeometry"); sp2=N(t2,"ShaderNodeSeparateXYZ"); L(t2,ge.outputs["Position"],sp2.inputs[0]); cr=N(t2,"ShaderNodeValToRGB"); r1=N(t2,"ShaderNodeMapRange"); r1.inputs["From Min"].default_value=-.24; r1.inputs["From Max"].default_value=.24; L(t2,sp2.outputs[1],r1.inputs[0]); L(t2,r1.outputs[0],cr.inputs[0]); cr.color_ramp.elements[0].color=(.34,1,.80,1); cr.color_ramp.elements[1].color=(.03,.80,.54,1); L(t2,cr.outputs[0],em.inputs[0]); em.inputs[1].default_value=2.5; L(t2,em.outputs[0],o2.inputs[0])
    bevelled("bk",rrect(-W/2+.2,-H/2+.25,W/2-.2,H/2-.2,.05,4),.01,"kit",m,.001,1,z=.028)
    for sx,sy in((1,1),(1,-1)): hexbolt(sx*(W/2-.235),sy*(H/2-.245)-.012,.190,.036)
    catch(0); light(.26,strips=4,gain=.20,lamp=20); sun(.8); lens(W,H,6,-1.2)
if what.startswith("lamp"):
    # A lamp: a steel collar, and a lens of coloured glass lit from behind.
    W,H=2.4,.80; S.view_settings.view_transform="Standard"; S.view_settings.look="None"; co,pw={"c":((1,.012,.030),1.0),"h":((1,.215,.006),1.05),"m":((1,.66,.008),1.0),"l":((.018,.34,1),1.0),"i":((.30,.42,.47),1.0)}[what[-1]]
    bevelled("col",rrect(-W/2+.05,-H/2+.09,W/2-.05,H/2-.05,.15,10),.20,"kit",fr,.032,8,holes=(rrect(-W/2+.125,-H/2+.165,W/2-.125,H/2-.125,.10,10),),z=0)
    m,t2,o2=nodes("lamp"); em=N(t2,"ShaderNodeEmission"); em.inputs[0].default_value=(*co,1); ge=N(t2,"ShaderNodeNewGeometry"); sp=N(t2,"ShaderNodeSeparateXYZ"); L(t2,ge.outputs["Position"],sp.inputs[0]); r1=N(t2,"ShaderNodeMapRange"); r1.interpolation_type="SMOOTHSTEP"; r1.inputs["From Min"].default_value=-.30; r1.inputs["From Max"].default_value=.24; r1.inputs["To Min"].default_value=pw*.62; r1.inputs["To Max"].default_value=pw*.98; L(t2,sp.outputs[1],r1.inputs[0]); L(t2,r1.outputs[0],em.inputs[1])
    gl=N(t2,"ShaderNodeBsdfGlossy"); gl.inputs["Roughness"].default_value=.07; fr2=N(t2,"ShaderNodeFresnel"); fr2.inputs[0].default_value=1.55; mxs=N(t2,"ShaderNodeMixShader"); L(t2,fr2.outputs[0],mxs.inputs[0]); L(t2,em.outputs[0],mxs.inputs[1]); L(t2,gl.outputs[0],mxs.inputs[2]); L(t2,mxs.outputs[0],o2.inputs[0])
    bevelled("gl",rrect(-W/2+.120,-H/2+.160,W/2-.120,H/2-.120,.105,10),.23,"kit",m,.085,14,z=0)
    catch(0); light(.45,strips=2,gain=.5,lamp=30); card("spec",(-.3,1.5,2.0),(0,0,.2),2.6,.42,(.9,.98,1),3.2); sun(1.6); lens(W,H,4.5,-1.2)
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
if what=="drop" or what=="droplit":
    # The cable a card hangs from: down out of the beam, into a socket on its top edge.
    W,H=.62,1.7; w=.135; y=-H/2+.30; zc=.16
    lathe_on("nut",[(0,0),(.150,0),(.150,.075),(0,.075)],Vector((0,y-.14,zc)),Vector((0,1,0)),"cables",M["graphite"],6); lathe_on("sea",[(0,0),(.112,0),(.112,.022),(0,.022)],Vector((0,y-.06,zc)),Vector((0,1,0)),"cables",M["ledsoft"],48); lathe_on("nk",[(0,0),(.085,0),(.085,.05),(0,.05)],Vector((0,y-.04,zc)),Vector((0,1,0)),"cables",M["graphite"],40)
    knurled("pl",Vector((0,y,zc)),Vector((0,1,0)),.125,.27,"cables")
    a=y+.275; tube("co",[(0,a,zc),(0,H/2+.4,zc)],w*.43,"cables",M["black"],5)
    for i in range(9):
        b0=a+i*.215; lathe_on(f"s{i}",[(w*.40,0),(w/2-.007,0),(w/2,.008),(w/2,.185),(w/2-.007,.193),(w*.40,.193)],Vector((0,b0,zc)),Vector((0,1,0)),"cables",M["sleeve"],40)
        if hsh(i,4)<.5: tube(f"sl{i}",[(0,b0+.05,zc+w*.492),(0,b0+.143,zc+w*.492)],w*.034,"cables",M["led"],2)
    if what=="drop": catch(0); light(.42,strips=3,gain=.6,lamp=80); sun(2.4); lens(W,H,5)
    else:
        core=glow("core",(1,1,1),9); slit=glow("slit",(1,1,1),6)
        def through(n,f,b):
            m,t2,o2=nodes(n); e=N(t2,"ShaderNodeEmission"); lw=N(t2,"ShaderNodeLayerWeight"); lw.inputs[0].default_value=.5; r=N(t2,"ShaderNodeMapRange"); r.inputs["To Min"].default_value=f; r.inputs["To Max"].default_value=b; L(t2,lw.outputs["Facing"],r.inputs[0]); L(t2,r.outputs[0],e.inputs[1]); L(t2,e.outputs[0],o2.inputs[0]); return m
        sw={M["black"].name:core,M["led"].name:slit,M["ledsoft"].name:slit,M["sleeve"].name:through("sl",.17,.02)}
        for ob in groups["cables"].objects:
            for sl in ob.material_slots:
                if sl.material and sl.material.name in sw: sl.material=sw[sl.material.name]
        world(0); S.view_settings.view_transform="Standard"; S.view_settings.look="None"; lens(W,H,5)
render(out,spp)
