"""The machine and its room (v1.56): shapes, materials and lights, in Blender's own Python. Lengths are in ring radii."""
import bpy, math, sys, os, json
from math import sin,cos,pi,tau,hypot,atan2,sqrt
from mathutils import Vector, Matrix
HERE=os.path.dirname(os.path.abspath(__file__))
FONT=os.path.join(HERE,"tex","mono.ttf")
def frac(x): return x-math.floor(x)
def hsh(i,j): return frac(sin(i*127.1+j*311.7)*43758.5453)
D=9.0            # how far the camera is, in ring radii
bpy.ops.wm.read_factory_settings(use_empty=True)
S=bpy.context.scene; COL=S.collection
groups={}
def grp(n):
    if n not in groups:
        c=bpy.data.collections.new(n); COL.children.link(c); groups[n]=c
    return groups[n]
def add(name,mesh,g,mat=None,smooth=None):
    o=bpy.data.objects.new(name,mesh); grp(g).objects.link(o)
    if mat: o.data.materials.append(mat)
    if smooth is not None and hasattr(mesh,"polygons"):
        mesh.polygons.foreach_set("use_smooth",[True]*len(mesh.polygons)); mesh.update()
        if smooth<180:
            m=o.modifiers.new("e","EDGE_SPLIT"); m.split_angle=math.radians(smooth)
    return o
# ---------- materials ----------
def nodes(name):
    m=bpy.data.materials.new(name)
    try: m.use_nodes=True
    except Exception: pass
    t=m.node_tree; t.nodes.clear(); out=t.nodes.new("ShaderNodeOutputMaterial"); return m,t,out
def L(t,a,b): t.links.new(a,b)
def N(t,k,**kw):
    n=t.nodes.new(k)
    for a,b in kw.items(): setattr(n,a,b)
    return n
def steel(name,base=(.56,.62,.63),rough=.27,brush=None,wear=.5,bump=.06,aniso=0.0,scale=1.0,pits=.05,scratch=.5,wave=0.0,rust=0.0):
    """Brushed steel: long noise along `brush` ('x','y' or 'ring'), patches worn dull and dark."""
    m,t,out=nodes(name); p=N(t,"ShaderNodeBsdfPrincipled"); L(t,p.outputs[0],out.inputs[0])
    p.inputs["Metallic"].default_value=1
    tc=N(t,"ShaderNodeTexCoord"); geo=N(t,"ShaderNodeNewGeometry"); pos=geo.outputs["Position"]
    if brush=="ring":
        sep=N(t,"ShaderNodeSeparateXYZ"); L(t,pos,sep.inputs[0]); r=N(t,"ShaderNodeMath",operation="POWER"); a=N(t,"ShaderNodeMath",operation="ARCTAN2")
        x2=N(t,"ShaderNodeVectorMath",operation="LENGTH"); cmb0=N(t,"ShaderNodeCombineXYZ"); L(t,sep.outputs[0],cmb0.inputs[0]); L(t,sep.outputs[1],cmb0.inputs[1]); L(t,cmb0.outputs[0],x2.inputs[0])
        L(t,sep.outputs[1],a.inputs[0]); L(t,sep.outputs[0],a.inputs[1]); cmb=N(t,"ShaderNodeCombineXYZ"); mr=N(t,"ShaderNodeMath",operation="MULTIPLY"); mr.inputs[1].default_value=170*scale; ma=N(t,"ShaderNodeMath",operation="MULTIPLY"); ma.inputs[1].default_value=5
        L(t,x2.outputs["Value"],mr.inputs[0]); L(t,a.outputs[0],ma.inputs[0]); L(t,mr.outputs[0],cmb.inputs[0]); L(t,ma.outputs[0],cmb.inputs[1]); vec=cmb.outputs[0]
    else:
        mp=N(t,"ShaderNodeMapping"); L(t,pos,mp.inputs[0]); mp.inputs["Scale"].default_value={"x":(3*scale,190*scale,190*scale),"y":(190*scale,3*scale,190*scale)}.get(brush,(40,40,40)); vec=mp.outputs[0]
    nz=N(t,"ShaderNodeTexNoise"); nz.inputs["Detail"].default_value=5; nz.inputs["Scale"].default_value=1; L(t,vec,nz.inputs["Vector"])
    w=N(t,"ShaderNodeTexNoise"); w.inputs["Scale"].default_value=4.2; w.inputs["Detail"].default_value=12; w.inputs["Roughness"].default_value=.72; L(t,pos,w.inputs["Vector"])
    wr=N(t,"ShaderNodeValToRGB"); wr.color_ramp.elements[0].position=.60-.1*wear; wr.color_ramp.elements[1].position=.70-.04*wear; L(t,w.outputs[0],wr.inputs[0])
    big=N(t,"ShaderNodeTexNoise"); big.inputs["Scale"].default_value=1.3; big.inputs["Detail"].default_value=3; L(t,pos,big.inputs["Vector"])
    mask=N(t,"ShaderNodeMath",operation="MULTIPLY"); br=N(t,"ShaderNodeValToRGB"); br.color_ramp.elements[0].position=.46; br.color_ramp.elements[1].position=.62; L(t,big.outputs[0],br.inputs[0]); L(t,wr.outputs[0],mask.inputs[0]); L(t,br.outputs[0],mask.inputs[1])
    mk=N(t,"ShaderNodeMath",operation="MULTIPLY"); mk.inputs[1].default_value=min(1,wear*1.2); L(t,mask.outputs[0],mk.inputs[0])
    mx=N(t,"ShaderNodeMix",data_type="RGBA"); mx.inputs["A"].default_value=(*base,1) if False else (*base,1)
    for i in mx.inputs:
        if i.name=="A" and i.type=="RGBA": i.default_value=(*base,1)
        if i.name=="B" and i.type=="RGBA": i.default_value=(base[0]*.2,base[1]*.2,base[2]*.19,1)
    L(t,mk.outputs[0],mx.inputs["Factor"]); L(t,[o for o in mx.outputs if o.type=="RGBA"][0],p.inputs["Base Color"])
    # Pits: small, sharp, gathered where it's worn.
    pn=N(t,"ShaderNodeTexNoise"); pn.inputs["Scale"].default_value=46; pn.inputs["Detail"].default_value=9; pn.inputs["Roughness"].default_value=.68; L(t,pos,pn.inputs["Vector"])
    where=N(t,"ShaderNodeTexNoise"); where.inputs["Scale"].default_value=2.3; where.inputs["Detail"].default_value=2; L(t,pos,where.inputs["Vector"])
    ps=N(t,"ShaderNodeMath",operation="ADD"); L(t,pn.outputs[0],ps.inputs[0]); w2=N(t,"ShaderNodeMath",operation="MULTIPLY"); w2.inputs[1].default_value=.62; L(t,where.outputs[0],w2.inputs[0]); L(t,w2.outputs[0],ps.inputs[1])
    pr=N(t,"ShaderNodeMapRange"); pr.inputs["From Min"].default_value=.955-.12*pits; pr.inputs["From Max"].default_value=1.0-.12*pits; L(t,ps.outputs[0],pr.inputs[0]); pit=pr.outputs[0]
    # Scratches: thin noise stretched four ways, only its peaks.
    sc=None
    for q,(ax2,fx,fy) in enumerate(((.5,3,260),(1.9,4,310),(-.7,3,280))):
        mp3=N(t,"ShaderNodeMapping"); mp3.inputs["Rotation"].default_value=(0,0,ax2); mp3.inputs["Scale"].default_value=(fx,fy,40); L(t,pos,mp3.inputs[0]); n3=N(t,"ShaderNodeTexNoise"); n3.inputs["Scale"].default_value=1; n3.inputs["Detail"].default_value=1; L(t,mp3.outputs[0],n3.inputs["Vector"])
        r3=N(t,"ShaderNodeMapRange"); r3.inputs["From Min"].default_value=.735; r3.inputs["From Max"].default_value=.79; L(t,n3.outputs[0],r3.inputs[0])
        if sc is None: sc=r3.outputs[0]
        else: m4=N(t,"ShaderNodeMath",operation="MAXIMUM"); L(t,sc,m4.inputs[0]); L(t,r3.outputs[0],m4.inputs[1]); sc=m4.outputs[0]
    dirt=N(t,"ShaderNodeMath",operation="MAXIMUM"); L(t,mk.outputs[0],dirt.inputs[0]); L(t,pit,dirt.inputs[1]); L(t,dirt.outputs[0],mx.inputs["Factor"])
    rr=N(t,"ShaderNodeMapRange"); rr.inputs["To Min"].default_value=rough*.72; rr.inputs["To Max"].default_value=rough*1.38; L(t,nz.outputs[0],rr.inputs[0]); ad=N(t,"ShaderNodeMath",operation="ADD"); L(t,rr.outputs[0],ad.inputs[0]); m3=N(t,"ShaderNodeMath",operation="MULTIPLY"); m3.inputs[1].default_value=.35; L(t,mk.outputs[0],m3.inputs[0]); L(t,m3.outputs[0],ad.inputs[1]); ad2=N(t,"ShaderNodeMath",operation="MULTIPLY_ADD"); ad2.inputs[1].default_value=.32; L(t,pit,ad2.inputs[0]); L(t,ad.outputs[0],ad2.inputs[2]); ad3=N(t,"ShaderNodeMath",operation="MULTIPLY_ADD"); ad3.inputs[1].default_value=-.10*scratch; L(t,sc,ad3.inputs[0]); L(t,ad2.outputs[0],ad3.inputs[2]); L(t,ad3.outputs[0],p.inputs["Roughness"])
    b=N(t,"ShaderNodeBump"); b.inputs["Strength"].default_value=bump; b.inputs["Distance"].default_value=.01; hh=N(t,"ShaderNodeMath",operation="MULTIPLY_ADD"); hh.inputs[1].default_value=-1.6; L(t,pit,hh.inputs[0]); L(t,nz.outputs[0],hh.inputs[2]); hs=N(t,"ShaderNodeMath",operation="MULTIPLY_ADD"); hs.inputs[1].default_value=-.7*scratch; L(t,sc,hs.inputs[0]); L(t,hh.outputs[0],hs.inputs[2]); L(t,hs.outputs[0],b.inputs["Height"]); L(t,b.outputs[0],p.inputs["Normal"])
    if wave:
        # Sheet metal is never quite flat: what it mirrors bends a little.
        w4=N(t,"ShaderNodeTexNoise"); w4.inputs["Scale"].default_value=1.15; w4.inputs["Detail"].default_value=1; L(t,pos,w4.inputs["Vector"]); b4=N(t,"ShaderNodeBump"); b4.inputs["Strength"].default_value=wave; b4.inputs["Distance"].default_value=.12; L(t,w4.outputs[0],b4.inputs["Height"]); L(t,b4.outputs[0],b.inputs["Normal"])
    if rust:
        for i in mx.inputs:
            if i.name=="B" and i.type=="RGBA": i.default_value=(.10*rust+base[0]*.2*(1-rust),.042*rust+base[1]*.2*(1-rust),.018*rust+base[2]*.19*(1-rust),1)
    if aniso and brush=="ring":
        p.inputs["Anisotropic"].default_value=aniso; tg=N(t,"ShaderNodeTangent",direction_type="RADIAL",axis="Z"); L(t,tg.outputs[0],p.inputs["Tangent"])
    return m
def plain(name,color,rough=.4,metal=0.,emit=None,power=0,spec=None,coat=0):
    m,t,out=nodes(name); p=N(t,"ShaderNodeBsdfPrincipled"); L(t,p.outputs[0],out.inputs[0]); p.inputs["Base Color"].default_value=(*color,1); p.inputs["Roughness"].default_value=rough; p.inputs["Metallic"].default_value=metal
    if coat: p.inputs["Coat Weight"].default_value=coat; p.inputs["Coat Roughness"].default_value=.06
    if emit: p.inputs["Emission Color"].default_value=(*emit,1); p.inputs["Emission Strength"].default_value=power
    return m
def glow(name,color,power):
    m,t,out=nodes(name); e=N(t,"ShaderNodeEmission"); e.inputs[0].default_value=(*color,1); e.inputs[1].default_value=power; L(t,e.outputs[0],out.inputs[0]); return m
M=dict(
 bezel=steel("bezel",(.74,.79,.80),.20,"ring",.95,.05,.5,pits=.2,scratch=.6), channel=steel("channel",(.22,.245,.25),.30,"ring",.4,.05), part=steel("part",(.52,.57,.58),.24,"x",.5,.04,pits=.08),
 frame=steel("frame",(.47,.56,.585),.26,"x",.25,.05), graphite=steel("graphite",(.27,.29,.30),.28,"x",.5,.05), plug=steel("plug",(.60,.64,.645),.27,None,.35,.0), sleeve=steel("sleeve",(.27,.29,.30),.28,None,.3,.0),
 ferrule=steel("ferrule",(.30,.325,.33),.28,None,.4,.0), wire=steel("wire",(.30,.325,.33),.27,None,.2,.0), wire2=steel("wire2",(.13,.145,.15),.30,None,.2,.0), fin=steel("fin",(.44,.47,.475),.27,None,.2,.0),
 brass=steel("brass",(.62,.40,.17),.26,None,.4,.0), ink=plain("ink",(.012,.017,.018),.5,.3), black=plain("black",(.006,.008,.009),.45), rubber=plain("rubber",(.012,.014,.015),.55), dark=plain("dark",(.004,.006,.007),.22,0,coat=.6),
 led=glow("led",(.10,1,.60),5.5), ledsoft=glow("ledsoft",(.16,1,.66),3.2), well=plain("well",(.004,.012,.012),.5), screen=plain("screen",(.003,.005,.007),.09,0,coat=1.0),
 glassring=None)
# ---------- mesh helpers ----------
def lathe(name,prof,g,mat,seg=256,center=(0,0,0),smooth=28,closed=False):
    v=[];f=[];n=len(prof)
    for s in range(seg):
        a=s/seg*tau; c0,s0=cos(a),sin(a)
        for r,z in prof: v.append((r*c0,r*s0,z))
    rng=n if closed else n-1
    for s in range(seg):
        for i in range(rng):
            a=s*n+i; b=s*n+(i+1)%n; c=((s+1)%seg)*n+(i+1)%n; d=((s+1)%seg)*n+i; f.append((a,d,c,b))
    m=bpy.data.meshes.new(name); m.from_pydata(v,[],f); m.validate(); o=add(name,m,g,mat,smooth); o.location=center; return o
def bevelled(name,pts,depth,g,mat,bev=.02,seg=4,holes=(),z=0,smooth=30):
    """A plate cut from a 2D outline with its edges turned over."""
    c=bpy.data.curves.new(name,"CURVE"); c.dimensions="2D"; c.fill_mode="BOTH"; c.extrude=depth/2-bev; c.bevel_depth=bev; c.bevel_resolution=seg; c.offset=-bev
    for ring in (pts,*holes):
        s=c.splines.new("POLY"); s.points.add(len(ring)-1); s.use_cyclic_u=True
        for i,(x,y) in enumerate(ring): s.points[i].co=(x,y,0,1)
    o=bpy.data.objects.new(name,c); grp(g).objects.link(o); c.materials.append(mat); o.location.z=z+depth/2; return o
def rrect(x0,y0,x1,y1,r,n=8):
    out=[]
    for cx,cy,a0 in ((x1-r,y1-r,0),(x0+r,y1-r,pi/2),(x0+r,y0+r,pi),(x1-r,y0+r,1.5*pi)):
        for i in range(n+1): a=a0+i/n*pi/2; out.append((cx+r*cos(a),cy+r*sin(a)))
    return out
def tube(name,pts,rad,g,mat,res=5,cyclic=False,rads=None):
    c=bpy.data.curves.new(name,"CURVE"); c.dimensions="3D"; c.bevel_depth=rad; c.bevel_resolution=res; c.use_fill_caps=True
    for line in (pts if isinstance(pts[0][0],(list,tuple,Vector)) else [pts]):
        s=c.splines.new("POLY"); s.points.add(len(line)-1); s.use_cyclic_u=cyclic; s.use_smooth=True
        s.points.foreach_set("co",[q for p in line for q in (*p,1.0)])
    o=bpy.data.objects.new(name,c); grp(g).objects.link(o); c.materials.append(mat); return o
def frames(path):
    """Position, tangent, two normals at each point of a path."""
    P=[Vector(p) for p in path]; out=[]
    for i,p in enumerate(P):
        t=(P[min(i+1,len(P)-1)]-P[max(i-1,0)]).normalized(); b=t.cross(Vector((0,0,1))).normalized(); n=b.cross(t).normalized(); out.append((p,t,b,n))
    return out
def resample(path,step):
    P=[Vector(p) for p in path]; out=[P[0]]; left=step
    for a,b in zip(P,P[1:]):
        d=(b-a).length
        while d>=left: a=a+(b-a).normalized()*left; out.append(a); d=(b-a).length; left=step
        left-=d
    return out
def braid(name,path,rad,g,ends=8,pitch=5.2,res=1,mat=("wire","wire2")):
    """A real braid: strands wound both ways, each going over two and under two."""
    step=rad*.30; fr=frames(resample(path,step)); lines=([],[]); sr=rad*.205
    for way in (0,1):
        for k in range(ends):
            for ply in (-1,1):
                line=[]
                for i,(p,t,b,n) in enumerate(fr):
                    s=i*step; ph=s/(rad*pitch)*tau; a=(k+ (0 if way==0 else .5))/ends*tau+(ph if way==0 else -ph)+ply*.075*pi/ends*4
                    wav=cos((s/(rad*pitch)*2*ends+ k*(1 if way else -1))*pi/2*1.0+(0 if way==0 else pi))
                    r=rad*(.90+.085*wav); line.append(p+(b*cos(a)+n*sin(a))*r)
                lines[way].append(line)
    for way in (0,1): tube(f"{name}{way}",lines[way],sr*.62,g,M[mat[way]],res)
    tube(name+"core",[p for p,_,_,_ in fr],rad*.86,g,M["black"],3)
def along(cb,t,LEN=4.56):
    a=cb["a"]+cb["bend"]*max(0,t)**1.4; r=1.02+t*LEN; return cos(a)*r,-sin(a)*r
def lathe_on(name,prof,p0,axis,g,mat,seg=40,smooth=30,disp=None):
    """A turned part along `axis` from p0; disp(u,theta)-> extra radius (knurling)."""
    axis=axis.normalized(); b=axis.cross(Vector((0,0,1))).normalized(); n=b.cross(axis).normalized(); v=[];f=[];m=len(prof)
    for s in range(seg):
        a=s/seg*tau
        for r,u in prof: rr=r+(disp(u,a) if disp and r>0 else 0); v.append(Vector(p0)+axis*u+(b*cos(a)+n*sin(a))*rr)
    for s in range(seg):
        for i in range(m-1): f.append((s*m+i,s*m+i+1,((s+1)%seg)*m+i+1,((s+1)%seg)*m+i))
    me=bpy.data.meshes.new(name); me.from_pydata(v,[],f); me.update(); return add(name,me,g,mat,smooth)
def knurled(name,p0,axis,r,length,g,mat="plug",bands=((0,.29),(.71,1)),light=True,seg=120,groove=.80):
    L0=length; per=max(26,int(r*760)); axis=axis.normalized()
    def band(u0,u1,knurl):
        n=22 if knurl else 6; e=.012*L0/ .1 if False else r*.05; prof=[(0,u0*L0),(r-e*1.6,u0*L0),(r-e*.4,u0*L0+e*.5),(r,u0*L0+e*1.3)]+[(r,u0*L0+e*1.3+(u1*L0-u0*L0-2.6*e)*i/n) for i in range(1,n)]+[(r,u1*L0-e*1.3),(r-e*.4,u1*L0-e*.5),(r-e*1.6,u1*L0),(0,u1*L0)]
        def disp(u,a):
            if u<u0*L0+e*1.4 or u>u1*L0-e*1.4: return 0
            k=u/(r*tau/per); p=a/tau*per; x=abs(frac((k+p)/2)-.5)*2; y=abs(frac((k-p)/2)-.5)*2; return -r*.052*(1-min(1,1.25*min(x,y)*2))
        return lathe_on(f"{name}b{u0}",prof,p0,axis,g,M[mat],seg*2 if knurl else 64,40 if not knurl else 180,disp if knurl else None)
    for u0,u1 in bands: band(u0,u1,True)
    lo=[b[1] for b in bands]; mid0=min(lo)+.09; mid1=max(b[0] for b in bands)-.09
    band(mid0,mid1,False)
    lathe_on(name+"core",[(0,0.02*L0),(r*groove,.02*L0),(r*groove,.98*L0),(0,.98*L0)],p0,axis,g,M["black"],48)
def socket(cb,p0,ax,cw,cl,z):
    """What a plug screws onto: a boss out of the ring's side, a hex nut hard
    against the flange, a lit seal, and a threaded neck into the plug."""
    c=cb["i"]; away=Vector((p0.x,p0.y,0)).length-cl/2; L1=away-.985; b0=p0-ax*(cl/2+L1); side=ax.cross(Vector((0,0,1))).normalized(); up=side.cross(ax).normalized(); r=cw/2; g="cables"
    nut0=1.028-.985; nl=min(.034,(L1-nut0)*.5)
    if cb["twin"]:
        M4=lambda p:Matrix.Translation(p)@Matrix(((ax.x,side.x,0,0),(ax.y,side.y,0,0),(0,0,1,0),(0,0,0,1)))
        def block(n,u0,u1,hw,hz,mat,bev=.006):
            o=bevelled(f"sk{c}{n}",rrect(u0,-hw,u1,hw,min(.012,(u1-u0)*.3)),hz*2,g,M[mat],bev,3); o.matrix_world=M4(b0-Vector((0,0,hz)))@Matrix.Translation((0,0,hz))
        block("a",0,nut0+nl,cw*.56,.066,"part",.008); block("s",nut0+nl-.002,nut0+nl+.008,cw*.50,.050,"ledsoft",.002); block("n",nut0+nl+.006,L1+.02,cw*.44,.044,"graphite",.005)
        for q in range(3): block(f"r{q}",nut0+nl+.012+q*.012,nut0+nl+.017+q*.012,cw*.47,.048,"part",.0016)
        for q in (-1,1):
            p=b0+ax*(nut0+nl*.5)+side*(cw*.44)*q+Vector((0,0,.066)); lathe_on(f"skb{c}{q}",[(0,0),(.0125,0),(.0125,.006),(.010,.009),(.006,.009),(.005,.004),(0,.004)],p,Vector((0,.0001,1)),g,M["part"],24)
        return
    lathe_on(f"sk{c}",[(0,0),(r*1.02,0),(r*1.02,nut0-.006),(r*.97,nut0),(0,nut0)],b0,ax,g,M["graphite"],64)
    # the nut: six flats, its corners turned off
    R6=r*1.24; e=.006; prof=[(R6*.80,nut0),(R6,nut0+e),(R6,nut0+nl-e),(R6*.80,nut0+nl)]; vs=[];fs=[]
    for (rr,u) in prof:
        for k in range(6): a=k/6*tau+hsh(c,17)*.5; vs.append(b0+ax*u+(side*cos(a)+up*sin(a))*rr)
    for i in range(3):
        for k in range(6): fs.append((i*6+k,i*6+(k+1)%6,i*6+6+(k+1)%6,i*6+6+k))
    fs+= [tuple(range(5,-1,-1)),tuple(range(18,24))]; me=bpy.data.meshes.new("nut"); me.from_pydata(vs,[],fs); me.update(); o=add(f"nut{c}",me,g,M["part"]); b=o.modifiers.new("b","BEVEL"); b.width=.0035; b.segments=3
    u=nut0+nl; lathe_on(f"seal{c}",[(0,u-.001),(r*.80,u-.001),(r*.82,u+.003),(r*.80,u+.007),(0,u+.007)],b0,ax,g,M["ledsoft"],48)
    u+=.007; th=[(0,u)]; p=.0062
    while u<L1+.012: th+=[(r*.60,u),(r*.70,u+p*.42),(r*.70,u+p*.58)]; u+=p
    th+=[(r*.60,u),(0,u)]; lathe_on(f"neck{c}",th,b0,ax,g,M["ferrule"],56,20)
# ---------- the cables ----------
cables=[]
for c in range(22):
    cables.append(dict(i=c,a=(c+.5)/22*tau+(hsh(c,1)-.5)*.18,bend=(hsh(c,2)-.5)*.55,w=.055+hsh(c,3)*.035,braid=hsh(c,4)<.62,lit=hsh(c,5)<.45,twin=hsh(c,6)<.3,z=.13+.10*hsh(c,16)))
def build_cables(upto=1.62):
    for cb in cables:
        c=cb["i"]; w=cb["w"]; z=.125; f=(D-z)/D                # drawn so it lands where the page expects it
        t0=(.135+hsh(c,11)*.05)/4.56; cw=w*(2.1*1.2 if cb["twin"] else 1.55); cl=max(w*(2.1*.98 if cb["twin"] else 1.5),.02)
        rise=lambda t:.125+(cb['z']-.10)*min(1,max(0,t-t0-.05)*3.2)      # out of the side of the ring, then clear of each other
        path=[(*(q*(D-rise(t0+i*.006))/D for q in along(cb,t0+i*.006)),rise(t0+i*.006)) for i in range(int((upto-t0)/.006))]
        p0=Vector(path[0]); ax=(Vector(path[2])-p0).normalized()
        if cb["twin"]:
            # A flat block with two leads out of it.
            side=ax.cross(Vector((0,0,1))).normalized(); hw=cw/2; 
            for k in range(4):
                u0=-cl/2+k*cl/4; o=bevelled(f"tw{c}{k}",rrect(u0,-hw,u0+cl/4-.009,hw,(cl/4-.009)*.4,6),.115,"cables",M["plug"],(cl/4-.009)*.22,4,z=0)
                o.matrix_world=Matrix.Translation(p0-Vector((0,0,.0575)))@Matrix((( ax.x,side.x,0,0),(ax.y,side.y,0,0),(0,0,1,0),(0,0,0,1)))@Matrix.Translation((0,0,.0575))
            mb=bpy.data.meshes.new("twc"); q=[(sx*(cl/2-.012),sy*(hw-.014),sz*.042) for sx in(-1,1) for sy in(-1,1) for sz in(-1,1)]; mb.from_pydata(q,[],[(0,1,3,2),(4,6,7,5),(0,4,5,1),(2,3,7,6),(0,2,6,4),(1,5,7,3)]); o=add(f"twc{c}",mb,"cables",M["black"]); o.matrix_world=Matrix.Translation(p0)@Matrix((( ax.x,side.x,0,0),(ax.y,side.y,0,0),(0,0,1,0),(0,0,0,1)))
            offs=[-w*.6*1.0,w*.6*1.0]; ww=w*.74; start=cl/2
        else:
            knurled(f"pl{c}",p0-ax*cl/2,ax,cw/2,cl,"cables"); offs=[0]; ww=w; start=cl/2-.004
            if hsh(c,12)<.72:
                q=p0+Vector((0,0,cw/2*.93)); s=bpy.data.meshes.new("dot"); 
                lathe_on(f"dot{c}",[(0,0),(cw*.085,.0),(cw*.085,cw*.05),(0,cw*.06)],p0+Vector((0,0,cw/2*.96)),Vector((0,0.0001,1)),"cables",M["led"],20)
        socket(cb,p0,ax,cw,cl,z)
        fr=frames(path)
        for oi,off in enumerate(offs):
            line=[p+b*off for p,t,b,n in fr]; L0=0; cut=0
            # skip to the end of the plug
            acc=0
            for i in range(1,len(line)):
                acc+=(line[i]-line[i-1]).length
                if acc>=start: cut=i; break
            line=line[max(0,cut-1):]
            if cb["braid"]:
                parts=2+(1 if hsh(c,14)<.4 else 0); each=ww*(1.15+hsh(c,15)*.55); R0=resample(line,.004); at=0
                for k in range(parts):
                    i0=int(at/.004); i1=int((at+each-ww*.12)/.004); 
                    a,b=R0[i0],R0[min(i1,len(R0)-1)]; rr=ww/2*(1.08 if k==0 else 1.02); e=.006; ln=(b-a).length
                    lathe_on(f"f{c}{oi}{k}",[(0,0),(rr-e,0),(rr,e),(rr,ln-e),(rr-e,ln),(0,ln)],a,b-a,"cables",M["ferrule"],48); at+=each
                lathe_on(f"fc{c}{oi}",[(0,0),(ww*.42,0),(ww*.42,at),(0,at)],R0[0],R0[min(int(at/.004),len(R0)-1)]-R0[0],"cables",M["black"],24)
                braid(f"br{c}{oi}",R0[int(at/.004)-1:],ww/2,"cables")
            else:
                R0=resample(line,.004); seg=ww*1.9; n=int(len(R0)*.004/seg); tube(f"sc{c}{oi}",R0[::6],ww*.43,"cables",M["black"],4)
                for k in range(n):
                    i0=int(k*seg/.004); i1=int(((k+1)*seg-ww*.10)/.004); 
                    if i1>=len(R0): break
                    a,b=R0[i0],R0[i1]; ln=(b-a).length; rr=ww/2; e=.007
                    lathe_on(f"s{c}{oi}{k}",[(rr*.8,0),(rr-e,0),(rr,e),(rr,ln-e),(rr-e,ln),(rr*.8,ln)],a,b-a,"cables",M["sleeve"],32)
                    if cb["lit"] and hsh(k,c*7+oi)<=.42:
                        m=(a+b)/2; d=(b-a).normalized(); h=ln*.24; q=[m-d*h+Vector((0,0,rr*.985)),m+d*h+Vector((0,0,rr*.985))]; tube(f"sl{c}{oi}{k}",q,ww*.032,"cables",M["led"],2)
# ---------- the ring ----------
def build_ring():
    F=.235                                         # how far the bezel's face stands off the wall
    lathe("bezel",[(1.0,0),(1.0,F-.03),(.997,F-.014),(.989,F-.004),(.978,F),(.970,F),(.966,F-.006),(.962,F),(.836,F),(.832,F-.006),(.828,F),(.818,F-.001),(.808,F-.008),(.803,F-.02),(.803,F-.075)],"ring",M["bezel"],512,smooth=25)
    lathe("chan",[(.803,F-.072),(.796,F-.078),(.765,F-.078),(.760,F-.070),(.757,F-.06),(.752,F-.055),(.747,F-.06)],"ring",M["channel"],384)
    # The flange the cables' sockets come out from under, bolted all round.
    lathe("flange",[(.985,.165),(1.022,.165),(1.030,.160),(1.034,.152),(1.034,.06),(1.028,.05),(.985,.05)],"ring",M["graphite"],384,smooth=30)
    lathe("lip",[(.999,.172),(1.006,.175),(1.012,.172),(1.012,.164)],"ring",M["part"],384,smooth=50)
    for i in range(66):
        a=(i+.5)/66*tau; lathe(f"fb{i}",[(.0066,0),(.0066,.0035),(.0052,.0052),(.0030,.0052),(.0024,.002),(0,.002)],"ring",M["part"],18,(cos(a)*1.0225,sin(a)*1.0225,.164))
    for i in range(22):
        a=i/22*tau+.07; m=Matrix.Rotation(a,4,"Z")
        o=bevelled(f"clip{i}",rrect(.768,-.016,.794,.016,.004),.018,"ring",M["part"],.003,2,holes=(rrect(.773,-.009,.789,.009,.003),)); o.matrix_world=m@Matrix.Translation((0,0,F-.078+.009))
        o=bevelled(f"clipd{i}",rrect(.772,-.010,.790,.010,.003),.006,"ring",M["black"],.001,1); o.matrix_world=m@Matrix.Translation((0,0,F-.076+.003))
        m2=Matrix.Rotation(a+tau/44,4,"Z")
        for s in ((0,) if i%2 else (0,1)):
            q=[m2@Vector((.781,s*.075-.007,F-.0765)),m2@Vector((.781,s*.075+.007,F-.0765))]; tube(f"dash{i}{s}",q,.0019,"ring",M["ledsoft"],1)
    # The glass's seat: a dark groove with a line of light in it, and over that
    # a heavy ring of turned glass, step on step, that bends the light about.
    lathe("groove",[(.747,F-.058),(.747,.10),(.735,.085),(.708,.085),(.700,.095),(.700,.06),(.0001,.02)],"ring",M["groove"],384,smooth=30)
    tube("lit",[(cos(k/240*tau)*.7215,sin(k/240*tau)*.7215,.094) for k in range(240)],.0032,"ring",M["ledring"],3,cyclic=True)
    prof=[(.752,F-.066),(.752,F-.030)]
    for r0,r1,zt in ((.752,.735,F-.004),(.733,.714,F+.012),(.712,.694,F+.004)):
        for j2 in range(9): a=j2/8*pi; prof.append(((r0+r1)/2+cos(a)*(r0-r1)/2,zt+sin(a)*(r0-r1)*.55))
    prof+=[(.692,F-.03),(.692,F-.085),(.700,F-.095),(.745,F-.095)]
    lathe("gring",prof,"glass",M["glass"],384,smooth=70,closed=True)
    for i in range(108):
        a=i/108*tau; m=Matrix.Rotation(a,4,"Z"); q=[m@Vector((.598,0,.062)),m@Vector((.690,0,.082))]; tube(f"fin{i}",q,.0062,"ring",M["fin"],3)
    # mounts
    for n in range(8):
        a=(n+.5)/8*tau; h=.0605; m=Matrix.Rotation(a,4,"Z")@Matrix.Translation((.961,0,F))
        o=bevelled(f"mount{n}",rrect(-h,-h,h,h,.02),.062,"ring",M["part"],.009,5,holes=(rrect(-h*.52,-h*.52,h*.52,h*.52,.012),)); o.matrix_world=m@Matrix.Translation((0,0,.027))
        o=bevelled(f"mountf{n}",rrect(-h*.6,-h*.6,h*.6,h*.6,.01),.02,"ring",M["black"],.002,1); o.matrix_world=m@Matrix.Translation((0,0,.008))
        o=lathe(f"mb{n}",[(.014,.010),(.0155,.026),(.0225,.028),(.0245,.026),(.026,.015)],"ring",M["graphite"],48); o.matrix_world=m
    # engraved words
    if FONT:
        font=bpy.data.fonts.load(FONT); cut=[]
        for word,at,dr in (("AGENTS",-.25,1),("WATCHED",-.125,1),("LEDGER",.375,-1),("VERIFIED",.25,-1)):
            size=.094; r=.899; per=min(size*.86/r,.58/len(word)); a=at*tau-dr*per*(len(word)-1)/2
            for ch in word:
                c=bpy.data.curves.new("ch","FONT"); c.body=ch; c.font=font; c.size=size*1.02; c.align_x="CENTER"; c.align_y="CENTER"; c.extrude=.02; c.resolution_u=4
                o=bpy.data.objects.new("ch",c); COL.objects.link(o); x,y=cos(a)*r,-sin(a)*r; o.matrix_world=Matrix.Translation((x,y,F+.004))@Matrix.Rotation(-(a+dr*pi/2),4,"Z"); cut.append(o); a+=dr*per
        bpy.context.view_layer.update(); dg=bpy.context.evaluated_depsgraph_get(); vs=[];fs=[]
        for o in cut:
            me=bpy.data.meshes.new_from_object(o.evaluated_get(dg)); b=len(vs); vs+=[o.matrix_world@v.co for v in me.vertices]; fs+=[[b+i for i in p.vertices] for p in me.polygons]
        for o in cut: bpy.data.objects.remove(o)
        me=bpy.data.meshes.new("words"); me.from_pydata(vs,[],fs); me.update()
        import bmesh
        bm=bmesh.new(); bm.from_mesh(me); bmesh.ops.remove_doubles(bm,verts=bm.verts,dist=1e-5); bmesh.ops.recalc_face_normals(bm,faces=bm.faces); bm.to_mesh(me); bm.free()
        me.materials.append(M["bezel"]); me.materials.append(M["ink"]); me.polygons.foreach_set("material_index",[1]*len(me.polygons)); bpy.data.objects["bezel"].data.materials.append(M["ink"]); w=bpy.data.objects.new("words",me); COL.objects.link(w); w.hide_render=True; bz=bpy.data.objects["bezel"]
        # The bezel needs a back to be solid for the cut.
        bm=bmesh.new(); bm.from_mesh(bz.data); ed=[e for e in bm.edges if e.is_boundary]; bmesh.ops.bridge_loops(bm,edges=ed); bmesh.ops.recalc_face_normals(bm,faces=bm.faces); bm.to_mesh(bz.data); bm.free()
        mod=bz.modifiers.new("cut","BOOLEAN"); mod.object=w; mod.operation="DIFFERENCE"; mod.solver="EXACT"
        while bz.modifiers[0].name!="cut": bz.modifiers.move(len(bz.modifiers)-1,0)
# ---------- lights, wall, camera ----------
def area(name,loc,to,sx,sy,color,power,cam=False):
    l=bpy.data.lights.new(name,"AREA"); l.shape="RECTANGLE"; l.size=sx; l.size_y=sy; l.color=color; l.energy=power; o=bpy.data.objects.new(name,l); COL.objects.link(o); o.location=loc
    d=Vector(to)-Vector(loc); o.rotation_euler=d.to_track_quat("-Z","Y").to_euler(); o.visible_camera=cam; return o
def card(name,loc,to,sx,sy,color,power):
    """A panel of light the metal and glass can reflect."""
    m=bpy.data.meshes.new(name); m.from_pydata([(-sx/2,-sy/2,0),(sx/2,-sy/2,0),(sx/2,sy/2,0),(-sx/2,sy/2,0)],[],[(0,1,2,3)]); o=bpy.data.objects.new(name,m); COL.objects.link(o); m.materials.append(glow(name,color,power)); o.location=loc
    o.rotation_euler=(Vector(to)-Vector(loc)).to_track_quat("-Z","Y").to_euler(); o.visible_camera=False; o.visible_shadow=False; return o
def world(level=.03,color=(.35,.6,.65)):
    w=bpy.data.worlds.new("w"); S.world=w
    try: w.use_nodes=True
    except Exception: pass
    b=w.node_tree.nodes.get("Background") or w.node_tree.nodes.new("ShaderNodeBackground"); b.inputs[0].default_value=(*color,1); b.inputs[1].default_value=level
    if not any(l.to_node.type=="OUTPUT_WORLD" for l in w.node_tree.links): w.node_tree.links.new(b.outputs[0],w.node_tree.nodes.new("ShaderNodeOutputWorld").inputs[0])
def lights(orb=True):
    world(.022)
    area("key",(-2.6,4.4,3.6),(-.2,.2,0),1.5,.8,(.80,.95,1.0),175)
    area("graze",(-7.5,3.6,2.6),(-3.2,.6,0),1.2,2.0,(.66,.90,.96),120)
    area("warm",(3.7,.9,1.7),(.9,.1,.2),.5,1.7,(1.0,.52,.24),62)
    area("rim",(.6,-4.6,2.2),(0,-.6,.1),2.4,.35,(.50,.95,.90),16)
    # What the flat faces mirror (see 2p, above): a few bright sheets, and black.
    for nm,x,y,sx,sy,co,pw in (("c1",-8.6,-.2,2.2,1.5,(.80,.95,1),1.5),("c2",-7.3,-1.4,3.6,.9,(.70,.90,.96),.8),("c3",-8.4,-2.75,4.0,.36,(.70,.92,.98),1.1),("t2",0,-3.47,3.2,.17,(.70,.90,.95),1.6),("t3",-1.42,-2.7,.15,1.7,(.78,.95,1),1.7),("t4",1.42,-2.7,.15,1.7,(1,.72,.5),1.4),("t1",-.6,-2.10,1.6,.13,(.8,.96,1),2.2),("m1",-.32,2.02,1.7,.62,(.84,.97,1),5.6),("m1b",-.2,1.55,2.4,.16,(.7,.9,.95),1.4),("m2",-1.55,1.22,.42,.62,(.78,.95,1),4.6),("m3",-2.05,-.05,.26,1.0,(.5,.84,.88),.75),("m5",.42,-2.03,.75,.34,(.62,.92,.95),2.3),("m6",1.98,.12,.42,1.15,(1,.55,.27),3.4),("m6b",1.62,.62,.2,.5,(1,.66,.42),.9),("m7",1.35,1.55,.35,.22,(1,.80,.64),1.3),("m4",-1.25,-1.62,.4,.16,(.5,.84,.88),.9),
                               ("s1",-4.6,2.6,3.6,.42,(.74,.94,1),9),("s2",-5.4,-1.7,3.2,.3,(.5,.84,.9),4),("s3",-8.4,3.8,3.0,.5,(.74,.94,1),8),("s4",3.6,2.5,2.2,.3,(1,.80,.62),4.5),("s5",4.4,-1.4,1.8,.18,(1,.58,.32),1.6),("s6",.2,-3.5,2.4,.18,(.55,.86,.9),.25)):
        o=card(nm,(x,y,8.7),(x*.5,y*.5,.2),sx,sy,co,pw)
    card("softtop",(-.7,3.3,2.7),(0,0,.2),2.8,.34,(.80,.95,1),7.5); card("softleft",(-3.1,1.3,2.2),(0,0,.2),.28,1.7,(.70,.92,1),4.6); card("softright",(2.7,.8,1.4),(0,0,.2),.34,1.3,(1,.54,.26),6.0); card("low",(.3,-2.7,1.5),(0,0,.2),2.0,.12,(.55,1,.9),2.6)
    if orb:
        l=bpy.data.lights.new("orb","POINT"); l.color=(.16,1,.72); l.energy=7; l.shadow_soft_size=.42; o=bpy.data.objects.new("orb",l); COL.objects.link(o); o.location=(0,0,.42); o.visible_camera=False; o.visible_glossy=False; o.visible_transmission=False
    n=36
    for i in range(n):
        a=i/n*tau; l=bpy.data.lights.new("halo","POINT"); l.color=(.06,.86,.56); l.energy=1.9; l.shadow_soft_size=.05; o=bpy.data.objects.new("halo",l); COL.objects.link(o); o.location=(cos(a)*1.10,sin(a)*1.10,.075); o.visible_camera=False; o.visible_glossy=False
def camera(x0,x1,y0,y1,px,dof=None,D0=D):
    """The page's own window on the scene: x0..x1, y0..y1 in ring radii at z=0."""
    c=bpy.data.cameras.new("c"); o=bpy.data.objects.new("c",c); COL.objects.link(o); S.camera=o; o.location=(0,0,D0); w=x1-x0; h=y1-y0; big=max(w,h); c.sensor_fit="AUTO"; c.sensor_width=36; c.lens=36*D0/big; c.shift_x=(x0+x1)/2/big; c.shift_y=(y0+y1)/2/big; c.clip_end=60
    S.render.resolution_x=round(w*px); S.render.resolution_y=round(h*px); S.render.resolution_percentage=100
    if dof: c.dof.use_dof=True; c.dof.focus_distance=D0-.2; c.dof.aperture_fstop=dof
def render(path,spp=64,alpha=True,exposure=0.0):
    S.render.engine="CYCLES"; cy=S.cycles; cy.device="CPU"; cy.samples=spp; cy.use_adaptive_sampling=True; cy.adaptive_threshold=.02; cy.use_denoising=True; cy.max_bounces=12; cy.glossy_bounces=5; cy.diffuse_bounces=2; cy.transmission_bounces=10; cy.transparent_max_bounces=12; cy.sample_clamp_indirect=4; cy.caustics_reflective=False; cy.caustics_refractive=False
    S.render.film_transparent=alpha; S.render.image_settings.file_format="PNG"; S.render.image_settings.color_mode="RGBA" if alpha else "RGB"; S.render.image_settings.color_depth="8"
    S.view_settings.view_transform="AgX"; 
    try: S.view_settings.look="AgX - High Contrast"
    except Exception as e: print("look",e)
    S.view_settings.exposure=exposure; S.render.filepath=path; S.render.threads_mode="AUTO"; bpy.ops.render.render(write_still=True)
def seat():
    m,t,out=nodes("seat"); p=N(t,"ShaderNodeBsdfPrincipled"); L(t,p.outputs[0],out.inputs[0]); p.inputs["Base Color"].default_value=(.075,.15,.152,1); p.inputs["Metallic"].default_value=.85; p.inputs["Roughness"].default_value=.10; p.inputs["Coat Weight"].default_value=1; p.inputs["Coat Roughness"].default_value=.02; return m
M["seat"]=seat(); M["groove"]=plain("groove",(.006,.009,.009),.32,.6); M["ledring"]=glow("ledring",(.12,1,.70),1.1)

def show(only,shadows=True):
    """Only these groups are seen; the rest still throw shadows and reflect."""
    for n,g in groups.items():
        for o in g.objects:
            v=n in only; o.visible_camera=v
            if not v and not shadows: o.hide_render=True

def image_mat(name,cimg,himg,scale,rough=.3,coat=.7,bump=.5,metal=0,tint=(1,1,1),off=(0,0)):
    m,t,out=nodes(name); p=N(t,"ShaderNodeBsdfPrincipled"); L(t,p.outputs[0],out.inputs[0]); g=N(t,"ShaderNodeNewGeometry"); mp=N(t,"ShaderNodeMapping"); mp.inputs["Scale"].default_value=(scale,scale,scale); L(t,g.outputs["Position"],mp.inputs[0])
    hi=N(t,"ShaderNodeTexImage"); hi.image=bpy.data.images.load(HERE+"/tex/"+himg); hi.image.colorspace_settings.name="Non-Color"; L(t,mp.outputs[0],hi.inputs[0]); b=N(t,"ShaderNodeBump"); b.inputs["Strength"].default_value=bump; b.inputs["Distance"].default_value=.004; L(t,hi.outputs[0],b.inputs["Height"]); L(t,b.outputs[0],p.inputs["Normal"])
    if cimg:
        ci=N(t,"ShaderNodeTexImage"); ci.image=bpy.data.images.load(HERE+"/tex/"+cimg); ci.image.colorspace_settings.name="Non-Color"; L(t,mp.outputs[0],ci.inputs[0]); mul=N(t,"ShaderNodeVectorMath",operation="MULTIPLY"); mul.inputs[1].default_value=tint; L(t,ci.outputs[0],mul.inputs[0]); L(t,mul.outputs[0],p.inputs["Base Color"])
    else: p.inputs["Base Color"].default_value=(*tint,1)
    p.inputs["Roughness"].default_value=rough; p.inputs["Metallic"].default_value=metal; p.inputs["Coat Weight"].default_value=coat; p.inputs["Coat Roughness"].default_value=.12; return m
M["twill"]=image_mat("twill","twill_c.png","twill_h.png",1/.062,.38,.35,.8,.2,(.16,.185,.195)); M["wall"]=image_mat("wall",None,"wall_h.png",1/.021,.46,.12,.32,.35,(.013,.024,.026))
def screw(name,x,y,z,r,g):
    o=lathe(name,[(r*1.16,0),(r*1.16,.003),(r*1.04,.004),(r*1.0,.010),(r*.93,.016),(r*.84,.018),(r*.60,.018),(r*.56,.014),(r*.54,.002),(0,.002)],g,M["part"],64,(x,y,z)); 
    lathe(name+"g",[(r*1.34,.0012),(r*1.12,.0012)],g,M["black"],48,(x,y,z))
    c=[(r*.43*cos(i/6*tau+.3),r*.43*sin(i/6*tau+.3)) for i in range(6)]; o=bevelled(name+"h",c,.004,g,M["black"],.0005,1,z=0); o.location=(x,y,z+.004); return o
TX,TY,TW,TH=0,-1.39,1.446,.775
def build_terminal():
    z=.17; d=.15; x0,x1,y0,y1=TX-TW/2,TX+TW/2,TY-TH/2,TY+TH/2; sx0,sx1,sy0,sy1=x0+.058,x1-.092,y0+.056,y1-.056
    pts=rrect(x0,y0,x1,y1,.05,8)
    # two bites out of the right side
    def bite(yc): 
        r=.036; return [(x1,yc-r-.01),(x1-.012,yc-r)]+[(x1-.030-r*.35+r*.35*cos(a)*-1 if False else x1-.026-.018*sin(k/6*pi)-0,yc-r+2*r*k/6) for k,a in enumerate([0]*7)]+[(x1-.012,yc+r),(x1,yc+r+.01)]
    pts=[p for p in pts]; i=max(range(len(pts)),key=lambda k:(pts[k][0]>x1-1e-6)*(10-pts[k][1]) if pts[k][0]>x1-1e-6 else -99)
    right=[p for p in pts if p[0]>x1-1e-6]; lo=min(right,key=lambda p:p[1]); k=pts.index(lo); pts=pts[:k+1]+bite(TY-.20)+bite(TY+.09)+pts[k+1:]
    bevelled("tcase",pts,d,"terminal",M["graphite"],.018,5,holes=(rrect(sx0-.012,sy0-.012,sx1+.012,sy1+.012,.022),),z=z)
    # a raised lip round the screen, a groove outside it
    o=bevelled("tlip",rrect(sx0-.034,sy0-.034,sx1+.034,sy1+.034,.034),.014,"terminal",M["graphite"],.006,3,holes=(rrect(sx0-.016,sy0-.016,sx1+.016,sy1+.016,.024),),z=z+d-.004)
    bevelled("tin",rrect(sx0-.013,sy0-.013,sx1+.013,sy1+.013,.02),.03,"terminal",M["part"],.004,2,holes=(rrect(sx0,sy0,sx1,sy1,.012),),z=z+d-.052)
    bevelled("tscreen",rrect(sx0-.012,sy0-.012,sx1+.012,sy1+.012,.015),.02,"terminal",M["screen"],.002,1,z=z+d-.072)
    bevelled("tback",rrect(x0+.03,y0+.03,x1-.03,y1-.03,.04),.12,"terminal",M["black"],.01,2,z=z-.10)
    zc=z+.055
    def lead(px,py,dr,reach,rad,kind):
        p=[]; ex=px+dr*reach; ey=-3.3
        for i in range(161):
            f=i/160; m=1-f; a=(px+dr*reach*.62,py+.01); b=(px+dr*reach*.86,py-(py-ey)*.42)
            p.append((m**3*px+3*m*m*f*a[0]+3*m*f*f*b[0]+f**3*ex,m**3*py+3*m*m*f*a[1]+3*m*f*f*b[1]+f**3*ey,zc-.03*f))
        if kind: braid(f"ld{px:.2f}{py:.2f}",p,rad,"cables",6 if rad<.017 else 8,5.2,1)
        else: tube(f"ld{px:.2f}{py:.2f}",p,rad,"cables",M["rubber"],4)
    for yy,pair in ((TY+.20,((.036,.84),(-.036,.74))),(TY-.16,((.036,.60),(-.036,.49)))):
        ax=Vector((-1,0,0)); knurled(f"cpl{yy:.2f}",(x0+.012,yy,zc),ax,.078,.115,"terminal","plug",((0,.42),(.86,1)))
        for dy,reach in pair:
            lathe_on(f"cps{yy:.2f}{dy}",[(0,0),(.027,0),(.031,.004),(.031,.052),(.028,.058),(.024,.06),(0,.06)],(x0-.10,yy+dy,zc),ax,"terminal",M["brass"] if yy<TY else M["part"],48); lead(x0-.15,yy+dy,-1,reach,.0205,True)
    for yy,reach,rad,k in ((TY+.255,1.18,.0145,True),(TY+.155,1.10,.0098,False),(TY+.095,1.0,.0098,False),(TY+.035,.9,.0098,False),(TY-.115,.80,.0145,True)):
        if k:
            ax=Vector((1,0,0)); lathe_on(f"bn{yy:.2f}",[(0,0),(.029,0),(.032,.004),(.032,.022),(.027,.026),(.027,.034),(.033,.038),(.033,.074),(.029,.080),(.021,.082),(.021,.10),(0,.10)],(x1-.006,yy,zc),ax,"terminal",M["brass"],48)
            for q in range(5): lathe_on(f"bg{yy:.2f}{q}",[(.0335,0),(.0335,.0022)],(x1+.036+q*.0068,yy,zc),ax,"terminal",M["black"],32)
        lead(x1+(.09 if k else -.02),yy,1,reach,rad,k)
def build_wall(post=1.72):
    def plate(name,x0,y0,x1,y1,z,mat,g="wall"):
        m=bpy.data.meshes.new(name); m.from_pydata([(x0,y0,z),(x1,y0,z),(x1,y1,z),(x0,y1,z)],[],[(0,1,2,3)]); return add(name,m,g,mat)
    plate("wall",-14,-7,post,7,0,M["wall"])
    # panels laid on it, their edges just catching light
    for i,(x0,y0,x1,y1) in enumerate(((-3.55,.55,-1.72,6),(.42,1.72,1.55,6),(-9,-6,-4.9,-1.15),(-1.05,-6,.9,-2.35))): bevelled(f"pan{i}",rrect(x0,y0,x1,y1,.03),.02,"wall",M["wall"],.006,2,z=0)
    st=M["part"]
    bevelled("post",rrect(post-.02,-8,post+.10,8,.01),.16,"wall",M["postm"],.012,3,z=-.02)
    for k in range(26):
        y=-3.2+k*.26; lathe(f"ph{k}",[(.017,.001),(.013,.001),(.012,-.01),(0,-.01)],"wall",M["black"],24,(post+.04,y,.1405))
    X0=post+.10
    # the rack, a way behind
    import random; random.seed(7)
    plate("back",X0-1,-7,X0+9,7,-3.2,M["black"],"rack")
    y=-3.6; i=0
    while y<4:
        h=random.choice((.16,.16,.30,.46)); z=-1.25-random.random()*.12; o=bevelled(f"sv{i}",rrect(X0-.6,y,X0+4,y+h-.02,.012),.5,"rack",random.choice((M["rackm"],M["rackd"],M["rackd"])),.006,2,z=z-.5)
        for q in range(26):
            x=X0-.3+q*.165
            if random.random()<.34: lathe(f"l{i}{q}",[(.013,0),(0,.004)],"rack",random.choice((M["rg"],M["rg"],M["rg"],M["ra"])),12,(x,y+h*.5+random.choice((-.03,.03)),z+.004))
            elif h>.2 and random.random()<.5: bevelled(f"v{i}{q}",rrect(x-.05,y+.05,x+.05,y+h-.08,.006),.02,"rack",M["black"],.002,1,z=z-.012)
        y+=h; i+=1
    for k in range(17):
        x=X0-.1+random.random()*2.6; y0=random.uniform(-.4,2.9); l=random.uniform(.8,1.9); z=-1.0+random.random()*.35; p=[]
        for q in range(41): f=q/40; p.append((x+.16*sin(f*pi*random.choice((1,1)))*(1 if k%2 else -1)+.05*sin(f*9+k),y0-l*f,z+.12*sin(f*pi)))
        tube(f"rc{k}",p,random.uniform(.022,.036),"rack",(M["cw"],M["co"],M["cg"],M["cw"],M["cg"])[k%5],4)
    for k,yy in enumerate((-1.02,-1.42)):
        a=[(X0+.36+.155*cos(t),yy+.155*sin(t),-.95) for t in [.75+i/40*4.8 for i in range(41)]]; tube(f"fan{k}",a,.030,"rack",M["rl"],5)
M["postm"]=steel("postm",(.13,.145,.15),.38,"y",.6,.05); M["rackm"]=steel("rackm",(.15,.165,.165),.4,"x",.3,.02); M["rackd"]=steel("rackd",(.07,.08,.082),.45,"x",.3,.02)
M["rg"]=glow("rg",(.1,1,.45),20); M["ra"]=glow("ra",(1,.5,.12),16); M["rl"]=glow("rl",(.22,1,.70),5); M["cw"]=plain("cw",(.42,.45,.43),.5); M["co"]=plain("co",(.42,.15,.035),.5); M["cg"]=plain("cg",(.06,.075,.075),.5)
# ---------- the sign-in panel, at the size and place it has on the page ----------
CW,CH=1.692,1.62
def build_card(cx=-3.96,cy=-.70):
    z=.05; d=.085; x0,x1,y0,y1=cx-CW/2,cx+CW/2,cy-CH/2,cy+CH/2; e=.082; t=.068; r=.05
    by=cy-CH*.03; bh=CH*.135; bd=.046
    # outline, clockwise from the right side's top, a bite out of each side
    R1=rrect(x0,y0,x1,y1,r,8); n=9; tr,tl,bl,br=R1[:n],R1[n:2*n],R1[2*n:3*n],R1[3*n:]
    left=[(x0,by+bh),(x0+bd,by+bh-.05),(x0+bd,by-bh+.05),(x0,by-bh)]; right=[(x1,by-bh),(x1-bd,by-bh+.05),(x1-bd,by+bh-.05),(x1,by+bh)]
    outer=tr+tl+left+bl+br+right
    ix0,ix1,iy0,iy1=x0+e,x1-e,y0+e*.95,y1-e*.95; I=rrect(ix0,iy0,ix1,iy1,.045,8); itr,itl,ibl,ibr=I[:n],I[n:2*n],I[2*n:3*n],I[3*n:]
    a,b=x0+CW*.62,x0+CW*.225; inner=itr+[(a+.052,iy1),(a,iy1-t),(b,iy1-t),(b-.052,iy1)]+itl+ibl+ibr
    bevelled("cframe",outer,d,"card",M["frame"],.011,5,holes=(inner,),z=z)
    bevelled("clip2",[(px*1,py) for px,py in outer],.02,"card",M["black"],.004,1,z=z-.012)
    bevelled("ctwill",rrect(ix0-.03,iy0-.03,ix1+.03,iy1+.03,.05),.012,"card",M["twill"],.002,1,z=z+.012)
    for i,(sx,sy) in enumerate(((x0+.052,y1-.052),(x1-.052,y1-.052),(x0+.052,y0+.052),(x1-.052,y0+.052))): screw(f"cs{i}",sx,sy,z+d-.0005,.030,"card")
    for sx in (x0+bd*.5+.004,x1-bd*.5-.004): bevelled(f"cb{sx:.2f}",rrect(sx-bd*.5,by-bh+.01,sx+bd*.5,by+bh-.01,.006),.02,"card",M["black"],.003,1,z=z+.01)
def build_plate(w,h,cx,cy):
    bevelled("plate",rrect(cx-w/2,cy-h/2,cx+w/2,cy+h/2,.024),.055,"plate",M["frame"],.010,5,z=.10)
def build_toggle(up,cx,cy):
    k=1/260; r=19.5*k; hexa=[(cx+r*cos(i/6*tau),cy+r*sin(i/6*tau)) for i in range(6)]; z=.08
    bevelled("nut",hexa,.030,"tog",M["part"],.004,3,z=z); 
    lathe("collar",[(15.4*k,.030),(15.4*k,.036),(14.2*k,.0385),(12.8*k,.036),(12.4*k,.032),(11.8*k,.036),(10.6*k,.0385),(9.6*k,.036),(9.0*k,.020),(0,.018)],"tog",M["part"],64,(cx,cy,z)); lathe("hole",[(9.2*k,.0312),(0,.0312)],"tog",M["black"],32,(cx,cy,z))
    # A ring of glass let into the collar: lit when it's on, dark when it's off, so nobody has to read the lever.
    lathe("lit",[(14.9*k,.0372),(14.5*k,.0412),(13.4*k,.0428),(12.3*k,.0412),(11.9*k,.0372)],"tog",M["ringon" if up else "ringoff"],96,(cx,cy,z))
    dr=Vector((0,(1 if up else -1)*.80,.60)).normalized(); p0=Vector((cx,cy,z+.022)); ln=27*k
    # A bat handle: a neck that swells into a rounded knob, big enough to read (and to want to push) at 40 pixels.
    lathe_on("lever",[(0,0),(4.6*k,0),(4.3*k,ln*.10),(4.7*k,ln*.34),(6.0*k,ln*.56),(7.6*k,ln*.74),(8.5*k,ln*.88),(8.6*k,ln*.97),(8.0*k,ln*1.07),(6.6*k,ln*1.15),(4.2*k,ln*1.205),(1.8*k,ln*1.225),(0,ln*1.228)],p0,dr,"tog",M["chrome"],64,60)
M["ringon"]=glow("ringon",(.045,1,.60),1.25); M["ringoff"]=plain("ringoff",(.010,.020,.019),.18)
M["chrome"]=steel("chrome",(.80,.84,.85),.27,None,.1,.0)

def glassmat(name,tint=(.86,.98,.96),rough=.0,ior=1.47,reflect=True):
    m,t,out=nodes(name); lp=N(t,"ShaderNodeLightPath"); g=N(t,"ShaderNodeBsdfGlass") if reflect else N(t,"ShaderNodeBsdfRefraction"); g.inputs["Color"].default_value=(*tint,1); g.inputs["Roughness"].default_value=rough; g.inputs["IOR"].default_value=ior
    tr=N(t,"ShaderNodeBsdfTransparent"); tr.inputs[0].default_value=(*tint,1); mx=N(t,"ShaderNodeMixShader"); mxf=N(t,"ShaderNodeMath",operation="MAXIMUM"); L(t,lp.outputs["Is Shadow Ray"],mxf.inputs[0]); L(t,lp.outputs["Is Diffuse Ray"],mxf.inputs[1]); L(t,mxf.outputs[0],mx.inputs[0]); L(t,g.outputs[0],mx.inputs[1]); L(t,tr.outputs[0],mx.inputs[2]); L(t,mx.outputs[0],out.inputs[0]); return m
M["glass"]=glassmat("glass",(.90,.985,.97)); M["domeglass"]=glassmat("domeglass",(.93,.99,.985))
def soft(name,color,power,lo,hi=1.0,tex=0.0):
    """Light that fades down the pane, with a little of the room in it."""
    m,t,o2=nodes(name); e=N(t,"ShaderNodeEmission"); e.inputs[0].default_value=(*color,1); tc=N(t,"ShaderNodeTexCoord"); sp=N(t,"ShaderNodeSeparateXYZ"); L(t,tc.outputs["Generated"],sp.inputs[0])
    mr=N(t,"ShaderNodeMapRange"); mr.inputs["To Min"].default_value=lo*power; mr.inputs["To Max"].default_value=hi*power; L(t,sp.outputs[1],mr.inputs[0]); nz=N(t,"ShaderNodeTexNoise"); nz.inputs["Scale"].default_value=3; nz.inputs["Detail"].default_value=6; L(t,tc.outputs["Generated"],nz.inputs["Vector"])
    a=N(t,"ShaderNodeMapRange"); a.inputs["From Min"].default_value=.36; a.inputs["From Max"].default_value=.64; a.inputs["To Min"].default_value=1-tex; a.inputs["To Max"].default_value=1; L(t,nz.outputs[0],a.inputs[0]); mu=N(t,"ShaderNodeMath",operation="MULTIPLY"); L(t,mr.outputs[0],mu.inputs[0]); L(t,a.outputs[0],mu.inputs[1]); L(t,mu.outputs[0],e.inputs[1]); L(t,e.outputs[0],o2.inputs[0]); return m
def pane(x,y,z,sx,sy,co,pw,cols=1,rows=1,gap=.05,look=(0,0,.25),lo=.35,tex=.3):
    c=Vector((x,y,z)); q=(Vector(look)-c).to_track_quat("-Z","Y"); w=(sx-gap*(cols-1))/cols; h=(sy-gap*(rows-1))/rows
    for i in range(cols):
        for j in range(rows):
            p=c+q@Vector((-sx/2+w/2+i*(w+gap),-sy/2+h/2+j*(h+gap),0)); k=card("p",p,look,w,h,co,1); k.rotation_euler=q.to_euler(); k.data.materials[0]=soft("s",co,pw,lo,1,tex); k.visible_diffuse=False
def windows():
    """The room the dome mirrors: a tall window upper left, the lit rack to the right, a lamp below."""
    pane(-1.25,2.0,1.05,3.6,2.6,(.76,.93,1),4.4,2,1,.05,lo=.14,tex=.28)
    pane(2.0,1.25,.80,2.3,2.0,(1,.55,.25),5.4,2,1,.10,lo=.12,tex=.75)
    pane(2.5,-.10,.75,.45,.9,(1,.70,.46),4.6,1,2,.05,lo=.4)
    pane(-.16,-2.0,1.5,.52,.34,(.70,1,.93),5.5,1,1,lo=.55,tex=.15); pane(.3,-2.9,.36,4.4,.36,(.30,1,.80),2.2,lo=.1); pane(-2.9,-.9,.36,3.2,.34,(.25,.9,.75),1.6,lo=.1); pane(0,3.1,.32,5.2,.3,(.5,1,.92),2.0,lo=.2)
def domeprofile(Rr=.698,H=.36,z0=.225,n=64): return [(Rr*sin(pi/2*(1-i/(n-1)))**.86 if i<n-1 else 0, z0+H*sin(pi/2*i/(n-1))) for i in range(n)]
def build_dome(mode):
    a=domeprofile(); b=[(r*.978,z-.013) for r,z in a]
    if mode=="look": windows()
    if mode!="ring": lathe("dome",a+b[::-1],"glass",M["domeglass"],256,smooth=180)
    if mode in("look","ring"):
        # A stand-in for the orb, for the glass and steel to mirror.
        m,t,o=nodes("orbm"); e=N(t,"ShaderNodeEmission"); e.inputs[0].default_value=(.22,1,.76,1); tc=N(t,"ShaderNodeNewGeometry"); wv=N(t,"ShaderNodeTexWave",bands_direction="Y"); wv.inputs["Scale"].default_value=3.4; wv.inputs["Distortion"].default_value=5; wv.inputs["Detail"].default_value=4; L(t,tc.outputs["Position"],wv.inputs["Vector"]); r=N(t,"ShaderNodeMapRange"); r.inputs["From Min"].default_value=.82; r.inputs["From Max"].default_value=1; r.inputs["To Min"].default_value=.06; r.inputs["To Max"].default_value=3.2; L(t,wv.outputs[0],r.inputs[0]); L(t,r.outputs[0],e.inputs[1]); L(t,e.outputs[0],o.inputs[0])
        bpy.ops.mesh.primitive_uv_sphere_add(segments=96,ring_count=48,radius=.50,location=(0,0,.30)); q=bpy.context.object; q.data.materials.append(m); q.visible_diffuse=False; q.visible_shadow=False
        if mode=="ring": q.visible_camera=False; q.visible_transmission=False
