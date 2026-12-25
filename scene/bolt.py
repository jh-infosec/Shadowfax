"""The one bolt every housing is held with: the sign-in panel's, a steel cap
with a black hex socket, sitting in a hole of its own. Pixels."""
from model import *
u=1/260
_m={}
def _mats():
    if not _m: _m.update(cap=steel("cap2",(.50,.55,.565),.21,None,.35,.03,pits=.03,scratch=.6),hole=steel("ho",(.035,.04,.042),.4,None,.3,.02),pin=steel("pin",(.12,.135,.14),.3,None,.3,.02))
    return _m
def bolt(name,x,y,top,r,turn,g="kit"):
    m=_mats(); C=lambda q,n=72:[(q*cos(i/n*tau)*u,q*sin(i/n*tau)*u) for i in range(n)]
    def put(k,pts,d,z0,mat,bev,seg,a=0,holes=()):
        o=bevelled(name+k,pts,d*u,g,mat,bev*u,seg,holes=holes,z=z0*u); o.location.x=x*u; o.location.y=y*u; o.rotation_euler.z=a
    # The hole's turned edge, the dark gap round the cap, the cap, and down in its socket.
    lathe(name+"r",[((r*1.42)*u,(top+.02)*u),((r*1.36)*u,(top+.10)*u),((r*1.22)*u,(top-.25)*u),((r*1.17)*u,(top+.03)*u)],g,m["cap"],72,(x*u,y*u,0))
    put("g",C(r*1.19),.10,top+.0,M["black"],.02,1); put("c",C(r),2.7,top+.1,m["cap"],.85*r/6.4,6,turn,([(r*.53*cos(i/6*tau)*u,r*.53*sin(i/6*tau)*u) for i in range(6)],))
    put("f",C(r*.7),.3,top+.12,m["hole"],.05,1); put("p",C(r*.24),.12,top+.42,m["pin"],.04,1)
