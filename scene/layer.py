"""One layer of the scene: what, pixels to a radius, samples, file, window."""
import sys,time; t=time.time()
from model import *
what,px,spp,out=sys.argv[1],float(sys.argv[2]),int(sys.argv[3]),sys.argv[4]; win=list(map(float,sys.argv[5].split(","))) if len(sys.argv)>5 else [-7.4,4.2,-3.0,2.7]
if what in ("wall","cables","all","term","ring"): build_cables(); build_terminal(); build_ring()
if what in ("wall","all"): build_wall()
if what=="card": build_card()
if what=="plate": build_plate(1.385,.178,-3.96,-1.24)
if what in ("up","down"): build_toggle(what=="up",-1.15,.35)
lights(orb=what not in("card","plate","up","down"))
if what=="ring": build_dome("ring")
if what in ("up","down"): S.world.node_tree.nodes["Background"].inputs[1].default_value=.10; card("lv",(-2.3,2.1,2.3),(-1.15,.35,.1),2.3,1.9,(.86,.97,1),6.5); card("lb",(-1.5,-2.4,.7),(-1.15,.35,.1),3.2,.9,(.42,.95,.95),1.5); card("lt",(-1.5,3.0,.5),(-1.15,.35,.1),3.2,.8,(.7,.95,1),2.6); card("lr",(1.3,-.5,.9),(-1.15,.35,.1),.8,1.4,(1,.62,.36),1.6)
print("built",round(time.time()-t))
if what=="wall": show(("wall","rack"))
if what=="cables": show(("cables",))
if what=="term": show(("terminal",))
if what=="ring": show(("ring","glass"))
camera(*win,px,dof=.38 if what in("wall","all") else None); render(out,spp,alpha=what not in("wall","all")); print("done",round(time.time()-t))
