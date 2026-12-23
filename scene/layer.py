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
if what in ("up","down"): S.world.node_tree.nodes["Background"].inputs[1].default_value=.14; card("lv",(-1.15,3.2,2.6),(-1.15,.35,.1),2.4,1.6,(.85,.96,1),2.2)
print("built",round(time.time()-t))
if what=="wall": show(("wall","rack"))
if what=="cables": show(("cables",))
if what=="term": show(("terminal",))
if what=="ring": show(("ring","glass"))
camera(*win,px,dof=.38 if what in("wall","all") else None); render(out,spp,alpha=what not in("wall","all")); print("done",round(time.time()-t))
