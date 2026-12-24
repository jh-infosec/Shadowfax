"""The light inside the cables: every lamp out and the cables' cores lit, so
what's left is only what gets out through the joints, the slits and the braid,
and what that throws on the wall. The dashboard shows a piece of it round each
signal as it runs."""
import sys
from model import *
px=float(sys.argv[1]); spp=int(sys.argv[2]); out=sys.argv[3]; win=list(map(float,sys.argv[4].split(",")))
def through(name,front,back):
    """A sleeve that lets a little light through: most where it's thickest behind, least at its edge."""
    m,t,o=nodes(name); e=N(t,"ShaderNodeEmission"); w=N(t,"ShaderNodeLayerWeight"); w.inputs[0].default_value=.5; r=N(t,"ShaderNodeMapRange"); r.inputs["To Min"].default_value=front; r.inputs["To Max"].default_value=back; L(t,w.outputs["Facing"],r.inputs[0]); L(t,r.outputs[0],e.inputs[1])
    d=N(t,"ShaderNodeBsdfPrincipled"); d.inputs["Base Color"].default_value=(.5,.5,.5,1); d.inputs["Roughness"].default_value=.35; d.inputs["Metallic"].default_value=.6; a=N(t,"ShaderNodeAddShader"); L(t,e.outputs[0],a.inputs[0]); L(t,d.outputs[0],a.inputs[1]); L(t,a.outputs[0],o.inputs[0]); return m
build_cables(); build_wall()
core=glow("core",(1,1,1),9); slit=glow("slit",(1,1,1),6)
swap={M["black"].name:core,M["led"].name:slit,M["ledsoft"].name:slit,M["sleeve"].name:through("sl",.17,.02),M["ferrule"].name:through("fe",.16,.02),M["wire"].name:through("w1",.10,.02),M["wire2"].name:through("w2",.10,.02),M["plug"].name:through("pl",.05,.01)}
for ob in groups["cables"].objects:
    for s in ob.material_slots:
        if s.material and s.material.name in swap: s.material=swap[s.material.name]
wall=plain("dim",(.55,.55,.55),.7)
for ob in groups["wall"].objects:
    for s in ob.material_slots: s.material=wall
if "rack" in groups:
    for ob in groups["rack"].objects: ob.hide_render=True
world(0); show(("cables","wall")); S.view_settings.view_transform="Standard"; S.view_settings.look="None"
camera(*win,px); render(out,spp,alpha=False)
