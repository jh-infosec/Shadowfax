"""The glass dome: only what it mirrors."""
import sys
from model import *
# The dome on its own: glass that only shows what it reflects, over nothing.
px=float(sys.argv[1]); spp=int(sys.argv[2]); out=sys.argv[3]
m,t,o_=nodes("dome"); tr=N(t,"ShaderNodeBsdfTransparent"); gl=N(t,"ShaderNodeBsdfGlossy"); gl.inputs["Roughness"].default_value=.012; gl.inputs["Color"].default_value=(1,1,1,1)
fr=N(t,"ShaderNodeFresnel"); fr.inputs[0].default_value=1.75; mx=N(t,"ShaderNodeMixShader"); L(t,fr.outputs[0],mx.inputs[0]); L(t,tr.outputs[0],mx.inputs[1]); L(t,gl.outputs[0],mx.inputs[2]); L(t,mx.outputs[0],o_.inputs[0])
a=domeprofile(); lathe("dome",a,"dome",m,256,smooth=180); lathe("dome2",[(r*.978,z-.013) for r,z in a],"dome",m,256,smooth=180)
world(.004); windows()
camera(-.8,.8,-.8,.8,px); render(out,spp,alpha=False)
