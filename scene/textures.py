"""The carbon weave, the wall and the two fonts, made once."""
import os; os.makedirs("tex",exist_ok=True)
import numpy as np
from PIL import Image
# carbon twill: colour and height, one tile of 4x4 tows
n=512; t=n//4; yy,xx=np.mgrid[0:n,0:n]; col=xx//t; row=yy//t; over=((col-row)%4)<2
u=(xx%t)/t; v=(yy%t)/t
def run(c,r): return None
h=np.where(over, np.sin(np.pi*u)**.6, 0.75*np.sin(np.pi*v)**.6)
fib=np.where(over, .5+.5*np.sin(xx*2*np.pi/5.3), .5+.5*np.sin(yy*2*np.pi/5.3))
c=np.where(over,.34,.12)*(0.75+.25*fib)
Image.fromarray((c*255).astype('uint8')).save("tex/twill_c.png"); Image.fromarray((np.clip(h*.85+.15*fib,0,1)*255).astype('uint8')).save("tex/twill_h.png")
# wall weave
n=64; yy,xx=np.mgrid[0:n,0:n]; d=np.minimum(np.hypot((xx%32)-16,(yy%32)-16),np.hypot(((xx+16)%32)-16,((yy+16)%32)-16))
Image.fromarray((np.clip((d-5)/7,0,1)*255).astype('uint8')).save("tex/wall_h.png")

# Blender and Pillow want plain font files.
from fontTools.ttLib import TTFont
for a,b in (("jetbrains-mono-latin-500-normal","mono"),("sora-latin-700-normal","sora700")):
    f=TTFont(f"../frontend/src/fonts/{a}.woff2"); f.flavor=None; f.save(f"tex/{b}.ttf")
