"""Shadowfax's mark (v1.66.2): one eye, parted by an S, with the pupil in the
middle. An eye first, and then, if you look twice, yin and yang: what's being
watched and what watches it. Its lines are thick enough to read at 16 pixels.

Pixels, y up, centred on 0,0 and 67 wide. Needs shapely.
    python mark.py         prints it as an SVG path in a square of 512, with
                           heavier lines, for the favicon, the tray and the report"""
import math
from shapely.affinity import scale, translate
from shapely.geometry import LineString, Point, box
from shapely.ops import unary_union


def circle(r, x=0.0, y=0.0):
    return Point(x, y).buffer(r, quad_segs=64)


def lens(a, h):
    """Two arcs that meet in corners: a from the middle to a corner, h to the top."""
    r = (a * a + h * h) / (2 * h)
    return circle(r, 0, h - r).intersection(circle(r, 0, r - h))


def ess(a, h, n=90):
    """The S, laid on its side: over, then under."""
    over = [(-a / 2 - a / 2 * math.cos(math.pi * k / n), h * math.sin(math.pi * k / n)) for k in range(n + 1)]
    return over + [(-x, -y) for x, y in over[-2::-1]]


def mark(line=6.3, pupil=7.8):
    eye = lens(34, 22)
    ring = pupil + line * .92
    halves = eye.difference(unary_union([LineString(ess(36.4, 16.5)).buffer(line / 2, quad_segs=16), circle(ring)]))
    out = [circle(pupil)]
    for g in (g for g in halves.geoms if g.area > 20):
        g = g.buffer(-.7).buffer(1.4).buffer(-.7)
        # The end at the corner of the eye is rounder than the other one.
        out.append(unary_union([g.intersection(box(-28, -60, 28, 60)), g.buffer(-3.2).buffer(3.2, quad_segs=48)]))
    s = unary_union(out)
    a, b, c, d = s.bounds
    k = 67 / (c - a)
    return scale(translate(s, -(a + c) / 2, -(b + d) / 2), k, k, origin=(0, 0))


def outlines(shape=None):
    shape = (shape or mark()).simplify(0.01)
    return [list(p.exterior.coords)[:-1] for p in shape.geoms]


def path(size=512, width=384, line=7.2):
    k = width / 67
    return "".join("M" + "L".join(f"{size / 2 + x * k:.1f} {size / 2 - y * k:.1f}" for x, y in p) + "Z"
                   for p in outlines(mark(line, 7.4).simplify(0.06)))


if __name__ == "__main__":
    print(path())
