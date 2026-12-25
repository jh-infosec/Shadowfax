"""Shadowfax's mark (v1.62): an eye whose two even lids are open at opposite
corners, so it is nearly an S. Drawn from circles and centred on 0,0; pixels,
y up, 64 by 41. Needs shapely."""
from shapely.affinity import rotate
from shapely.geometry import Point, Polygon
from shapely.ops import unary_union


def circle(r, x=0.0, y=0.0):
    return Point(x, y).buffer(r, quad_segs=48)


def lens(a, h):
    r = (a * a + h * h) / (2 * h)
    return circle(r, 0, h - r).intersection(circle(r, 0, r - h))


def mark(thick=8.1, pupil=7.8):
    ring = lens(32, 20.5).difference(lens(32 - thick * 1.06, 20.5 - thick))
    corner = Polygon([(11, 0), (40, 0), (40, -24), (26, -24)])
    return unary_union([ring.difference(unary_union([corner, rotate(corner, 180, origin=(0, 0))])), circle(pupil)])


def outlines(shape=None):
    shape = (shape or mark()).simplify(0.02)
    return [list(p.exterior.coords)[:-1] for p in shape.geoms]
