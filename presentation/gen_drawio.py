#!/usr/bin/env python3
"""Write the draw.io sources of the talk's four diagrams.

Usage: gen_drawio.py <output directory>
Each diagram is a plain .drawio file, editable in draw.io; export them with
the drawio CLI (see export.sh) to the PNG and SVG the slides embed.
"""
import sys
from html import escape

NAVY = "#0B1530"
BLUE = "#1F6FB5"
CYAN = "#35B8DC"
INK = "#1D2733"
GREY = "#6B7785"
LINE = "#9AA5B1"
PALE = "#EEF4F9"
ORANGE = "#E8731A"
FONT = "fontFamily=Arial;"

# Styles. zebra-rs's own parts are navy, SONiC's are white, databases are
# pale cylinders, and whatever is new or planned is orange.
ZRS = FONT + f"rounded=1;arcSize=12;whiteSpace=wrap;html=1;fillColor={NAVY};strokeColor={NAVY};fontColor=#FFFFFF;fontSize=13;fontStyle=1;"
ZRS_IN = FONT + f"rounded=1;arcSize=14;whiteSpace=wrap;html=1;fillColor={BLUE};strokeColor={BLUE};fontColor=#FFFFFF;fontSize=12;fontStyle=1;"
SONIC = FONT + f"rounded=1;arcSize=12;whiteSpace=wrap;html=1;fillColor=#FFFFFF;strokeColor={INK};fontColor={INK};fontSize=12;fontStyle=1;strokeWidth=1.5;"
DB = FONT + f"shape=cylinder3;boundedLbl=1;size=8;whiteSpace=wrap;html=1;fillColor={PALE};strokeColor={BLUE};fontColor={INK};fontSize=12;fontStyle=1;strokeWidth=1.5;"
NEW = FONT + f"rounded=1;arcSize=12;whiteSpace=wrap;html=1;fillColor=#FFF3E8;strokeColor={ORANGE};fontColor={INK};fontSize=12;fontStyle=1;strokeWidth=2;"
GHOST = FONT + f"rounded=1;arcSize=12;whiteSpace=wrap;html=1;fillColor=#F5F6F8;strokeColor={LINE};fontColor={GREY};fontSize=12;dashed=1;"
FRAME = FONT + f"rounded=1;arcSize=4;whiteSpace=wrap;html=1;fillColor=none;strokeColor={LINE};dashed=1;verticalAlign=top;align=left;spacingLeft=8;spacingTop=2;fontColor={GREY};fontSize=12;fontStyle=1;"
BAND = FONT + f"rounded=1;arcSize=6;whiteSpace=wrap;html=1;fillColor={PALE};strokeColor=none;verticalAlign=top;align=left;spacingLeft=8;spacingTop=2;fontColor={GREY};fontSize=12;fontStyle=1;"
NOTE = FONT + f"text;html=1;whiteSpace=wrap;align=left;verticalAlign=middle;fontColor={GREY};fontSize=11;"
LABEL = FONT + f"text;html=1;whiteSpace=wrap;align=center;verticalAlign=middle;fontColor={INK};fontSize=12;fontStyle=1;"
STEP = FONT + f"ellipse;whiteSpace=wrap;html=1;fillColor={{c}};strokeColor=none;fontColor=#FFFFFF;fontSize=11;fontStyle=1;"

EDGE = FONT + "edgeStyle=orthogonalEdgeStyle;rounded=1;html=1;endArrow=block;endFill=1;endSize=6;strokeWidth=2;fontSize=11;labelBackgroundColor=#FFFFFF;"


class Diagram:
    def __init__(self, name, width, height):
        self.name, self.width, self.height = name, width, height
        self.cells = []
        self.n = 1

    def _id(self):
        self.n += 1
        return "c%d" % self.n

    def box(self, label, x, y, w, h, style):
        i = self._id()
        self.cells.append(
            f'<mxCell id="{i}" value="{escape(label, quote=True)}" style="{style}" vertex="1" parent="1">'
            f'<mxGeometry x="{x}" y="{y}" width="{w}" height="{h}" as="geometry"/></mxCell>')
        return i

    def step(self, number, x, y, color=BLUE):
        return self.box(str(number), x, y, 20, 20, STEP.format(c=color))

    def edge(self, src, dst, label="", color=INK, exit=None, entry=None, dashed=False, points=(), font=None):
        i = self._id()
        style = EDGE + f"strokeColor={color};fontColor={font or color};"
        if dashed:
            style += "dashed=1;"
        if exit:
            style += f"exitX={exit[0]};exitY={exit[1]};exitDx=0;exitDy=0;"
        if entry:
            style += f"entryX={entry[0]};entryY={entry[1]};entryDx=0;entryDy=0;"
        pts = ""
        if points:
            pts = '<Array as="points">' + "".join(f'<mxPoint x="{x}" y="{y}"/>' for x, y in points) + "</Array>"
        self.cells.append(
            f'<mxCell id="{i}" value="{escape(label, quote=True)}" style="{style}" edge="1" parent="1" source="{src}" target="{dst}">'
            f'<mxGeometry relative="1" as="geometry">{pts}</mxGeometry></mxCell>')
        return i

    def xml(self):
        return (
            '<mxfile host="app.diagrams.net" agent="zebra-rs presentation" version="24.7.17">\n'
            f'  <diagram id="{self.name}" name="{self.name}">\n'
            f'    <mxGraphModel dx="{self.width}" dy="{self.height}" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" '
            f'arrows="1" fold="1" page="1" pageScale="1" pageWidth="{self.width}" pageHeight="{self.height}" math="0" shadow="0">\n'
            '      <root>\n        <mxCell id="0"/>\n        <mxCell id="1" parent="0"/>\n        '
            + "\n        ".join(self.cells) +
            '\n      </root>\n    </mxGraphModel>\n  </diagram>\n</mxfile>\n')


def stage_one():
    """FRR's container and zebra-rs's, over the pipeline neither changes."""
    d = Diagram("stage-one-replacement", 940, 420)
    # FRR today
    d.box("bgp container today: docker-fpm-frr", 10, 10, 440, 250, FRAME)
    d.box("bgpcfgd", 30, 50, 110, 40, SONIC)
    d.box("vtysh", 30, 105, 110, 40, SONIC)
    for i, name in enumerate(("mgmtd", "bgpd", "staticd", "bfdd")):
        d.box(name, 170 + (i % 2) * 135, 50 + (i // 2) * 55, 120, 40, GHOST)
    d.box("zebra", 170, 160, 255, 40, GHOST)
    z = d.box("dplane_fpm_sonic plugin", 170, 208, 255, 34, GHOST)
    d.box("5 daemons and the<br>sockets between them", 30, 165, 135, 60, NOTE)

    # zebra-rs
    d.box("bgp container with zebra-rs: docker-fpm-zebra-rs", 490, 10, 440, 250, FRAME)
    d.box("bgpcfgd<br>zebra-rs backend", 510, 50, 130, 44, SONIC)
    d.box("vtysh = vtyctl<br>FRR-schema JSON", 510, 105, 130, 44, SONIC)
    d.box("vty shell<br>configure / commit", 510, 160, 130, 44, NEW)
    d.box("zebra-rs: one process", 665, 44, 250, 200, ZRS.replace("fontSize=13;", "fontSize=13;verticalAlign=top;spacingTop=4;"))
    d.box("BGP · BFD · static", 680, 78, 220, 34, ZRS_IN)
    d.box("YANG config · commit / rollback", 680, 118, 220, 34, ZRS_IN)
    d.box("RIB", 680, 158, 220, 34, ZRS_IN)
    zfib = d.box("FIB: netlink + FPM", 680, 198, 220, 34, ZRS_IN)

    # the common pipeline
    d.box("Unchanged below the routing container", 10, 300, 920, 110, BAND)
    names = [("fpmsyncd", SONIC, 110), ("APPL_DB", DB, 100), ("orchagent", SONIC, 110), ("ASIC_DB", DB, 100),
             ("syncd", SONIC, 100), ("SAI", SONIC, 80), ("ASIC", SONIC, 80)]
    x, ids = 40, []
    for name, style, w in names:
        ids.append(d.box(name, x, 340, w, 50, style))
        x += w + 31
    for a, b in zip(ids, ids[1:]):
        d.edge(a, b, color=INK)
    d.edge(z, ids[0], color=GREY, exit=(0.2, 1), entry=(0.3, 0), dashed=True,
           points=((221, 272), (73, 272)))
    d.edge(zfib, ids[0], "the same FPM stream, TCP 2620", color=NAVY, exit=(0.5, 1), entry=(0.7, 0),
           points=((790, 284), (117, 284)))
    return d


def fib_sync():
    """A route from the RIB to the ASIC, and the acknowledgement back."""
    d = Diagram("fib-sync", 940, 430)
    d.box("zebra-rs", 10, 10, 250, 300, ZRS.replace("fontSize=13;", "fontSize=14;verticalAlign=top;spacingTop=4;"))
    bgp = d.box("BGP<br>suppress-fib-pending", 30, 50, 210, 50, ZRS_IN)
    rib = d.box("RIB<br>best path, 'offloaded' mark", 30, 135, 210, 50, ZRS_IN)
    fib = d.box("FIB handle<br>netlink + FPM tee", 30, 220, 210, 60, ZRS_IN)
    kernel = d.box("Linux kernel FIB<br>(host netns)", 30, 360, 210, 50, SONIC)

    fpm = d.box("fpmsyncd<br>RouteSync", 390, 215, 130, 70, SONIC)
    appl = d.box("APPL_DB<br>ROUTE_TABLE", 565, 205, 130, 90, DB)
    orch = d.box("orchagent<br>RouteOrch", 740, 215, 120, 70, SONIC)
    state = d.box("APPL_STATE_DB<br>ROUTE_TABLE", 565, 40, 130, 90, DB)
    asicdb = d.box("ASIC_DB", 850, 330, 80, 80, DB)
    syncd = d.box("syncd", 725, 345, 95, 50, SONIC)
    sai = d.box("SAI → ASIC", 565, 345, 115, 50, SONIC)

    d.edge(bgp, rib, color="#FFFFFF", exit=(0.3, 1), entry=(0.3, 0))
    d.edge(rib, fib, color="#FFFFFF", exit=(0.3, 1), entry=(0.3, 0))
    d.edge(fib, kernel, "netlink", color=INK, exit=(0.3, 1), entry=(0.3, 0))
    d.edge(fib, fpm, color=BLUE, exit=(1, 0.5), entry=(0, 0.5))
    d.edge(fpm, appl, color=BLUE)
    d.edge(appl, orch, color=BLUE)
    d.edge(orch, asicdb, color=BLUE, exit=(1, 0.5), entry=(0.5, 0))
    d.edge(asicdb, syncd, color=BLUE)
    d.edge(syncd, sai, color=BLUE)
    # the acknowledgement
    d.edge(orch, state, color=ORANGE, exit=(0.5, 0), entry=(1, 0.5))
    d.edge(state, fpm, color=ORANGE, exit=(0, 0.5), entry=(0.5, 0))
    d.edge(fpm, rib, color=ORANGE, exit=(0.2, 0), entry=(1, 0.5), points=((416, 160),))
    d.edge(rib, bgp, color=ORANGE, exit=(0.7, 0), entry=(0.7, 1))

    for n, x, y, c in ((1, 100, 286, BLUE), (2, 305, 224, BLUE), (3, 532, 224, BLUE), (4, 707, 224, BLUE),
                       (5, 900, 270, BLUE), (6, 692, 318, BLUE), (7, 812, 150, ORANGE), (8, 305, 134, ORANGE),
                       (9, 186, 107, ORANGE)):
        d.step(n, x, y, c)
    blue = NOTE.replace(GREY, BLUE)
    orange = NOTE.replace(GREY, ORANGE)
    bold = lambda style: style.replace("fontSize=11;", "fontSize=12;fontStyle=1;")
    d.box("FPM, TCP 2620:<br>netlink messages", 272, 256, 115, 34, blue)
    d.box("install", 272, 300, 80, 20, bold(blue))
    d.box("RTM_NEWROUTE<br>+ RTM_F_OFFLOAD", 280, 166, 130, 34, orange)
    d.box("route programmed", 705, 60, 120, 20, orange)
    d.box("acknowledge", 272, 30, 100, 20, bold(orange))
    d.box("BGP advertises the route<br>only after 9", 272, 54, 150, 34, NOTE)
    return d


def management():
    """CONFIG_DB into zebra-rs, and a commit back out to CONFIG_DB."""
    d = Diagram("management-flow", 940, 430)
    d.box("host", 10, 10, 400, 410, FRAME)
    d.box("bgp container", 440, 10, 490, 410, FRAME)

    cli = d.box("SONiC CLI<br>config …", 30, 45, 120, 50, SONIC)
    cdb = d.box("CONFIG_DB", 30, 170, 120, 100, DB)
    gcu = d.box("Generic Config Updater<br>config apply-patch<br>YANG check, ordering", 220, 180, 170, 80, SONIC)
    writer = d.box("zebra-rs-configdb-writer<br>systemd service", 220, 330, 170, 56, NEW)

    cfgd = d.box("bgpcfgd<br>templates → vtyctl apply", 465, 45, 180, 54, SONIC)
    mirror = d.box("bgpcfgd mirror<br>whole CONFIG_DB as JSON", 465, 150, 180, 54, NEW)
    vty = d.box("vty shell<br>set / compare / commit", 465, 340, 180, 54, NEW)

    d.box("zebra-rs config manager", 700, 30, 215, 380,
          ZRS.replace("fontSize=13;", "fontSize=13;verticalAlign=top;spacingTop=4;"))
    native = d.box("native config<br>router bgp, static, …", 715, 70, 185, 54, ZRS_IN)
    sonic = d.box("'sonic' subtree<br>SONiC YANG models<br>146 modules", 715, 150, 185, 70, ZRS_IN)
    cand = d.box("candidate → running<br>commit / rollback", 715, 250, 185, 54, ZRS_IN)
    patch = d.box("JSON Patch (RFC 6902)<br>of the 'sonic' edits", 715, 330, 185, 54, ZRS_IN)

    # read path
    d.edge(cli, cdb, color=INK)
    d.edge(cdb, cfgd, color=BLUE, exit=(0.75, 0), entry=(0, 0.5), points=((120, 120), (430, 120), (430, 72)))
    d.edge(cfgd, native, color=BLUE)
    d.edge(cdb, mirror, color=BLUE, exit=(1, 0.15), entry=(0, 0.5), points=((200, 185), (200, 140), (450, 140), (450, 177)))
    d.edge(mirror, sonic, color=BLUE, exit=(1, 0.5), entry=(0, 0.4))
    # write path
    d.edge(vty, cand, color=ORANGE, exit=(1, 0.3), entry=(0, 0.5), points=((675, 356), (675, 277)))
    d.edge(cand, patch, color=ORANGE)
    d.edge(patch, writer, "gRPC: Wait / Done", color=ORANGE, exit=(0, 0.85), entry=(1, 0.85),
           points=((690, 376), (690, 405), (430, 405), (430, 378)))
    d.edge(writer, gcu, color=ORANGE)
    d.edge(gcu, cdb, color=ORANGE)

    for n, x, y, c in ((1, 300, 110, BLUE), (2, 660, 50, BLUE), (3, 300, 130, BLUE), (4, 660, 155, BLUE),
                       (5, 652, 300, ORANGE), (6, 797, 308, ORANGE), (7, 458, 396, ORANGE), (8, 312, 288, ORANGE),
                       (9, 176, 198, ORANGE)):
        d.step(n, x, y, c)
    d.box("read: CONFIG_DB → zebra-rs", 30, 300, 180, 20,
          NOTE.replace(GREY, BLUE).replace("fontSize=11;", "fontSize=11;fontStyle=1;"))
    d.box("write: commit → CONFIG_DB", 30, 322, 180, 20,
          NOTE.replace(GREY, ORANGE).replace("fontSize=11;", "fontSize=11;fontStyle=1;"))
    d.box("then back to 3: the mirror<br>shows what SONiC accepted", 30, 346, 180, 34, NOTE)
    return d


def sai_direct():
    """Today's route path beside the planned one."""
    d = Diagram("sai-direct-plan", 940, 400)
    d.box("Stage one: today", 10, 10, 920, 165, BAND)
    z1 = d.box("zebra-rs<br>FIB: FPM tee", 30, 60, 120, 70, ZRS)
    names = [("fpmsyncd", SONIC, 95), ("APPL_DB", DB, 90), ("orchagent", SONIC, 95), ("ASIC_DB", DB, 90),
             ("syncd", SONIC, 80), ("SAI", SONIC, 60), ("ASIC", SONIC, 70)]
    x, prev = 185, z1
    for name, style, w in names:
        cur = d.box(name, x, 65, w, 60, style)
        d.edge(prev, cur, color=INK)
        prev, x = cur, x + w + 22
    d.box("netlink in FPM frames → Redis rows → SAI objects: three encodings, "
          "and an acknowledgement that returns the same way", 185, 135, 730, 30, NOTE)

    d.box("Stage two: planned", 10, 205, 920, 185, BAND)
    z2 = d.box("zebra-rs", 30, 245, 330, 125, ZRS.replace("fontSize=13;", "fontSize=13;verticalAlign=top;spacingTop=4;"))
    d.box("RIB", 45, 285, 90, 60, ZRS_IN)
    back = d.box("FIB: SAI backend<br>routes, next hop groups", 150, 285, 195, 60, NEW)
    sai = d.box("SAI API", 560, 285, 120, 60, NEW)
    asic = d.box("ASIC", 800, 285, 100, 60, SONIC)
    d.edge(back, sai, "route and next hop objects, bulk", color=ORANGE, exit=(1, 0.3), entry=(0, 0.3))
    d.edge(sai, back, "status of each object", color=ORANGE, exit=(0, 0.75), entry=(1, 0.75), dashed=True)
    d.edge(sai, asic, color=ORANGE)
    d.box("one encoding, a direct answer for each route; "
          "restart reconciles zebra-rs's RIB with what the ASIC holds", 385, 352, 530, 30, NOTE)
    return d


def main():
    out = sys.argv[1]
    for build in (stage_one, fib_sync, management, sai_direct):
        d = build()
        with open(f"{out}/{d.name}.drawio", "w") as f:
            f.write(d.xml())
        print(d.name)


if __name__ == "__main__":
    main()
