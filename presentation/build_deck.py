#!/usr/bin/env python3
"""Build the talk's deck on the SONiC template.

Usage: build_deck.py <template.pptx> <diagrams dir> <output.pptx>
"""
import sys

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Inches, Pt

NAVY = RGBColor(0x09, 0x16, 0x2D)
BLUE = RGBColor(0x1F, 0x6F, 0xB5)
ORANGE = RGBColor(0xE8, 0x73, 0x1A)
INK = RGBColor(0x1D, 0x27, 0x33)
GREY = RGBColor(0x5B, 0x67, 0x75)
PALE = RGBColor(0xEE, 0xF4, 0xF9)
WARM = RGBColor(0xFF, 0xF3, 0xE8)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
CODE = RGBColor(0xD7, 0xE6, 0xF5)

L_TITLE, L_CLOSE, L_SECTION, L_CONTENT = 0, 1, 2, 3
LEFT, WIDTH = 0.34, 9.32          # the content column of the template
TOP = 1.15                        # below the title and the logo


def text(slide, s, x, y, w, h, size=14, color=INK, bold=False, align=PP_ALIGN.LEFT,
         anchor=MSO_ANCHOR.TOP, font="Arial", name=None):
    """A text box. `s` is a string or a list of paragraphs; a paragraph is a
    string or a list of (text, {bold, color, size}) runs."""
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    if name:
        box.name = name
    frame = box.text_frame
    frame.word_wrap = True
    frame.vertical_anchor = anchor
    for side in ("left", "right", "top", "bottom"):
        setattr(frame, "margin_" + side, 0)
    paragraphs = s if isinstance(s, list) else [s]
    for i, paragraph in enumerate(paragraphs):
        p = frame.paragraphs[0] if i == 0 else frame.add_paragraph()
        p.alignment = align
        if i:
            p.space_before = Pt(6)
        runs = paragraph if isinstance(paragraph, list) else [(paragraph, {})]
        for run_text, style in runs:
            r = p.add_run()
            r.text = run_text
            r.font.name = style.get("font", font)
            r.font.size = Pt(style.get("size", size))
            r.font.bold = style.get("bold", bold)
            r.font.color.rgb = style.get("color", color)
    return box


def panel(slide, x, y, w, h, fill=PALE, line=None, radius=0.06, name=None):
    shape = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(x), Inches(y), Inches(w), Inches(h))
    shape.adjustments[0] = radius
    shape.fill.solid()
    shape.fill.fore_color.rgb = fill
    if line is None:
        shape.line.fill.background()
    else:
        shape.line.color.rgb = line
        shape.line.width = Pt(1.5)
    shape.shadow.inherit = False
    if name:
        shape.name = name
    return shape


def badge(slide, label, x, y, color, w=0.42):
    """A numbered or lettered disc: the deck's repeated mark."""
    shape = slide.shapes.add_shape(MSO_SHAPE.OVAL, Inches(x), Inches(y), Inches(w), Inches(w))
    shape.fill.solid()
    shape.fill.fore_color.rgb = color
    shape.line.fill.background()
    shape.shadow.inherit = False
    frame = shape.text_frame
    for side in ("left", "right", "top", "bottom"):
        setattr(frame, "margin_" + side, 0)
    frame.vertical_anchor = MSO_ANCHOR.MIDDLE
    p = frame.paragraphs[0]
    p.alignment = PP_ALIGN.CENTER
    r = p.add_run()
    r.text = label
    r.font.size, r.font.bold, r.font.name = Pt(14), True, "Arial"
    r.font.color.rgb = WHITE
    return shape


def chip(slide, label, x, y, color, w=1.25):
    shape = panel(slide, x, y, w, 0.28, fill=color, radius=0.5)
    frame = shape.text_frame
    for side in ("left", "right", "top", "bottom"):
        setattr(frame, "margin_" + side, 0)
    frame.vertical_anchor = MSO_ANCHOR.MIDDLE
    p = frame.paragraphs[0]
    p.alignment = PP_ALIGN.CENTER
    r = p.add_run()
    r.text = label
    r.font.size, r.font.bold, r.font.name = Pt(11), True, "Arial"
    r.font.color.rgb = WHITE
    return shape


class Deck:
    def __init__(self, template, diagrams):
        self.prs = Presentation(template)
        self.diagrams = diagrams
        self.template_slides = len(self.prs.slides)

    def content(self, title, notes):
        slide = self.prs.slides.add_slide(self.prs.slide_layouts[L_CONTENT])
        for shape in list(slide.placeholders):
            if shape.placeholder_format.idx == 2:
                shape._element.getparent().remove(shape._element)
        t = slide.shapes.title
        t.left, t.top, t.width, t.height = Inches(LEFT), Inches(0.2), Inches(7.7), Inches(0.62)
        t.text_frame.text = title
        slide.notes_slide.notes_text_frame.text = notes
        return slide

    def section(self, title, sub, notes):
        slide = self.prs.slides.add_slide(self.prs.slide_layouts[L_SECTION])
        t = slide.shapes.title
        # Setting only `top` on a placeholder that inherits its position writes
        # a zero-size box at x=0, and the title runs off the slide's left edge.
        # Take the rest of the box from the layout.
        inherited = slide.slide_layout.placeholders.get(idx=t.placeholder_format.idx)
        t.left, t.width, t.height = inherited.left, inherited.width, inherited.height
        t.top = Inches(1.35)
        t.text_frame.text = title
        text(slide, sub, 0.37, 2.3, 7.4, 0.5, size=18, color=BLUE)
        slide.notes_slide.notes_text_frame.text = notes
        return slide

    def diagram(self, title, name, takeaway, notes):
        slide = self.content(title, notes)
        w, top = 8.3, 1.06
        picture = slide.shapes.add_picture(f"{self.diagrams}/{name}.png", Inches((10 - w) / 2), Inches(top),
                                           width=Inches(w))
        picture.name = "Diagram: " + name
        bottom = top + picture.height / 914400
        text(slide, takeaway, LEFT, bottom + 0.06, 8.8, 5.26 - bottom - 0.06, size=12, color=GREY,
             anchor=MSO_ANCHOR.MIDDLE)
        return slide

    def drop_template_slides(self):
        ids = self.prs.slides._sldIdLst
        for sld in list(ids)[:self.template_slides]:
            self.prs.part.drop_rel(sld.rId)
            ids.remove(sld)


def build(template, diagrams, out):
    deck = Deck(template, diagrams)
    prs = deck.prs

    # 1. Title
    s = prs.slides.add_slide(prs.slide_layouts[L_TITLE])
    panel(s, 1.2, 3.2, 7.6, 1.55, fill=WHITE, radius=0.08)
    text(s, "New routing stack zebra-rs on SONiC", 1.3, 3.3, 7.4, 0.55, size=26, bold=True, color=NAVY,
         align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE)
    text(s, [[("Kunihiro Ishiguro", {"bold": True, "color": INK})],
             "Creator of GNU Zebra and zebra-rs"], 1.3, 3.95, 7.4, 0.7, size=14, color=GREY,
         align=PP_ALIGN.CENTER)
    s.notes_slide.notes_text_frame.text = (
        "Twenty minutes. Two stages: replacing FRR in place, which runs today, and a direct path to SAI, "
        "which is the plan. I will show the architecture of both, in detail for FIB sync and for management.")

    # 2. The two stages
    s = deck.content("Two stages to a modern routing stack",
                     "Stage one is built and running on a SONiC virtual switch. Stage two is a plan: "
                     "say so plainly here, and again on its own slides.")
    for i, (label, color, fill, status, head, lines) in enumerate((
        ("1", BLUE, PALE, "RUNNING",
         "Replace FRR in place",
         ["zebra-rs takes the bgp container's slot: one process instead of five daemons",
          "Routes reach the ASIC through the FPM path SONiC already has",
          "CONFIG_DB and zebra-rs's own YANG config meet in one commit model"]),
        ("2", ORANGE, WARM, "PLANNED",
         "Program SAI directly",
         ["zebra-rs writes route and next hop objects through the SAI API",
          "Fewer translation layers between the RIB and the ASIC",
          "Graceful restart becomes a reconcile of two tables"]),
    )):
        x = LEFT + i * 4.76
        panel(s, x, TOP, 4.56, 3.1, fill=fill)
        badge(s, label, x + 0.25, TOP + 0.25, color)
        text(s, "Stage " + ("one" if i == 0 else "two"), x + 0.82, TOP + 0.2, 1.5, 0.25, size=12, color=GREY, bold=True)
        chip(s, status, x + 3.06, TOP + 0.18, color)
        text(s, head, x + 0.82, TOP + 0.45, 3.5, 0.35, size=18, bold=True, color=NAVY)
        text(s, [[("•  ", {"color": color, "bold": True}), (line, {})] for line in lines],
             x + 0.25, TOP + 1.05, 4.06, 1.95, size=14)
    text(s, "What you will see: both architectures, the migration between them, and what each one changes for an operator.",
         LEFT, 4.4, 8.8, 0.6, size=13, color=GREY, anchor=MSO_ANCHOR.MIDDLE)

    # 3. What zebra-rs is
    s = deck.content("zebra-rs: one daemon, one configuration",
                     "The abstract's point: unlike an L3-only routing daemon, zebra-rs covers L3, L2 and "
                     "supporting services under one YANG-based configuration with commit and rollback.")
    cards = (
        ("A", "One process", "BGP, OSPF, IS-IS, RIB and FIB in a single Rust daemon. No sockets between daemons."),
        ("B", "YANG-native", "The configuration tree is built from YANG models; every value is checked as it is typed."),
        ("C", "Commit / rollback", "Edits collect in a candidate. Nothing changes until commit; an earlier commit can be loaded back."),
        ("D", "Beyond L3", "L2, and services such as DHCP, DNS, VRRP and IPsec, in the same tree and the same commit."),
    )
    for i, (label, head, body) in enumerate(cards):
        x = LEFT + (i % 2) * 4.76
        y = TOP + (i // 2) * 1.55
        panel(s, x, y, 4.56, 1.45)
        badge(s, label, x + 0.22, y + 0.22, BLUE)
        text(s, head, x + 0.82, y + 0.2, 3.5, 0.32, size=16, bold=True, color=NAVY)
        text(s, body, x + 0.82, y + 0.55, 3.55, 0.85, size=14)
    text(s, [[("kubectl apply for routers: ", {"bold": True, "color": NAVY}),
              ("hand the daemon the configuration you want as YAML; it works out the changes. Applying it twice changes nothing.", {})]],
         LEFT, 4.35, 8.8, 0.7, size=13, color=GREY, anchor=MSO_ANCHOR.MIDDLE)

    # 4. Section
    deck.section("Stage one", "Replace FRR in place",
                 "The first stage, and the one that exists. Everything on the next slides runs on a SONiC VS image.")

    # 5. Replacement
    deck.diagram("Same container slot, same pipeline below", "stage-one-replacement",
                 "SONiC never lets a routing daemon touch the ASIC, so replacing FRR needs no new dataplane path: "
                 "fpmsyncd, APPL_DB, orchagent, syncd and SAI are untouched.",
                 "Left: FRR's five daemons and the SONiC FPM plugin. Right: one zebra-rs process. The container "
                 "name, the service unit and the network namespace are the same. bgpcfgd got a zebra-rs backend, "
                 "and vtysh is zebra-rs's client answering in FRR's JSON schema so show commands and monitors keep working.")

    # 6. FIB sync
    deck.diagram("FIB sync: install, then acknowledge", "fib-sync",
                 "Blue installs a route (1 to 6). Orange is the ASIC's answer (7 to 9): zebra-rs marks the route "
                 "offloaded, and BGP advertises it only then.",
                 "1: the kernel gets the route over netlink. 2: the same route is teed to fpmsyncd as a netlink "
                 "message in an FPM frame over TCP 2620. 3 to 6: fpmsyncd writes APPL_DB, orchagent programs "
                 "ASIC_DB, syncd calls SAI. 7: orchagent records the result in APPL_STATE_DB. 8: fpmsyncd sends "
                 "RTM_NEWROUTE back on the same socket with RTM_F_OFFLOAD. 9: the RIB marks the route offloaded, "
                 "shown in 'show ip route', and BGP's suppress-fib-pending releases the advertisement. "
                 "Withdrawals are never held back, and a lost acknowledgement releases on a timeout.")

    # 7. Management
    deck.diagram("Management flow: CONFIG_DB in, commit out", "management-flow",
                 "Blue: CONFIG_DB reaches zebra-rs twice, as BGP configuration and as a mirror of every table. "
                 "Orange: a commit in zebra-rs goes back through SONiC's own updater.",
                 "Read path. 1 and 2: bgpcfgd renders its templates into zebra-rs configuration, as it does for "
                 "FRR. 3 and 4: a mirror hands zebra-rs the whole of CONFIG_DB, which appears as a 'sonic' subtree "
                 "whose schema is SONiC's own YANG models. Write path. 5 and 6: an operator edits and commits; "
                 "zebra-rs turns the edits into a JSON Patch. 7: a small service on the host takes it over gRPC. "
                 "8 and 9: it runs 'config apply-patch', so SONiC validates and orders the change and writes "
                 "CONFIG_DB. The mirror then shows what SONiC accepted. zebra-rs never writes CONFIG_DB itself.")

    # 8. The operator's view
    s = deck.content("One commit for the whole switch",
                     "A real session from the lab image. The patch is what SONiC's updater receives. "
                     "If SONiC refuses it, for a VLAN member of a VLAN that does not exist say, the refusal is "
                     "the commit's answer, word for word.")
    panel(s, LEFT, TOP, 5.5, 3.3, fill=NAVY, radius=0.04, name="Terminal")
    session = [
        ("sonic> configure", WHITE),
        ("sonic# set sonic VLAN Vlan300 vlanid 300", WHITE),
        ("sonic# set sonic PORT Ethernet8 mtu 9000", WHITE),
        ("sonic# compare config-db", WHITE),
        ('[{"op":"replace",', CODE),
        ('  "path":"/PORT/Ethernet8/mtu","value":"9000"},', CODE),
        (' {"op":"add","path":"/VLAN/Vlan300",', CODE),
        ('  "value":{"vlanid":"300"}}]', CODE),
        ("sonic# commit", WHITE),
    ]
    text(s, [[(line, {"color": color})] for line, color in session], LEFT + 0.22, TOP + 0.2, 5.1, 3.1,
         size=11, font="Courier New")
    for i, (head, body) in enumerate((
        ("Checked as you type", "Each value is tested against SONiC's YANG model before it enters the candidate."),
        ("See it first", "compare config-db prints the exact patch SONiC will be asked to apply."),
        ("All or nothing", "SONiC's updater validates and orders the change. Its refusal is the commit's refusal."),
    )):
        y = TOP + 0.05 + i * 1.1
        badge(s, str(i + 1), 6.1, y + 0.03, BLUE, w=0.36)
        text(s, head, 6.6, y, 3.05, 0.3, size=14, bold=True, color=NAVY)
        text(s, body, 6.6, y + 0.3, 3.05, 0.8, size=12, color=INK)
    text(s, "Ports, VLANs and interfaces from SONiC's tables; BGP, OSPF and policy from zebra-rs's own: one shell, one commit.",
         LEFT, 4.58, 8.8, 0.5, size=13, color=GREY, anchor=MSO_ANCHOR.MIDDLE)

    # 9. Numbers
    s = deck.content("Stage one, measured on a SONiC VS",
                     "All four from the virtual switch image built with zebra-rs as the routing stack. "
                     "Hardware platforms have not been run yet.")
    stats = (
        ("146", "of 146 SONiC YANG modules load as the schema of the 'sonic' subtree"),
        ("1,282", "configuration lines mirrored from 23 CONFIG_DB tables at boot"),
        ("~5 s", "for a commit of a VLAN, an MTU and a description to reach CONFIG_DB and the kernel"),
        ("0", "changes to fpmsyncd, orchagent, syncd or SAI"),
    )
    for i, (number, label) in enumerate(stats):
        x = LEFT + i * 2.38
        panel(s, x, TOP, 2.18, 2.75)
        text(s, number, x + 0.15, TOP + 0.2, 1.88, 0.9, size=44, bold=True, color=BLUE, anchor=MSO_ANCHOR.MIDDLE)
        text(s, label, x + 0.15, TOP + 1.2, 1.88, 1.45, size=14, color=INK)
    text(s, [[("Also verified: ", {"bold": True, "color": NAVY}),
              ("the image boots from a stock config_db.json, peers with an FRR SONiC over eBGP, and keeps its BGP "
               "sessions up through every configuration change above.", {})]],
         LEFT, 4.1, 8.8, 0.85, size=14, color=INK, anchor=MSO_ANCHOR.MIDDLE)

    # 10. Section
    deck.section("Stage two", "Straight to SAI: the plan",
                 "From here on it is a plan, not a result. Nothing on the next slides is implemented yet.")

    # 11. SAI direct
    s = deck.diagram("Planned: routes straight to SAI", "sai-direct-plan",
                     "Today a route is encoded three times on its way down and acknowledged back through the same "
                     "hops. The plan is one encoding and a direct answer for each object.",
                     "Top: stage one, as it runs today. Bottom: the plan. zebra-rs's FIB layer gains a SAI backend "
                     "beside its netlink and FPM ones, and writes route and next hop group objects through the SAI "
                     "API. This is design work in progress; the next slide lists what is still open.")
    chip(s, "FUTURE PLAN", 5.6, 0.37, ORANGE, w=1.35)

    # 12. Why, and what is open
    s = deck.content("What the direct path buys, and what is open",
                     "Be candid about the right-hand column: these are the questions the design has to answer "
                     "before any code is written.")
    panel(s, LEFT, TOP, 4.56, 3.05, fill=PALE)
    text(s, "What it buys", LEFT + 0.25, TOP + 0.2, 4.0, 0.35, size=16, bold=True, color=NAVY)
    text(s, [
        [("Fewer translations. ", {"bold": True, "color": NAVY}), ("No netlink-in-FPM and no Redis rows between the RIB and SAI.", {})],
        [("A direct answer. ", {"bold": True, "color": NAVY}), ("The status of each object comes back from the call that made it.", {})],
        [("Simpler graceful restart. ", {"bold": True, "color": NAVY}),
         ("After a restart zebra-rs compares its RIB with what the ASIC holds and fixes the difference, with no warm-restart handshake across three processes.", {})],
    ], LEFT + 0.25, TOP + 0.65, 4.06, 2.3, size=14)
    panel(s, LEFT + 4.76, TOP, 4.56, 3.05, fill=WARM)
    text(s, "What is open", LEFT + 5.01, TOP + 0.2, 4.0, 0.35, size=16, bold=True, color=NAVY)
    text(s, [
        [("Ownership. ", {"bold": True, "color": NAVY}), ("Which SAI objects zebra-rs owns, and which stay with orchagent.", {})],
        [("Coexistence. ", {"bold": True, "color": NAVY}), ("How a direct writer lives beside syncd and ASIC_DB.", {})],
        [("Migration. ", {"bold": True, "color": NAVY}), ("Moving a running switch from the FPM path to the direct one without a traffic hit.", {})],
    ], LEFT + 5.01, TOP + 0.65, 4.06, 2.3, size=14)
    text(s, [[("Status: ", {"bold": True, "color": ORANGE}),
              ("design stage. The FPM path of stage one stays the working path until these are answered.", {})]],
         LEFT, 4.35, 8.8, 0.6, size=13, color=GREY, anchor=MSO_ANCHOR.MIDDLE)

    # 13. Roadmap
    s = deck.content("Migration path",
                     "Each step is usable by itself. A deployment can stop after the first and still have a "
                     "working routing stack.")
    steps = (
        ("1", BLUE, "RUNNING", "Swap the container",
         "Select zebra-rs as the routing stack at build time. Same CONFIG_DB, same CLI, same FPM pipeline."),
        ("2", BLUE, "IN REVIEW", "Unify configuration",
         "CONFIG_DB as a subtree of zebra-rs's config. Commits written back through SONiC's updater."),
        ("3", ORANGE, "PLANNED", "Program SAI directly",
         "A SAI backend for routes and next hop groups, beside the FPM one."),
        ("4", ORANGE, "PLANNED", "Graceful restart",
         "Restart the routing stack and reconcile with the ASIC, without withdrawing routes."),
    )
    line = s.shapes.add_connector(1, Inches(LEFT + 0.6), Inches(TOP + 0.51), Inches(LEFT + 7.75), Inches(TOP + 0.51))
    line.line.color.rgb = RGBColor(0xC5, 0xCE, 0xD8)
    line.line.width = Pt(2)
    for i, (label, color, status, head, body) in enumerate(steps):
        x = LEFT + i * 2.38
        badge(s, label, x + 0.3, TOP + 0.3, color)
        chip(s, status, x + 0.85, TOP + 0.37, color, w=1.1)
        panel(s, x, TOP + 1.0, 2.18, 2.8, fill=PALE if color == BLUE else WARM)
        text(s, head, x + 0.15, TOP + 1.15, 1.88, 0.6, size=15, bold=True, color=NAVY)
        text(s, body, x + 0.15, TOP + 1.8, 1.88, 1.9, size=14, color=INK)

    # 14. Close
    s = prs.slides.add_slide(prs.slide_layouts[L_CLOSE])
    text(s, "Takeaways", 0.45, 3.62, 5.2, 0.4, size=20, bold=True, color=NAVY)
    text(s, [
        [("•  ", {"color": BLUE, "bold": True}), ("Replace FRR in place: nothing below changes", {})],
        [("•  ", {"color": BLUE, "bold": True}), ("One commit model for SONiC's tables and routing", {})],
        [("•  ", {"color": ORANGE, "bold": True}), ("Next: a direct SAI path and graceful restart", {})],
    ], 0.45, 4.05, 5.6, 0.95, size=14)
    text(s, "github.com/zebra-rs/zebra-rs", 0.45, 5.08, 5.0, 0.3, size=12, bold=True, color=BLUE)
    s.notes_slide.notes_text_frame.text = "Close on the three points, then questions."

    deck.drop_template_slides()
    prs.save(out)
    print("slides:", len(prs.slides))


if __name__ == "__main__":
    build(*sys.argv[1:4])
