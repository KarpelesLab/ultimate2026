"""Generates the U26 mark: padlockception, a padlock inside a padlock inside a padlock...

Each level's body takes a colour from the site's assumption-family palette; shackles are brass.
Outputs mark.svg (5 levels), favicon.svg (3 levels, tuned for small sizes) and logo.svg (mark + wordmark).
"""

INK = "#1B2430"
PAPER = "#F3F5F2"
BRASS = "#B08D2E"
BODIES = [INK, "#2A8C9A", "#8A5AA0", "#B84A62", "#3F57B5", "#2E7D5B"]


def padlock(x, y, w, level, levels, out):
    """Padlock whose bounding box starts at (x, y) with width w. Returns nothing; appends SVG to out."""
    sh_w, sh_h, stroke = 0.62 * w, 0.50 * w, 0.12 * w
    body_h = 0.80 * w
    body_y = y + sh_h
    r = 0.13 * w
    # shackle: a U whose legs end inside the body
    sx0 = x + (w - sh_w) / 2 + stroke / 2
    sx1 = x + (w + sh_w) / 2 - stroke / 2
    top = y + stroke / 2
    arc_r = (sx1 - sx0) / 2
    out.append(
        f'<path d="M{sx0:.2f} {body_y + 0.05 * w:.2f} V{top + arc_r:.2f} A{arc_r:.2f} {arc_r:.2f} 0 0 1 {sx1:.2f} {top + arc_r:.2f} '
        f'V{body_y + 0.05 * w:.2f}" fill="none" stroke="{BRASS}" stroke-width="{stroke:.2f}" stroke-linecap="butt"/>')
    out.append(f'<rect x="{x:.2f}" y="{body_y:.2f}" width="{w:.2f}" height="{body_h:.2f}" rx="{r:.2f}" fill="{BODIES[level % len(BODIES)]}"/>')
    if level + 1 < levels:
        iw = 0.54 * w
        ih = 0.50 * iw + 0.80 * iw
        padlock(x + (w - iw) / 2, body_y + (body_h - ih) / 2 + 0.02 * w, iw, level + 1, levels, out)
    else:  # keyhole
        cx = x + w / 2
        out.append(f'<circle cx="{cx:.2f}" cy="{body_y + 0.34 * body_h:.2f}" r="{0.11 * w:.2f}" fill="{PAPER}"/>')
        out.append(f'<path d="M{cx - 0.06 * w:.2f} {body_y + 0.36 * body_h:.2f} L{cx - 0.09 * w:.2f} {body_y + 0.72 * body_h:.2f} '
                   f'H{cx + 0.09 * w:.2f} L{cx + 0.06 * w:.2f} {body_y + 0.36 * body_h:.2f} Z" fill="{PAPER}"/>')


def lock_svg(levels, w=200, label="Padlocks nested inside padlocks"):
    out = []
    padlock(0, 0, w, 0, levels, out)
    h = 0.50 * w + 0.80 * w
    body = "\n  ".join(out)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h:.0f}" role="img" aria-label="{label}">\n'
            f'  {body}\n</svg>\n'), body, h


mark, mark_body, h = lock_svg(5)
open("mark.svg", "w").write(mark)
open("favicon.svg", "w").write(lock_svg(3)[0])
open("logo.svg", "w").write(f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="-10 -10 760 280" role="img" aria-label="ultimate2026: all the algorithms">
  <g transform="translate(0 0)">
  {mark_body}
  </g>
  <g fill="{INK}" font-family="Schibsted Grotesk, Arial Black, sans-serif" font-weight="800" letter-spacing="-2">
    <text x="240" y="125" font-size="76">All the</text>
    <text x="240" y="205" font-size="76">algorithms.</text>
  </g>
</svg>
''')
