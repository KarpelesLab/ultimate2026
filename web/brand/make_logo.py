"""Generates the U26 logo (original artwork): a figure brandishing a key ring, one key per assumption family."""
import math

INK = "#1B2430"
PAPER = "#F3F5F2"
BRASS = "#B08D2E"
FAMILY = ["#7A8794", "#A3AEB8", "#5E6E7E", "#8C99A6", "#2A8C9A", "#2E7D5B", "#8FA33A", "#8A5AA0", "#B84A62", "#3F57B5"]


def key(cx, cy, angle, color):
    """A key hanging from (cx, cy) on the ring, pointing along `angle` (degrees, SVG coords)."""
    return f'''<g transform="translate({cx:.1f} {cy:.1f}) rotate({angle:.1f})">
    <circle cx="13" cy="0" r="10" fill="{color}"/><circle cx="13" cy="0" r="3.6" fill="{PAPER}"/>
    <rect x="21" y="-3.2" width="42" height="6.4" rx="1.5" fill="{color}"/>
    <rect x="50" y="3" width="5" height="7" fill="{color}"/><rect x="58" y="3" width="5" height="10" fill="{color}"/>
  </g>'''


def figure():
    # ring centre, fist, shoulder, body; all original, geometric, in the site's flat style
    ring_c, ring_r = (132, 62), 30
    parts = []
    # legs
    parts.append(f'<path d="M78 214 L62 286 M96 214 L112 286" stroke="{INK}" stroke-width="13" stroke-linecap="round" fill="none"/>')
    # torso
    parts.append(f'<path d="M64 150 Q87 136 110 150 L106 220 Q87 228 68 220 Z" fill="{INK}"/>')
    # lowered arm, hand on hip
    parts.append(f'<path d="M68 156 L48 190 L70 206" stroke="{INK}" stroke-width="11" stroke-linecap="round" stroke-linejoin="round" fill="none"/>')
    # raised arm to the fist under the ring
    parts.append(f'<path d="M104 154 L124 116 L130 98" stroke="{INK}" stroke-width="11" stroke-linecap="round" stroke-linejoin="round" fill="none"/>')
    # head and shout
    parts.append(f'<circle cx="86" cy="118" r="22" fill="{INK}"/>')
    parts.append(f'<ellipse cx="96" cy="124" rx="6" ry="7.5" fill="{PAPER}"/>')
    parts.append(f'<circle cx="92" cy="110" r="2.6" fill="{PAPER}"/><circle cx="102" cy="111" r="2.6" fill="{PAPER}"/>')
    # keys fanning from the ring (drawn under the ring)
    n = len(FAMILY)
    keys = []
    for i, col in enumerate(FAMILY):
        a = -62 + i * (150 / (n - 1))  # from up-right, around the right side, to below
        rad = math.radians(a)
        px, py = ring_c[0] + ring_r * math.cos(rad), ring_c[1] + ring_r * math.sin(rad)
        keys.append(key(px, py, a, col))
    ring = (f'<circle cx="{ring_c[0]}" cy="{ring_c[1]}" r="{ring_r}" fill="none" stroke="{BRASS}" stroke-width="5"/>'
            f'<circle cx="131" cy="96" r="9.5" fill="{INK}"/>')  # fist gripping the ring
    return "\n  ".join(keys) + "\n  " + ring + "\n  " + "\n  ".join(parts)


def mark():
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="20 -48 230 348" role="img" aria-label="A figure raising a ring of keys, one for every algorithm family">
  {figure()}
</svg>
'''


def logo():
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="20 -48 780 348" role="img" aria-label="ALL THE ALGORITHMS: a figure raising a ring of keys">
  {figure()}
  <g fill="{INK}" font-family="Schibsted Grotesk, Arial Black, sans-serif" font-weight="800">
    <text x="270" y="150" font-size="64" letter-spacing="-2">ALL THE</text>
    <text x="270" y="222" font-size="64" letter-spacing="-2">ALGORITHMS</text>
  </g>
</svg>
'''


open("mark.svg", "w").write(mark())
open("logo.svg", "w").write(logo())
