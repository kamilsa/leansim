#!/usr/bin/env python3
"""Name the "pieces on Waggle" strategy WOOF (Waggle Proofs) throughout the report.

WOOF is the name of this design in https://notes.ethereum.org/@kamilsa/rk_I4TMJme.
"Waggle" stays where it means the transport (SEACAST on Waggle, announce and pull on
Waggle, Waggle streams and topics). Every replacement is exact and counted, so a change
in the report text makes this fail instead of renaming the wrong thing.
"""

NOTE = "https://notes.ethereum.org/@kamilsa/rk_I4TMJme"

# (old, new, expected count). Order matters: specific phrasings before the generic ones.
HTML = [
    # Grammar: WOOF is singular.
    ("Waggle pieces follow the same rule.", "WOOF follows the same rule.", 1),
    ("<b>Waggle pieces</b> (", "<b>WOOF</b> (", 1),
    ("rarest-first requests) are the fastest", "rarest-first requests) is the fastest", 1),
    ("Waggle pieces", "WOOF", 11),
    # Where the strategy is introduced, and the diagram.
    ("<li><b>Pieces on Waggle.</b> The pieces travel",
     f'<li><b>WOOF: pieces on Waggle.</b> <a href="{NOTE}">WOOF</a> (Waggle Proofs) is our name for this '
     "design. The pieces travel", 1),
    (">4. Pieces on Waggle</text>", ">4. WOOF: pieces on Waggle</text>", 1),
    ("pieces on Waggle, and SEACAST with Reed",
     f'pieces on Waggle, which we call <a href="{NOTE}">WOOF</a> (Waggle Proofs), and SEACAST with Reed', 1),
    # Table rows, chart titles, labels and legends.
    (">Pieces on Waggle<", ">WOOF<", 10),
    ('"label": "pieces on Waggle"', '"label": "WOOF"', 3),
    ('<i style="background:#009E73"></i>pieces on Waggle</span>',
     '<i style="background:#009E73"></i>WOOF (pieces on Waggle)</span>', 3),
    ('"name": "Waggle", "color": "#009E73"', '"name": "WOOF", "color": "#009E73"', 2),
    # Bare "Waggle" that means the pieces strategy.
    ("0.22 to 0.41 s for Waggle and", "0.22 to 0.41 s for WOOF and", 1),
    ("fewer bytes; Waggle kept the shorter tail", "fewer bytes; WOOF kept the shorter tail", 1),
    ("for Waggle and 0.41 s later", "for WOOF and 0.41 s later", 1),
    ("for the 64 proofs; Waggle 23.7 MB", "for the 64 proofs; WOOF 23.7 MB", 1),
    ("Waggle pushes a first piece", "WOOF pushes a first piece", 1),
    ("In round 1 Waggle had", "In round 1 WOOF had", 1),
    ("2.87 / 2.88 s for Waggle, at", "2.87 / 2.88 s for WOOF, at", 1),
    ("hop counts. Waggle goes", "hop counts. WOOF goes", 1),
    ("announce and pull and Waggle, at 3.17", "announce and pull and WOOF, at 3.17", 1),
    ("for the whole proof, Waggle and SEACAST", "for the whole proof, WOOF and SEACAST", 1),
    ("<b>Waggle's 95th percentile", "<b>WOOF's 95th percentile", 1),
    ("broadcast, Waggle delivered", "broadcast, WOOF delivered", 1),
    ("both seeds: Waggle, announce and", "both seeds: WOOF, announce and", 1),
    ("staggered, Waggle came last", "staggered, WOOF came last", 1),
    ("fewer bytes per host</b>, Waggle", "fewer bytes per host</b>, WOOF", 1),
    ("<li><b>Waggle: 1.76 to 1.86.</b>", "<li><b>WOOF: 1.76 to 1.86.</b>", 1),
    ("of the bytes. Waggle sent", "of the bytes. WOOF sent", 1),
    ("3.8 s for Waggle. These", "3.8 s for WOOF. These", 1),
    ("behind Waggle at the 95th", "behind WOOF at the 95th", 1),
    ("found Waggle fastest in all six", "found WOOF fastest in all six", 1),
    ("<code>waggle</code>, <code>seacast</code>", "<code>waggle</code> (WOOF), <code>seacast</code>", 1),
]


def rename_html(html):
    for old, new, count in HTML:
        found = html.count(old)
        assert found == count, f"{old!r}: expected {count}, found {found}"
        html = html.replace(old, new)
    # What is left of "pieces on Waggle" is the strategy's own description.
    assert html.count("Waggle pieces") == 0 and html.count("ieces on Waggle") == 6
    return html


def rename_data(data):
    strategies = data["strategies"]
    assert strategies["waggle"].startswith("64 pieces on Waggle")
    strategies["waggle"] = "WOOF (Waggle Proofs): " + strategies["waggle"]
    return data
