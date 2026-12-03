import { FAMILIES, OBJECTS, SIG, KEM, NIKE, hex, bytes } from "./data.js";

const $ = (s, el = document) => el.querySelector(s);
const famColor = (f) => `var(--f-${f})`;

// ------------------------------------------------------------------ the ribbon
const ribbon = $("#ribbon");
const readout = $("#ribbon-readout");
const caption = $("#ribbon-caption");

const CAPTIONS = {
  "sig-pk": "A U26 signing public key drawn to scale. UOV's 447 KB key takes most of it; Ed25519's 32 bytes are a sliver.",
  "sig": "A U26 signature to scale: twenty-three signatures over one message. The hash-based and code-based ones carry the bulk.",
  "kem-pk": "A U26 encryption public key to scale. Classic McEliece, the oldest unbroken post-quantum scheme, is 97% of it.",
  "kem-ct": "What each recipient adds to an encrypted message: fifteen ciphertexts, a wrapped key and a tag.",
  "nike-pk": "A key-agreement public key to scale. CSIDH is the only post-quantum part, and it is not the biggest.",
};

function readoutFor(obj, row) {
  const o = OBJECTS[obj];
  const size = row[o.col];
  const fam = FAMILIES[row[2]];
  readout.innerHTML = "";
  const n = document.createElement("span");
  n.className = "r-name";
  n.textContent = row[1];
  const m = document.createElement("span");
  m.className = "r-meta";
  m.textContent = `${bytes(size)} of ${bytes(o.total)}, ${(100 * size / o.total).toFixed(size / o.total < 0.01 ? 2 : 1)}%. ` +
    `${fam.name}${fam.pq ? "" : ", broken by a quantum computer"}.`;
  readout.append(n, m);
}

function drawRibbon(obj, animate) {
  const o = OBJECTS[obj];
  const rows = [...o.rows].sort((a, b) => b[o.col] - a[o.col]);
  const sum = rows.reduce((s, r) => s + r[o.col], 0);
  ribbon.innerHTML = "";
  ribbon.classList.toggle("animate", animate);
  rows.forEach((r, i) => {
    const b = document.createElement("button");
    b.className = "seg";
    b.style.setProperty("--c", famColor(r[2]));
    b.style.setProperty("--i", i);
    b.style.flexGrow = r[o.col];
    b.style.flexBasis = "0";
    b.setAttribute("aria-label", `${r[1]}, ${bytes(r[o.col])}`);
    b.setAttribute("aria-pressed", "false");
    if (r[o.col] / sum > 0.12) {
      const t = document.createElement("span");
      t.className = "seg-name";
      t.textContent = r[1];
      b.append(t);
    }
    const select = () => {
      ribbon.querySelectorAll(".seg").forEach((s) => s.setAttribute("aria-pressed", "false"));
      b.setAttribute("aria-pressed", "true");
      readoutFor(obj, r);
    };
    b.addEventListener("mouseenter", select);
    b.addEventListener("focus", select);
    b.addEventListener("click", select);
    ribbon.append(b);
  });
  ribbon.firstChild.setAttribute("aria-pressed", "true");
  readoutFor(obj, rows[0]);
  caption.textContent = CAPTIONS[obj] + ` Total ${o.total.toLocaleString("en-US")} bytes.`;
}

document.querySelectorAll(".ribbon-switch button").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".ribbon-switch button").forEach((b) => b.setAttribute("aria-selected", String(b === btn)));
    drawRibbon(btn.dataset.object, false);
  });
});
drawRibbon("sig-pk", true);

const legend = $("#legend");
for (const [key, f] of Object.entries(FAMILIES)) {
  if (key === "lattice") {
    const br = document.createElement("li");
    br.className = "pq-split";
    br.setAttribute("aria-hidden", "true");
    legend.append(br);
  }
  const li = document.createElement("li");
  li.style.setProperty("--c", famColor(key));
  li.textContent = f.name;
  legend.append(li);
}

// ------------------------------------------------------------------ tables
function table(id, rows, cols) {
  const t = $(id);
  const head = document.createElement("thead");
  head.innerHTML = `<tr><th>Algorithm</th><th>Assumption</th>${cols.map((c) => `<th class="num">${c}</th>`).join("")}</tr>`;
  const body = document.createElement("tbody");
  for (const r of rows) {
    const tr = document.createElement("tr");
    tr.dataset.alg = r[0];
    const name = document.createElement("td");
    const sw = document.createElement("span");
    sw.className = "swatch";
    sw.style.setProperty("--c", famColor(r[2]));
    name.append(sw, r[1]);
    name.title = hex(r[0]);
    const fam = document.createElement("td");
    fam.className = "fam";
    fam.textContent = FAMILIES[r[2]].name;
    tr.append(name, fam);
    cols.forEach((_, i) => {
      const td = document.createElement("td");
      td.className = "num";
      td.textContent = r[3 + i].toLocaleString("en-US");
      tr.append(td);
    });
    body.append(tr);
  }
  t.append(head, body);
}
table("#t-sig", SIG, ["Public key", "Signature"]);
table("#t-kem", KEM, ["Public key", "Ciphertext"]);
table("#t-nike", NIKE, ["Public key"]);

// ------------------------------------------------------------------ tools
import("./tools.js")
  .then((m) => m.mount($("#tools-root")))
  .catch((e) => {
    $("#tools-root").innerHTML = "";
    const p = document.createElement("p");
    p.className = "tools-error";
    p.textContent = `The tools could not load: ${e.message}. The WebAssembly build is produced by the site's GitHub Action; ` +
      "for a local preview, run js/build and copy js/dist into web/pkg.";
    $("#tools-root").append(p);
  });
