// In-browser U26 tools. Every operation runs in a Web Worker on the WebAssembly build (js/ in the repository).
import { U26Worker } from "./pkg/src/worker-client.js";
import { bytes, SIG, KEM, NIKE } from "./data.js";

const FRIENDLY = new Map([...SIG, ...KEM, ...NIKE].map((r) => [r[0], r[1]]));

const KIND_LABEL = { sig: "Signing", kem: "Encryption", nike: "Key agreement", "kem-eph": "Ephemeral encryption" };
const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: true });

let u26;            // U26Worker proxy
let unsupported = []; // components the browser build lacks
const keyring = []; // { name, kind, priv?: Uint8Array, pub: Uint8Array, id }

// ------------------------------------------------------------------ helpers
function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (v === true) el.setAttribute(k, "");
    else if (v !== false && v != null) el.setAttribute(k, v);
  }
  for (const c of children.flat()) if (c != null) el.append(c instanceof Node ? c : String(c));
  return el;
}
const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const fromHex = (s) => {
  s = s.replace(/\s+/g, "");
  if (s.length % 2 || /[^0-9a-f]/i.test(s)) throw new Error("not valid hex");
  return Uint8Array.from(s.match(/../g) || [], (x) => parseInt(x, 16));
};
const readFile = (f) => f.arrayBuffer().then((b) => new Uint8Array(b));
function download(data, name) {
  const url = URL.createObjectURL(new Blob([data], { type: "application/octet-stream" }));
  const a = h("a", { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}
function status(el, kind, text) {
  el.className = "status" + (kind ? " " + kind : "");
  el.textContent = text;
}
async function busy(btn, statusEl, label, fn) {
  btn.disabled = true;
  const t0 = performance.now();
  status(statusEl, "busy", label);
  try {
    const r = await fn();
    return r;
  } catch (e) {
    status(statusEl, "bad", describe(e));
    return undefined;
  } finally {
    btn.disabled = false;
    statusEl.dataset.ms = String(Math.round(performance.now() - t0));
  }
}
function describe(e) {
  const code = e && e.code;
  if (code === "unsupported") return `The browser build can't do this yet: ${e.message}`;
  if (code === "crypto") return `Check failed: ${e.message}`;
  if (code === "decode") return `That file isn't the expected U26 object: ${e.message}`;
  return e && e.message ? e.message : String(e);
}
const secs = (el) => `${(Number(el.dataset.ms || 0) / 1000).toFixed(1)} s`;

// message input: text or file
function messageInput(idPrefix, label) {
  const ta = h("textarea", { id: `${idPrefix}-text`, placeholder: "Type a message, or choose a file below" });
  const file = h("input", { type: "file", id: `${idPrefix}-file`, "aria-label": `${label} file` });
  const wrap = h("div", { class: "field" }, h("label", { for: `${idPrefix}-text` }, label), ta, file,
    h("span", { class: "hint" }, "A chosen file takes precedence over the text."));
  return {
    el: wrap,
    async value() {
      if (file.files[0]) return { data: await readFile(file.files[0]), name: file.files[0].name };
      return { data: enc.encode(ta.value), name: "message.txt" };
    },
  };
}
function hexInput(id, label, hint) {
  const inp = h("input", { type: "text", id, autocomplete: "off", spellcheck: "false" });
  return {
    el: h("div", { class: "field" }, h("label", { for: id }, label), inp, hint ? h("span", { class: "hint" }, hint) : null),
    value: () => (inp.value.trim() ? fromHex(inp.value.trim()) : new Uint8Array()),
  };
}
function keySelect(id, label, filter) {
  const sel = h("select", { id });
  const refresh = () => {
    const cur = sel.value;
    sel.replaceChildren(...keyring.map((k, i) => ({ k, i })).filter(({ k }) => filter(k))
      .map(({ k, i }) => h("option", { value: String(i) }, `${k.name} (${KIND_LABEL[k.kind]}, ${k.priv ? "private" : "public"})`)));
    if (!sel.options.length) sel.append(h("option", { value: "" }, "No suitable key in the keyring yet"));
    if ([...sel.options].some((o) => o.value === cur)) sel.value = cur;
  };
  refresh();
  keyListeners.push(refresh);
  return { el: h("div", { class: "field" }, h("label", { for: id }, label), sel), get: () => keyring[Number(sel.value)], refresh };
}
const keyListeners = [];
const keysChanged = () => keyListeners.forEach((f) => f());

function unsupportedNotice(what) {
  if (!unsupported.length) return null;
  return h("p", { class: "notice" },
    `${what} needs every signature component, and the browser build doesn't have ${unsupported.map((c) => FRIENDLY.get(c.id) || c.name).join(", ")} yet. ` +
    "The Python and Go implementations already do; these tools will start working once the Rust crypto library adds them.");
}

// ------------------------------------------------------------------ panels
function panelKeys() {
  const kind = h("select", { id: "kg-kind" },
    h("option", { value: "kem" }, "Encryption key (receive encrypted files)"),
    h("option", { value: "sig" }, "Signing key"),
    h("option", { value: "nike" }, "Key-agreement key (slow: a minute or two)"));
  const name = h("input", { type: "text", id: "kg-name", placeholder: "e.g. alice" });
  const st = h("p", { class: "status", role: "status" });
  const gen = h("button", { class: "primary", onclick: async () => {
    const k = kind.value;
    const priv = await busy(gen, st, `Generating ${KIND_LABEL[k].toLowerCase()} key…`, () => u26.keygen(k));
    if (!priv) return;
    const pub = await u26.publicKey(priv);
    const id = await u26.displayId(pub);
    keyring.push({ name: name.value.trim() || id.slice(0, 8), kind: k, priv, pub, id });
    status(st, "ok", `Generated in ${secs(st)}. The private key stays in this tab until you download it.`);
    renderRing();
    keysChanged();
  } }, "Generate key");
  const imp = h("input", { type: "file", id: "kg-import", multiple: true, onchange: async () => {
    for (const f of imp.files) {
      const data = await readFile(f);
      try {
        const info = await u26.keyInfo(data);
        const isPriv = info.object === "private";
        const pub = isPriv ? await u26.publicKey(data) : data;
        keyring.push({ name: f.name.replace(/\.[^.]*$/, ""), kind: info.kind, priv: isPriv ? data : null, pub,
          id: await u26.displayId(pub) });
        status(st, "ok", `Imported ${f.name}.`);
      } catch (e) {
        status(st, "bad", `${f.name}: ${describe(e)}`);
      }
    }
    imp.value = "";
    renderRing();
    keysChanged();
  } });
  const ring = h("div", { class: "keyring" });
  function renderRing() {
    if (!keyring.length) {
      ring.replaceChildren(h("p", { class: "hint" }, "Your keyring is empty. Generate a key or import a .u26 key file."));
      return;
    }
    const rows = keyring.map((k) => h("tr", {},
      h("td", {}, k.name),
      h("td", {}, KIND_LABEL[k.kind]),
      h("td", {}, h("code", {}, k.id)),
      h("td", { class: "num" }, bytes(k.pub.length)),
      h("td", {},
        k.priv ? h("button", { class: "secondary", onclick: () => download(k.priv, `${k.name}.${k.kind}.key`) }, "Download private key") : "public only",
        " ",
        h("button", { class: "secondary", onclick: () => download(k.pub, `${k.name}.${k.kind}.pub`) }, "Download public key"))));
    ring.replaceChildren(h("table", {}, h("caption", {}, "Keyring"),
      h("thead", {}, h("tr", {}, h("th", {}, "Name"), h("th", {}, "Type"), h("th", {}, "Key ID"), h("th", { class: "num" }, "Public key"), h("th", {}, "Files"))),
      h("tbody", {}, rows)));
  }
  renderRing();
  return h("div", {},
    h("h3", {}, "Keys"),
    h("p", { class: "intro" }, "Each U26 key is many keys at once, one per algorithm. Encryption keys are about 1.4 MB because of Classic McEliece; key-agreement keys take a while because CSIDH is slow."),
    h("div", { class: "field" }, h("label", { for: "kg-kind" }, "Key type"), kind),
    h("div", { class: "field" }, h("label", { for: "kg-name" }, "Name"), name),
    h("div", { class: "row" }, gen),
    h("div", { class: "field" }, h("label", { for: "kg-import" }, "Import key files"), imp,
      h("span", { class: "hint" }, "Private keys (.key) or public keys (.pub) made by any U26 implementation.")),
    st, ring);
}

function panelEncrypt() {
  const list = h("fieldset", { class: "recipients" }, h("legend", {}, "Recipients"));
  const refresh = () => {
    const ks = keyring.filter((k) => k.kind === "kem");
    list.replaceChildren(h("legend", {}, "Recipients"), ...(ks.length ? ks.map((k) => h("div", { class: "row" },
      h("label", {}, h("input", { type: "checkbox", value: String(keyring.indexOf(k)), class: "rcpt" }), k.name),
      h("label", {}, h("input", { type: "checkbox", value: String(keyring.indexOf(k)), class: "anon" }), "hide this recipient")))
      : [h("p", { class: "hint" }, "Generate or import an encryption key first.")]));
  };
  keyListeners.push(refresh);
  refresh();
  const msg = messageInput("enc-msg", "Message");
  const aad = hexInput("enc-aad", "Associated data (hex, optional)", "Must be given again, byte for byte, to decrypt.");
  const st = h("p", { class: "status", role: "status" });
  const go = h("button", { class: "primary", onclick: async () => {
    const chosen = [...list.querySelectorAll(".rcpt:checked")].map((c) => Number(c.value));
    if (!chosen.length) return status(st, "bad", "Choose at least one recipient.");
    const anon = new Set([...list.querySelectorAll(".anon:checked")].map((c) => Number(c.value)));
    const { data, name } = await msg.value();
    const out = await busy(go, st, "Encrypting…", async () => u26.encrypt(
      chosen.map((i) => ({ publicKey: keyring[i].pub, anonymous: anon.has(i) })), data, { aad: aad.value() }));
    if (!out) return;
    download(out, `${name}.u26`);
    status(st, "ok", `Encrypted ${bytes(data.length)} into ${bytes(out.length)} in ${secs(st)}. Downloaded ${name}.u26.`);
  } }, "Encrypt and download");
  return h("div", {}, h("h3", {}, "Encrypt"),
    h("p", { class: "intro" }, "Encrypt a message or file to one or more encryption keys. Hidden recipients are not named in the file; each of them has to try their key."),
    list, msg.el, aad.el, h("div", { class: "row" }, go), st);
}

function panelDecrypt() {
  const key = keySelect("dec-key", "Your encryption key", (k) => k.kind === "kem" && k.priv);
  const file = h("input", { type: "file", id: "dec-file" });
  const aad = hexInput("dec-aad", "Associated data (hex, optional)");
  const out = h("textarea", { readonly: true, "aria-label": "Decrypted text" });
  out.hidden = true;
  const st = h("p", { class: "status", role: "status" });
  const go = h("button", { class: "primary", onclick: async () => {
    const k = key.get();
    if (!k) return status(st, "bad", "Choose a private encryption key.");
    if (!file.files[0]) return status(st, "bad", "Choose an encrypted .u26 file.");
    const pt = await busy(go, st, "Decrypting…", async () => u26.decrypt(k.priv, await readFile(file.files[0]), { aad: aad.value() }));
    if (!pt) return;
    let text = null;
    try { text = dec.decode(pt); } catch { /* binary */ }
    out.hidden = text == null;
    out.value = text ?? "";
    const name = file.files[0].name.replace(/\.u26$/, "") || "decrypted";
    if (text == null) download(pt, name);
    status(st, "ok", `Decrypted ${bytes(pt.length)} in ${secs(st)}.${text == null ? ` Downloaded ${name}.` : ""}`);
  } }, "Decrypt");
  return h("div", {}, h("h3", {}, "Decrypt"),
    h("p", { class: "intro" }, "Every chunk is authenticated before any of it is shown. A wrong key, wrong associated data or a modified file is refused."),
    key.el, h("div", { class: "field" }, h("label", { for: "dec-file" }, "Encrypted file"), file), aad.el,
    h("div", { class: "row" }, go), st, out);
}

function panelSign() {
  const key = keySelect("sg-key", "Signing key", (k) => k.kind === "sig" && k.priv);
  const msg = messageInput("sg-msg", "Message");
  const ctx = h("input", { type: "text", id: "sg-ctx", placeholder: "e.g. my-app/v1" });
  const st = h("p", { class: "status", role: "status" });
  const go = h("button", { class: "primary", onclick: async () => {
    const k = key.get();
    if (!k) return status(st, "bad", "Choose a private signing key.");
    const { data, name } = await msg.value();
    const s = await busy(go, st, "Signing with 23 algorithms…", () => u26.sign(k.priv, data, { ctx: enc.encode(ctx.value) }));
    if (!s) return;
    download(s, `${name}.u26sig`);
    status(st, "ok", `Signed in ${secs(st)}: ${bytes(s.length)}. Downloaded ${name}.u26sig.`);
  } }, "Sign and download");
  return h("div", {}, h("h3", {}, "Sign"), unsupportedNotice("Signing"),
    h("p", { class: "intro" }, "A U26 signature is 23 signatures over the same message. The context is a label that the verifier must repeat exactly, so a signature made for one purpose can't be reused for another."),
    key.el, msg.el, h("div", { class: "field" }, h("label", { for: "sg-ctx" }, "Context (optional)"), ctx),
    h("div", { class: "row" }, go), st);
}

function panelVerify() {
  const key = keySelect("vf-key", "Signer's public key", (k) => k.kind === "sig");
  const msg = messageInput("vf-msg", "Message");
  const sig = h("input", { type: "file", id: "vf-sig" });
  const ctx = h("input", { type: "text", id: "vf-ctx" });
  const st = h("p", { class: "status", role: "status" });
  const go = h("button", { class: "primary", onclick: async () => {
    const k = key.get();
    if (!k) return status(st, "bad", "Choose the signer's public key.");
    if (!sig.files[0]) return status(st, "bad", "Choose a signature file.");
    const { data } = await msg.value();
    const ok = await busy(go, st, "Verifying 23 signatures…", async () => u26.verify(k.pub, data, await readFile(sig.files[0]), { ctx: enc.encode(ctx.value) }));
    if (ok === undefined) return;
    status(st, ok ? "ok" : "bad", ok ? `Valid: all 23 signatures verify (${secs(st)}).` : "Not valid for this key, message and context.");
  } }, "Verify");
  return h("div", {}, h("h3", {}, "Verify"), unsupportedNotice("Verifying"),
    key.el, msg.el, h("div", { class: "field" }, h("label", { for: "vf-sig" }, "Signature file"), sig),
    h("div", { class: "field" }, h("label", { for: "vf-ctx" }, "Context"), ctx), h("div", { class: "row" }, go), st);
}

function panelAgree() {
  const mine = keySelect("ag-mine", "Your key-agreement key", (k) => k.kind === "nike" && k.priv);
  const theirs = keySelect("ag-theirs", "Their key-agreement public key", (k) => k.kind === "nike");
  const out = h("textarea", { class: "hexout", readonly: true, "aria-label": "Shared secret" });
  const st = h("p", { class: "status", role: "status" });
  const go = h("button", { class: "primary", onclick: async () => {
    const a = mine.get(), b = theirs.get();
    if (!a || !b) return status(st, "bad", "Choose both keys.");
    const s = await busy(go, st, "Agreeing a key over 8 groups (CSIDH takes a minute or two)…", () => u26.nike(a.priv, b.pub));
    if (!s) return;
    out.value = toHex(s);
    status(st, "ok", `Done in ${secs(st)}. Both sides get this same 64-byte secret.`);
  } }, "Compute shared secret");
  return h("div", {}, h("h3", {}, "Key agreement"),
    h("p", { class: "intro" }, "Two parties who know each other's public keys get the same secret without exchanging anything. It has no forward secrecy; its only post-quantum part is CSIDH."),
    mine.el, theirs.el, h("div", { class: "row" }, go), st, out);
}

// ------------------------------------------------------------------ certificates (docs/x509.md)
function pemOrDer(text) {
  return /-----BEGIN /.test(text) ? enc.encode(text) : null;
}
function certSource(id, label) {
  const ta = h("textarea", { id: `${id}-pem`, placeholder: "Paste PEM (-----BEGIN CERTIFICATE----- …) or choose a file", spellcheck: "false" });
  const file = h("input", { type: "file", id: `${id}-file`, "aria-label": `${label} file` });
  return {
    el: h("div", { class: "field" }, h("label", { for: `${id}-pem` }, label), ta, file),
    async value() {
      if (file.files[0]) return readFile(file.files[0]);
      if (ta.value.trim()) return pemOrDer(ta.value) || fromHex(ta.value);
      return null;
    },
  };
}
function describeKey(pk) {
  if (!pk) return null;
  const parts = [pk.u26 ? `U26 ${KIND_LABEL[pk.u26.kind].toLowerCase()} key (${pk.u26.components} algorithms)` : pk.algorithm.name];
  if (pk.u26) parts.push(`key ID ${pk.u26.displayId}`);
  if (pk.rsaBits) parts.push(`${pk.rsaBits} bits`);
  if (pk.curve) parts.push(pk.curve);
  parts.push(bytes(pk.keyBytes));
  return parts.join(", ");
}
function showValue(v) {
  if (v == null) return "";
  if (Array.isArray(v)) return v.join(", ");
  if (typeof v === "object") return Object.entries(v).filter(([, x]) => x != null).map(([k, x]) => `${k}: ${x}`).join(", ");
  return String(v);
}
function fieldsTable(info) {
  const rows = [];
  const add = (k, v) => v != null && v !== "" && rows.push(h("tr", {}, h("th", {}, k), h("td", {}, v)));
  add("Type", { certificate: "Certificate", csr: "Certificate request", crl: "Revocation list" }[info.kind] || info.kind);
  add("Subject", info.subject);
  add("Issuer", info.issuer);
  if (info.validity) add("Valid", showValue(info.validity));
  add("Public key", describeKey(info.publicKey));
  for (const a of info.attributes || []) add(a.name, a.publicKey ? describeKey(a.publicKey) : a.oid);
  add("Signature algorithm", info.signatureAlgorithm && info.signatureAlgorithm.name);
  add("Serial", info.serial);
  for (const e of info.extensions || []) add(`${e.name}${e.critical ? " (critical)" : ""}`, showValue(e.value));
  if (info.sizes) add("Size", `${bytes(info.sizes.total)} (signature ${bytes(info.sizes.signature)})`);
  if (info.fingerprints) add("SHA-256", h("code", { class: "mono" }, info.fingerprints.sha256));
  return h("table", {}, h("tbody", {}, rows));
}
function subjectInput(id) {
  const inp = h("input", { type: "text", id, placeholder: "CN=example.org,O=Example" });
  return { el: h("div", { class: "field" }, h("label", { for: id }, "Subject"), inp), value: () => inp.value.trim() };
}
const downloadPem = async (der, label, name) => download(enc.encode(await u26.pemEncode(label, der)), name);

function panelCerts() {
  // inspect
  const src = certSource("x-in", "Certificate or CSR");
  const issuer = certSource("x-iss", "Issuer certificate (optional, to check the signature)");
  const out = h("div", {});
  const st = h("p", { class: "status", role: "status" });
  const inspect = h("button", { class: "primary", onclick: async () => {
    const data = await src.value();
    if (!data) return status(st, "bad", "Paste a PEM block or choose a file.");
    const info = await busy(inspect, st, "Parsing…", () => u26.x509Parse(data));
    if (!info) return;
    out.replaceChildren(fieldsTable(info));
    const iss = await issuer.value();
    try {
      const v = await u26.x509Verify(data, iss, {});
      status(st, v.valid ? "ok" : "bad", v.valid ? "Parsed. The signature is valid." : `Parsed. Signature check: ${v.reason}`);
    } catch (e) {
      status(st, "", `Parsed. ${describe(e)}`);
    }
  } }, "Inspect");

  // create CA
  const caKey = keySelect("x-ca-key", "CA signing key", (k) => k.kind === "sig" && k.priv);
  const caSubj = subjectInput("x-ca-subj");
  const caDays = h("input", { type: "number", id: "x-ca-days", value: "3650", min: "1" });
  const caSt = h("p", { class: "status", role: "status" });
  const mkCa = h("button", { class: "primary", onclick: async () => {
    const k = caKey.get();
    if (!k || !caSubj.value()) return status(caSt, "bad", "Choose a signing key and enter a subject.");
    const der = await busy(mkCa, caSt, "Signing the certificate…", () => u26.x509SelfSigned({ sigKey: k.priv, subject: caSubj.value(), days: Number(caDays.value), isCA: true }));
    if (!der) return;
    await downloadPem(der, "CERTIFICATE", `${k.name}-ca.crt`);
    status(caSt, "ok", `Created a ${bytes(der.length)} CA certificate in ${secs(caSt)}. Downloaded ${k.name}-ca.crt.`);
  } }, "Create CA certificate");

  // CSR
  const csrKey = keySelect("x-csr-key", "Key to certify", (k) => k.priv);
  const csrSig = keySelect("x-csr-sig", "Your signing key (needed for encryption and key-agreement keys)", (k) => k.kind === "sig" && k.priv);
  const csrSubj = subjectInput("x-csr-subj");
  const csrSt = h("p", { class: "status", role: "status" });
  const mkCsr = h("button", { class: "primary", onclick: async () => {
    const k = csrKey.get();
    if (!k || !csrSubj.value()) return status(csrSt, "bad", "Choose a key and enter a subject.");
    const p = { key: k.priv, subject: csrSubj.value() };
    if (k.kind !== "sig") {
      const sk = csrSig.get();
      if (!sk) return status(csrSt, "bad", "A request for an encryption or key-agreement key is signed with one of your signing keys. Generate one first.");
      p.signingKey = sk.priv;
    }
    const der = await busy(mkCsr, csrSt, "Signing the request…", () => u26.csrCreate(p));
    if (!der) return;
    await downloadPem(der, "CERTIFICATE REQUEST", `${k.name}.csr`);
    status(csrSt, "ok", `Created a ${bytes(der.length)} request in ${secs(csrSt)}. Downloaded ${k.name}.csr.`);
  } }, "Create request");

  // issue from CSR
  const isKey = keySelect("x-is-key", "CA signing key", (k) => k.kind === "sig" && k.priv);
  const isCa = certSource("x-is-ca", "CA certificate");
  const isCsr = certSource("x-is-csr", "Certificate request");
  const isDays = h("input", { type: "number", id: "x-is-days", value: "365", min: "1" });
  const isSt = h("p", { class: "status", role: "status" });
  const issue = h("button", { class: "primary", onclick: async () => {
    const k = isKey.get();
    const ca = await isCa.value(), csr = await isCsr.value();
    if (!k || !ca || !csr) return status(isSt, "bad", "Choose the CA key, the CA certificate and a request.");
    const der = await busy(issue, isSt, "Checking the request and signing…", () => u26.x509IssueFromCsr({ caKey: k.priv, caCert: ca, csr, days: Number(isDays.value) }));
    if (!der) return;
    await downloadPem(der, "CERTIFICATE", "issued.crt");
    status(isSt, "ok", `Issued a ${bytes(der.length)} certificate in ${secs(isSt)}. Downloaded issued.crt.`);
  } }, "Issue certificate");

  return h("div", {}, h("h3", {}, "Certificates"),
    h("p", { class: "intro" }, "Read any X.509 certificate or request, including ordinary RSA and elliptic-curve ones, and make U26 ones: a CA, requests, and certificates issued from them. U26 certificates are large; a CA certificate is about 0.7 MB."),
    src.el, issuer.el, h("div", { class: "row" }, inspect), st, out,
    h("h3", { class: "sub" }, "Create a CA certificate"), unsupportedNotice("Signing certificates"),
    caKey.el, caSubj.el, h("div", { class: "field" }, h("label", { for: "x-ca-days" }, "Valid for (days)"), caDays), h("div", { class: "row" }, mkCa), caSt,
    h("h3", { class: "sub" }, "Request a certificate"),
    csrKey.el, csrSig.el, csrSubj.el, h("div", { class: "row" }, mkCsr), csrSt,
    h("h3", { class: "sub" }, "Issue a certificate from a request"),
    isKey.el, isCa.el, isCsr.el, h("div", { class: "field" }, h("label", { for: "x-is-days" }, "Valid for (days)"), isDays), h("div", { class: "row" }, issue), isSt);
}

function panelBundles() {
  const file = h("input", { type: "file", id: "bd-file" });
  const info = h("div", {});
  const st = h("p", { class: "status", role: "status" });
  const go = h("button", { class: "primary", onclick: async () => {
    if (!file.files[0]) return status(st, "bad", "Choose a bundle file.");
    const data = await readFile(file.files[0]);
    const b = await busy(go, st, "Reading the bundle…", () => u26.bundleDecode(data, { validate: false }));
    if (!b) return;
    const when = (t) => (t ? new Date(t * 1000).toISOString().replace("T", " ").replace(".000Z", " UTC") : "never");
    info.replaceChildren(h("table", {}, h("tbody", {},
      h("tr", {}, h("th", {}, "User ID"), h("td", {}, b.userId)),
      h("tr", {}, h("th", {}, "Created"), h("td", {}, when(b.created))),
      h("tr", {}, h("th", {}, "Expires"), h("td", {}, when(b.expires))),
      h("tr", {}, h("th", {}, "Fingerprint"), h("td", {}, h("code", { class: "mono" }, toHex(b.fingerprint).slice(0, 64) + "…"))),
      h("tr", {}, h("th", {}, "Contains"), h("td", {}, `signing key ${bytes(b.sigPublicKey.length)}, encryption key ${bytes(b.kemPublicKey.length)}, key-agreement key ${bytes(b.nikePublicKey.length)}`)))));
    const add = (kind, pub) => keyring.push({ name: `${b.userId} ${kind}`, kind, priv: null, pub, id: "" });
    let note = "The self-signature was not checked.";
    try {
      await u26.bundleVerify(data);
      note = "The self-signature is valid and the bundle is current.";
      status(st, "ok", note);
    } catch (e) {
      status(st, e.code === "unsupported" ? "" : "bad", e.code === "unsupported" ? `Read the bundle. ${note} (${describe(e)})` : describe(e));
    }
    info.append(h("div", { class: "row" }, h("button", { class: "secondary", onclick: async () => {
      add("kem", b.kemPublicKey); add("sig", b.sigPublicKey); add("nike", b.nikePublicKey);
      for (const k of keyring) if (!k.id) k.id = await u26.displayId(k.pub);
      keysChanged();
      status(st, "ok", `Added ${b.userId}'s three public keys to the keyring.`);
    } }, "Add these public keys to the keyring")));
  } }, "Read bundle");
  return h("div", {}, h("h3", {}, "Bundles"),
    h("p", { class: "intro" }, "A bundle is someone's published identity: a signing key that vouches for their encryption and key-agreement keys."),
    h("div", { class: "field" }, h("label", { for: "bd-file" }, "Bundle file"), file), h("div", { class: "row" }, go), st, info);
}

// ------------------------------------------------------------------ mount
export async function mount(root) {
  u26 = await U26Worker.create({ url: new URL("./pkg/src/worker.js", import.meta.url) });
  const comps = await u26.components();
  unsupported = comps.filter((c) => !c.supported);
  for (const c of unsupported) document.querySelector(`tr[data-alg="${c.id}"]`)?.classList.add("unsupported");

  const panels = [
    ["Keys", panelKeys()], ["Encrypt", panelEncrypt()], ["Decrypt", panelDecrypt()],
    ["Sign", panelSign()], ["Verify", panelVerify()], ["Key agreement", panelAgree()], ["Bundles", panelBundles()], ["Certificates", panelCerts()],
  ];
  const tabs = h("div", { class: "tool-tabs", role: "tablist", "aria-label": "Tools" });
  const bodies = panels.map(([label, body], i) => {
    const id = `tool-${i}`;
    const tab = h("button", { role: "tab", id: `${id}-tab`, "aria-controls": id, "aria-selected": String(i === 0) }, label);
    const panel = h("div", { class: "tool-panel", role: "tabpanel", id, "aria-labelledby": `${id}-tab` }, body);
    panel.hidden = i !== 0;
    tab.addEventListener("click", () => {
      tabs.querySelectorAll("button").forEach((b) => b.setAttribute("aria-selected", String(b === tab)));
      root.querySelectorAll(".tool-panel").forEach((p) => (p.hidden = p !== panel));
    });
    tabs.append(tab);
    return panel;
  });
  root.replaceChildren(tabs, ...bodies);
}
