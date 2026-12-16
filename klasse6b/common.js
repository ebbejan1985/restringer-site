/* Gemeinsame Hilfen: Verschlüsselung (AES-GCM, Schlüssel aus Klassenpasswort via PBKDF2) */
const KS = {
  enc: new TextEncoder(),
  dec: new TextDecoder(),
  ITER: 250000,

  b64e(bytes) {
    let s = '';
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) s += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    return btoa(s);
  },
  b64d(str) {
    const s = atob(str);
    const out = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
    return out;
  },
  newSalt() {
    return this.b64e(crypto.getRandomValues(new Uint8Array(16)));
  },
  async key(password, saltB64, iter) {
    const base = await crypto.subtle.importKey('raw', this.enc.encode(password), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: this.b64d(saltB64), iterations: iter || this.ITER, hash: 'SHA-256' },
      base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
    );
  },
  /** bytes -> iv(12) + ciphertext */
  async encrypt(key, bytes) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, bytes));
    const out = new Uint8Array(12 + ct.length);
    out.set(iv, 0);
    out.set(ct, 12);
    return out;
  },
  async decrypt(key, bytes) {
    const iv = bytes.subarray(0, 12);
    const ct = bytes.subarray(12);
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct));
  },
  async encryptJSON(key, obj) {
    return this.encrypt(key, this.enc.encode(JSON.stringify(obj)));
  },
  async decryptJSON(key, bytes) {
    return JSON.parse(this.dec.decode(await this.decrypt(key, bytes)));
  },
};

/* Datumshilfen (lokale Zeit, Format YYYY-MM-DD) */
const D = {
  parse(s) { const [y, m, d] = s.split('-').map(Number); return new Date(y, m - 1, d); },
  iso(d) { return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`; },
  today() { const n = new Date(); return new Date(n.getFullYear(), n.getMonth(), n.getDate()); },
  addDays(d, n) { const x = new Date(d); x.setDate(x.getDate() + n); return x; },
  monday(d) { const x = new Date(d); const wd = (x.getDay() + 6) % 7; x.setDate(x.getDate() - wd); return x; },
  diffDays(a, b) { return Math.round((a - b) / 86400000); },
  long(s) { return D.parse(s).toLocaleDateString('de-DE', { weekday: 'short', day: 'numeric', month: 'long' }); },
  short(s) { return D.parse(s).toLocaleDateString('de-DE', { day: '2-digit', month: '2-digit', year: 'numeric' }); },
};

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

const TYPEN = {
  klassenarbeit: { label: 'Klassenarbeit', cls: 'ka' },
  ausflug: { label: 'Ausflug', cls: 'af' },
  frei: { label: 'Frei / Ferien', cls: 'fr' },
  termin: { label: 'Termin', cls: 'tm' },
};
const DIENSTE = [
  { key: 'tafel', label: 'Tafeldienst', icon: '🧽' },
  { key: 'fege', label: 'Fegedienst', icon: '🧹' },
  { key: 'muell', label: 'Mülldienst', icon: '♻️' },
];

/** Dienste-Verteilung: fortlaufend durch die Schülerliste, je Dienst versetzt */
function erzeugeDienstplan(schueler, startIso, wochen, proDienst) {
  const n = schueler.length;
  const out = [];
  if (!n) return out;
  const versatz = Math.floor(n / DIENSTE.length);
  for (let w = 0; w < wochen; w++) {
    const row = { start: D.iso(D.addDays(D.parse(startIso), w * 7)) };
    DIENSTE.forEach((d, j) => {
      const k = proDienst[d.key] || 0;
      const names = [];
      for (let i = 0; i < k && names.length < n; i++) names.push(schueler[(w * k + i + j * versatz) % n]);
      row[d.key] = names.join(', ');
    });
    out.push(row);
  }
  return out;
}

if (typeof module !== 'undefined') module.exports = { KS, D, erzeugeDienstplan, DIENSTE };
