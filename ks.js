/* ---- Keystore parsing: JKS, JCEKS, BKS, PKCS#12, PEM, DER. Runs entirely in the browser. ---- */
const KS = (() => {
  const subtle = globalThis.crypto.subtle;
  const te = new TextEncoder();
  const hex = b => Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
  const cat = (...a) => { const r = new Uint8Array(a.reduce((s, x) => s + x.length, 0)); let o = 0; for (const x of a) { r.set(x, o); o += x.length; } return r; };

  /* ---------- DER / BER ---------- */
  function node(b, o) {
    const t = b[o]; let p = o + 1;
    if ((t & 0x1f) === 0x1f) { while (b[p] & 0x80) p++; p++; }
    let l = b[p++], e;
    if (l === 0x80) { // indefinite length (BER)
      let q = p; while (!(b[q] === 0 && b[q + 1] === 0)) { q = node(b, q).end; if (q >= b.length) throw Error('Bad BER'); }
      return { t, cls: t >> 6, cons: !!(t & 0x20), tag: t & 0x1f, s: p, e: q, end: q + 2, b, o };
    }
    if (l & 0x80) { const n = l & 0x7f; l = 0; for (let i = 0; i < n; i++) l = l * 256 + b[p++]; }
    e = p + l; if (e > b.length) throw Error('Truncated DER');
    return { t, cls: t >> 6, cons: !!(t & 0x20), tag: t & 0x1f, s: p, e, end: e, b, o };
  }
  const parse = b => node(b, 0);
  function kids(n) { const r = []; let p = n.s; while (p < n.e) { const k = node(n.b, p); r.push(k); p = k.end; } return r; }
  const raw = n => n.b.subarray(n.o, n.end);
  function octets(n) { return n.cons ? cat(...kids(n).map(octets)) : n.b.subarray(n.s, n.e); }
  function oid(n) {
    const b = n.b.subarray(n.s, n.e), r = [Math.floor(b[0] / 40), b[0] % 40]; let v = 0;
    for (let i = 1; i < b.length; i++) { v = v * 128 + (b[i] & 0x7f); if (!(b[i] & 0x80)) { r.push(v); v = 0; } }
    return r.join('.');
  }
  function int(n) { let v = 0; for (let i = n.s; i < n.e; i++) v = v * 256 + n.b[i]; return v; }
  function str(n) {
    const b = n.b.subarray(n.s, n.e);
    if (n.tag === 30) { let s = ''; for (let i = 0; i + 1 < b.length; i += 2) s += String.fromCharCode(b[i] << 8 | b[i + 1]); return s; }
    if (n.tag === 12) return new TextDecoder().decode(b);
    return String.fromCharCode(...b);
  }
  function time(n) {
    const s = str(n); let y, r;
    if (n.tag === 23) { y = +s.slice(0, 2); y += y < 50 ? 2000 : 1900; r = s.slice(2); } else { y = +s.slice(0, 4); r = s.slice(4); }
    return new Date(Date.UTC(y, +r.slice(0, 2) - 1, +r.slice(2, 4), +r.slice(4, 6), +r.slice(6, 8), +(r.slice(8, 10) || 0)));
  }

  /* ---------- names for OIDs ---------- */
  const DN = { '2.5.4.3': 'CN', '2.5.4.6': 'C', '2.5.4.7': 'L', '2.5.4.8': 'ST', '2.5.4.10': 'O', '2.5.4.11': 'OU', '2.5.4.5': 'serialNumber', '2.5.4.9': 'street', '2.5.4.17': 'postalCode', '1.2.840.113549.1.9.1': 'E', '0.9.2342.19200300.100.1.25': 'DC', '0.9.2342.19200300.100.1.1': 'UID', '2.5.4.97': 'orgId' };
  const SIG = { '1.2.840.113549.1.1.4': 'MD5 with RSA', '1.2.840.113549.1.1.5': 'SHA-1 with RSA', '1.2.840.113549.1.1.11': 'SHA-256 with RSA', '1.2.840.113549.1.1.12': 'SHA-384 with RSA', '1.2.840.113549.1.1.13': 'SHA-512 with RSA', '1.2.840.113549.1.1.14': 'SHA-224 with RSA', '1.2.840.113549.1.1.10': 'RSA-PSS', '1.2.840.10045.4.1': 'SHA-1 with ECDSA', '1.2.840.10045.4.3.2': 'SHA-256 with ECDSA', '1.2.840.10045.4.3.3': 'SHA-384 with ECDSA', '1.2.840.10045.4.3.4': 'SHA-512 with ECDSA', '1.3.101.112': 'Ed25519', '1.3.101.113': 'Ed448', '1.2.840.10040.4.3': 'SHA-1 with DSA', '2.16.840.1.101.3.4.3.2': 'SHA-256 with DSA' };
  const CURVE = { '1.2.840.10045.3.1.7': 'P-256', '1.3.132.0.34': 'P-384', '1.3.132.0.35': 'P-521', '1.3.132.0.10': 'secp256k1', '1.2.840.10045.3.1.1': 'P-192', '1.3.132.0.33': 'P-224' };
  const EKU = { '1.3.6.1.5.5.7.3.1': 'Server auth', '1.3.6.1.5.5.7.3.2': 'Client auth', '1.3.6.1.5.5.7.3.3': 'Code signing', '1.3.6.1.5.5.7.3.4': 'Email protection', '1.3.6.1.5.5.7.3.8': 'Time stamping', '1.3.6.1.5.5.7.3.9': 'OCSP signing', '2.5.29.37.0': 'Any' };
  const KU = ['Digital signature', 'Non-repudiation', 'Key encipherment', 'Data encipherment', 'Key agreement', 'Cert signing', 'CRL signing', 'Encipher only', 'Decipher only'];

  function name(n) {
    const parts = [];
    for (const rdn of kids(n)) for (const atv of kids(rdn)) { const [o, v] = kids(atv); parts.push([DN[oid(o)] || oid(o), str(v)]); }
    return parts;
  }
  const dnStr = p => p.slice().reverse().map(([k, v]) => k + '=' + v).join(', ');

  /* ---------- X.509 ---------- */
  async function cert(der) {
    der = der.slice();
    const root = parse(der), [tbs, sa] = kids(root), f = kids(tbs);
    let i = 0, version = 1;
    if (f[0].cls === 2 && f[0].tag === 0) { version = int(kids(f[0])[0]) + 1; i++; }
    const serialN = f[i++], sigAlg = oid(kids(f[i++])[0]), issuerN = f[i++], val = kids(f[i++]), subjectN = f[i++], spki = f[i++];
    const c = {
      version, serial: hex(serialN.b.subarray(serialN.s, serialN.e)).replace(/^00(?=[89a-f])/, '').toUpperCase(),
      sigAlg: SIG[sigAlg] || sigAlg, sigOid: sigAlg, notBefore: time(val[0]), notAfter: time(val[1]),
      subject: name(subjectN), issuer: name(issuerN), san: [], ku: [], eku: [], isCA: false, der
    };
    c.selfSigned = hex(raw(subjectN)) === hex(raw(issuerN));
    const [alg, bits] = kids(spki), [ao, ap] = kids(alg), a = oid(ao);
    if (a === '1.2.840.113549.1.1.1' || a === '1.2.840.113549.1.1.10') {
      const kb = bits.b.subarray(bits.s + 1, bits.e), [m] = kids(parse(kb)); let s = m.s; while (m.b[s] === 0) s++;
      c.keyAlg = 'RSA'; c.keySize = (m.e - s) * 8 - Math.clz32(m.b[s]) + 24;
    } else if (a === '1.2.840.10045.2.1') { c.keyAlg = 'EC'; c.curve = ap && ap.tag === 6 ? (CURVE[oid(ap)] || oid(ap)) : 'explicit'; c.keySize = { 'P-256': 256, 'P-384': 384, 'P-521': 521, secp256k1: 256, 'P-192': 192, 'P-224': 224 }[c.curve] || 0; }
    else if (a === '1.3.101.112') { c.keyAlg = 'Ed25519'; c.keySize = 256; }
    else if (a === '1.3.101.113') { c.keyAlg = 'Ed448'; c.keySize = 456; }
    else if (a === '1.2.840.10040.4.1') { c.keyAlg = 'DSA'; const [p] = ap ? kids(ap) : []; c.keySize = p ? (p.e - p.s - (p.b[p.s] ? 0 : 1)) * 8 : 0; }
    else { c.keyAlg = a; c.keySize = 0; }
    for (; i < f.length; i++) if (f[i].cls === 2 && f[i].tag === 3) {
      for (const ext of kids(kids(f[i])[0])) {
        const k = kids(ext), id = oid(k[0]), v = parse(octets(k[k.length - 1]));
        try {
          if (id === '2.5.29.17') for (const g of kids(v)) { const t = g.tag, d = g.b.subarray(g.s, g.e); if (t === 2 || t === 1 || t === 6) c.san.push(String.fromCharCode(...d)); else if (t === 7) c.san.push(d.length === 4 ? d.join('.') : hex(d).replace(/(.{4})(?!$)/g, '$1:')); }
          else if (id === '2.5.29.19') { const bc = kids(v); c.isCA = !!(bc[0] && bc[0].tag === 1 && bc[0].b[bc[0].s]); }
          else if (id === '2.5.29.15') { const d = v.b.subarray(v.s + 1, v.e); KU.forEach((n, j) => { if (d[j >> 3] & (0x80 >> (j & 7))) c.ku.push(n); }); }
          else if (id === '2.5.29.37') for (const e of kids(v)) c.eku.push(EKU[oid(e)] || oid(e));
        } catch (e) { /* unusual extension encoding: skip */ }
      }
    }
    if (!c.isCA && c.selfSigned && c.ku.includes('Cert signing')) c.isCA = true;
    c.cn = (c.subject.find(x => x[0] === 'CN') || c.subject.find(x => x[0] === 'O') || ['', dnStr(c.subject) || '(no subject)'])[1];
    c.issuerCn = (c.issuer.find(x => x[0] === 'CN') || c.issuer.find(x => x[0] === 'O') || ['', dnStr(c.issuer)])[1];
    c.subjectDn = dnStr(c.subject); c.issuerDn = dnStr(c.issuer);
    c.sha256 = hex(new Uint8Array(await subtle.digest('SHA-256', der))).toUpperCase();
    c.sha1 = hex(new Uint8Array(await subtle.digest('SHA-1', der))).toUpperCase();
    return c;
  }

  /* ---------- Java streams (JKS / JCEKS / BKS) ---------- */
  function reader(b) {
    const dv = new DataView(b.buffer, b.byteOffset, b.byteLength); let p = 0;
    const need = n => { if (p + n > b.length) throw Error('File ends early: not a complete keystore'); };
    return {
      get p() { return p; },
      u8() { need(1); return b[p++]; }, u16() { need(2); const v = dv.getUint16(p); p += 2; return v; },
      u32() { need(4); const v = dv.getUint32(p); p += 4; return v; },
      u64() { need(8); const v = dv.getUint32(p) * 2 ** 32 + dv.getUint32(p + 4); p += 8; return v; },
      bytes(n) { need(n); const v = b.subarray(p, p + n); p += n; return v; },
      utf() { const n = this.u16(); return new TextDecoder().decode(this.bytes(n)); }
    };
  }
  async function jks(b, pw, kind) {
    const r = reader(b); r.u32(); const ver = r.u32(), n = r.u32(), entries = [], warn = [];
    if (ver !== 1 && ver !== 2) throw Error('Unknown ' + kind + ' version ' + ver);
    const certIn = async () => { if (ver === 2) r.utf(); return cert(r.bytes(r.u32())); };
    for (let i = 0; i < n; i++) {
      const tag = r.u32(), alias = r.utf(), created = new Date(r.u64());
      if (tag === 1) { r.bytes(r.u32()); const cn = r.u32(), chain = []; for (let j = 0; j < cn; j++) chain.push(await certIn()); entries.push({ alias, created, type: 'Private key', chain }); }
      else if (tag === 2) entries.push({ alias, created, type: 'Trusted cert', chain: [await certIn()] });
      else if (tag === 3) { warn.push(`Stopped at secret key "${alias}": JCEKS secret-key entries can't be read without Java. ${n - i - 1} later entries were not read.`); entries.push({ alias, created, type: 'Secret key', chain: [] }); break; }
      else throw Error('Unknown entry tag ' + tag);
    }
    let integrity = 'not checked';
    if (pw != null && pw !== '' && !warn.length) {
      const pwb = new Uint8Array(pw.length * 2); for (let i = 0; i < pw.length; i++) { pwb[2 * i] = pw.charCodeAt(i) >> 8; pwb[2 * i + 1] = pw.charCodeAt(i) & 255; }
      const h = new Uint8Array(await subtle.digest('SHA-1', cat(pwb, te.encode('Mighty Aphrodite'), b.subarray(0, r.p))));
      integrity = hex(h) === hex(b.subarray(r.p, r.p + 20)) ? 'verified' : 'password does not match';
    }
    return { format: kind, entries, warn, integrity };
  }
  async function bks(b) {
    const r = reader(b), ver = r.u32(); r.bytes(r.u32()); r.u32();
    const entries = [], warn = [], kinds = { 1: 'Trusted cert', 2: 'Private key', 3: 'Secret key', 4: 'Sealed key' };
    for (;;) {
      const t = r.u8(); if (t === 0) break;
      if (!kinds[t]) throw Error('Unknown BKS entry type ' + t);
      const alias = r.utf(), created = new Date(r.u64()), cn = r.u32(), chain = [];
      for (let j = 0; j < cn; j++) { r.utf(); chain.push(await cert(r.bytes(r.u32()))); }
      if (t === 1) { r.utf(); chain.unshift(await cert(r.bytes(r.u32()))); }
      else if (t === 2) { r.u8(); r.utf(); r.utf(); r.bytes(r.u32()); }
      else r.bytes(r.u32());
      entries.push({ alias, created, type: kinds[t], chain });
    }
    return { format: 'BKS v' + ver, entries, warn, integrity: 'not checked' };
  }

  /* ---------- small ciphers for legacy PKCS#12 (not in WebCrypto) ---------- */
  function sha1(m) {
    const l = m.length, w = new Uint32Array(80), H = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    const p = new Uint8Array(((l + 9 + 63) >> 6) << 6); p.set(m); p[l] = 0x80;
    const dv = new DataView(p.buffer); dv.setUint32(p.length - 4, l * 8); dv.setUint32(p.length - 8, Math.floor(l / 2 ** 29));
    for (let o = 0; o < p.length; o += 64) {
      for (let i = 0; i < 16; i++) w[i] = dv.getUint32(o + 4 * i);
      for (let i = 16; i < 80; i++) { const x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]; w[i] = x << 1 | x >>> 31; }
      let [a, b, c, d, e] = H;
      for (let i = 0; i < 80; i++) {
        const f = i < 20 ? (b & c | ~b & d) + 0x5a827999 : i < 40 ? (b ^ c ^ d) + 0x6ed9eba1 : i < 60 ? (b & c | b & d | c & d) + 0x8f1bbcdc : (b ^ c ^ d) + 0xca62c1d6;
        const t = ((a << 5 | a >>> 27) + f + e + w[i]) >>> 0; e = d; d = c; c = b << 30 | b >>> 2; b = a; a = t;
      }
      H[0] = H[0] + a >>> 0; H[1] = H[1] + b >>> 0; H[2] = H[2] + c >>> 0; H[3] = H[3] + d >>> 0; H[4] = H[4] + e >>> 0;
    }
    const out = new Uint8Array(20), ov = new DataView(out.buffer); H.forEach((h, i) => ov.setUint32(4 * i, h)); return out;
  }
  function p12kdf(pass, salt, iter, id, n) { // RFC 7292 appendix B, SHA-1
    const v = 64, D = new Uint8Array(v).fill(id), rep = x => { const r = new Uint8Array(x.length ? Math.ceil(x.length / v) * v : 0); for (let i = 0; i < r.length; i++) r[i] = x[i % x.length]; return r; };
    const I = cat(rep(salt), rep(pass)), out = new Uint8Array(n);
    for (let o = 0; o < n; o += 20) {
      let A = sha1(cat(D, I)); for (let k = 1; k < iter; k++) A = sha1(A);
      out.set(A.subarray(0, Math.min(20, n - o)), o);
      const Bv = new Uint8Array(v); for (let i = 0; i < v; i++) Bv[i] = A[i % 20];
      for (let j = 0; j < I.length; j += v) { let c = 1; for (let k = v - 1; k >= 0; k--) { c += I[j + k] + Bv[k]; I[j + k] = c & 255; c >>= 8; } }
    }
    return out;
  }
  const DES = (() => {
    const T = s => s.split(' ').map(Number);
    const PC1 = T('57 49 41 33 25 17 9 1 58 50 42 34 26 18 10 2 59 51 43 35 27 19 11 3 60 52 44 36 63 55 47 39 31 23 15 7 62 54 46 38 30 22 14 6 61 53 45 37 29 21 13 5 28 20 12 4');
    const PC2 = T('14 17 11 24 1 5 3 28 15 6 21 10 23 19 12 4 26 8 16 7 27 20 13 2 41 52 31 37 47 55 30 40 51 45 33 48 44 49 39 56 34 53 46 42 50 36 29 32');
    const IP = T('58 50 42 34 26 18 10 2 60 52 44 36 28 20 12 4 62 54 46 38 30 22 14 6 64 56 48 40 32 24 16 8 57 49 41 33 25 17 9 1 59 51 43 35 27 19 11 3 61 53 45 37 29 21 13 5 63 55 47 39 31 23 15 7');
    const FP = T('40 8 48 16 56 24 64 32 39 7 47 15 55 23 63 31 38 6 46 14 54 22 62 30 37 5 45 13 53 21 61 29 36 4 44 12 52 20 60 28 35 3 43 11 51 19 59 27 34 2 42 10 50 18 58 26 33 1 41 9 49 17 57 25');
    const E = T('32 1 2 3 4 5 4 5 6 7 8 9 8 9 10 11 12 13 12 13 14 15 16 17 16 17 18 19 20 21 20 21 22 23 24 25 24 25 26 27 28 29 28 29 30 31 32 1');
    const P = T('16 7 20 21 29 12 28 17 1 15 23 26 5 18 31 10 2 8 24 14 32 27 3 9 19 13 30 6 22 11 4 25');
    const SH = T('1 1 2 2 2 2 2 2 1 2 2 2 2 2 2 1');
    const S = ['14 4 13 1 2 15 11 8 3 10 6 12 5 9 0 7 0 15 7 4 14 2 13 1 10 6 12 11 9 5 3 8 4 1 14 8 13 6 2 11 15 12 9 7 3 10 5 0 15 12 8 2 4 9 1 7 5 11 3 14 10 0 6 13',
      '15 1 8 14 6 11 3 4 9 7 2 13 12 0 5 10 3 13 4 7 15 2 8 14 12 0 1 10 6 9 11 5 0 14 7 11 10 4 13 1 5 8 12 6 9 3 2 15 13 8 10 1 3 15 4 2 11 6 7 12 0 5 14 9',
      '10 0 9 14 6 3 15 5 1 13 12 7 11 4 2 8 13 7 0 9 3 4 6 10 2 8 5 14 12 11 15 1 13 6 4 9 8 15 3 0 11 1 2 12 5 10 14 7 1 10 13 0 6 9 8 7 4 15 14 3 11 5 2 12',
      '7 13 14 3 0 6 9 10 1 2 8 5 11 12 4 15 13 8 11 5 6 15 0 3 4 7 2 12 1 10 14 9 10 6 9 0 12 11 7 13 15 1 3 14 5 2 8 4 3 15 0 6 10 1 13 8 9 4 5 11 12 7 2 14',
      '2 12 4 1 7 10 11 6 8 5 3 15 13 0 14 9 14 11 2 12 4 7 13 1 5 0 15 10 3 9 8 6 4 2 1 11 10 13 7 8 15 9 12 5 6 3 0 14 11 8 12 7 1 14 2 13 6 15 0 9 10 4 5 3',
      '12 1 10 15 9 2 6 8 0 13 3 4 14 7 5 11 10 15 4 2 7 12 9 5 6 1 13 14 0 11 3 8 9 14 15 5 2 8 12 3 7 0 4 10 1 13 11 6 4 3 2 12 9 5 15 10 11 14 1 7 6 0 8 13',
      '4 11 2 14 15 0 8 13 3 12 9 7 5 10 6 1 13 0 11 7 4 9 1 10 14 3 5 12 2 15 8 6 1 4 11 13 12 3 7 14 10 15 6 8 0 5 9 2 6 11 13 8 1 4 10 7 9 5 0 15 14 2 3 12',
      '13 2 8 4 6 15 11 1 10 9 3 14 5 0 12 7 1 15 13 8 10 3 7 4 12 5 6 11 0 14 9 2 7 11 4 1 9 12 14 2 0 6 10 13 15 3 5 8 2 1 14 7 4 10 8 13 15 12 9 0 3 5 6 11'].map(T);
    const bits = b => { const r = []; for (const x of b) for (let i = 7; i >= 0; i--) r.push(x >> i & 1); return r; };
    const bytes = a => { const r = new Uint8Array(a.length / 8); a.forEach((x, i) => { r[i >> 3] |= x << (7 - (i & 7)); }); return r; };
    const perm = (a, t) => t.map(i => a[i - 1]);
    function keys(k) {
      let cd = perm(bits(k), PC1), c = cd.slice(0, 28), d = cd.slice(28); const ks = [];
      for (const s of SH) { c = c.slice(s).concat(c.slice(0, s)); d = d.slice(s).concat(d.slice(0, s)); ks.push(perm(c.concat(d), PC2)); }
      return ks;
    }
    function block(b, ks) {
      const x = perm(bits(b), IP); let l = x.slice(0, 32), r = x.slice(32);
      for (const k of ks) {
        const e = perm(r, E).map((v, i) => v ^ k[i]), o = [];
        for (let s = 0; s < 8; s++) { const q = e.slice(s * 6, s * 6 + 6), row = q[0] * 2 + q[5], col = q[1] * 8 + q[2] * 4 + q[3] * 2 + q[4], v = S[s][row * 16 + col]; o.push(v >> 3 & 1, v >> 2 & 1, v >> 1 & 1, v & 1); }
        const f = perm(o, P), nr = l.map((v, i) => v ^ f[i]); l = r; r = nr;
      }
      return bytes(perm(r.concat(l), FP));
    }
    return { // 3DES-EDE CBC decrypt; key 24 bytes (or 16 for two-key)
      decrypt(key, iv, data) {
        const k1 = keys(key.subarray(0, 8)), k2 = keys(key.subarray(8, 16)), k3 = keys(key.length >= 24 ? key.subarray(16, 24) : key.subarray(0, 8));
        const d1 = k1.slice().reverse(), d3 = k3.slice().reverse(), out = new Uint8Array(data.length); let prev = iv;
        for (let o = 0; o < data.length; o += 8) {
          const c = data.subarray(o, o + 8), p = block(block(block(c, d3), k2), d1);
          for (let i = 0; i < 8; i++) out[o + i] = p[i] ^ prev[i]; prev = c;
        }
        return unpad(out);
      }
    };
  })();
  const RC2 = (() => {
    const PI = Uint8Array.from('d978f9c419ddb5ed28e9fd794aa0d89dc67e37832b76538e624c6488448bfba2179a59f587b34f1361456d8d09817d32bd8f40eb86b77b0bf09521225c6b4e8254d66593ce60b21c7356c014a78cf1dc1275ca1f3bbee4d1423dd430a33cb6266fbf0eda4669075727f21d9bbc944303f811c7f690ef3ee706c3d52fc8661ed708e8eade8052eef784aa72ac354d6a2a961ad2715a1549744b9fd05e0418a4ecc2e0416e0f51cbcc2491af50a1f47039997c3a8523b8b47afc02365b25559731 2d5dfa98e38a92ae05df2910676cbac9d300e6cfe19ea82c6316013f58e289a90d38341bab33ffb0bb480c5fb9b1cd2ec5f3db47e5a59c770aa62068fe7fc1ad'.replace(/ /g, '').match(/../g), h => parseInt(h, 16));
    function expand(key, bits) {
      const L = new Uint8Array(128), T = key.length, T8 = (bits + 7) >> 3, TM = 255 % (1 << (8 + bits - 8 * T8));
      L.set(key);
      for (let i = T; i < 128; i++) L[i] = PI[(L[i - 1] + L[i - T]) & 255];
      L[128 - T8] = PI[L[128 - T8] & TM];
      for (let i = 127 - T8; i >= 0; i--) L[i] = PI[L[i + 1] ^ L[i + T8]];
      const K = new Uint16Array(64); for (let i = 0; i < 64; i++) K[i] = L[2 * i] | L[2 * i + 1] << 8; return K;
    }
    function block(b, K) {
      const R = [0, 1, 2, 3].map(i => b[2 * i] | b[2 * i + 1] << 8), s = [1, 2, 3, 5]; let j = 63;
      const mix = () => { for (let i = 3; i >= 0; i--) { R[i] = ((R[i] >>> s[i]) | (R[i] << (16 - s[i]))) & 0xffff; R[i] = (R[i] - K[j--] - (R[(i + 3) & 3] & R[(i + 2) & 3]) - (~R[(i + 3) & 3] & R[(i + 1) & 3])) & 0xffff; } };
      const mash = () => { for (let i = 3; i >= 0; i--) R[i] = (R[i] - K[R[(i + 3) & 3] & 63]) & 0xffff; };
      for (let r = 0; r < 5; r++) mix(); mash(); for (let r = 0; r < 6; r++) mix(); mash(); for (let r = 0; r < 5; r++) mix();
      const o = new Uint8Array(8); R.forEach((x, i) => { o[2 * i] = x & 255; o[2 * i + 1] = x >> 8; }); return o;
    }
    return {
      PI, decrypt(key, bits, iv, data) {
        const K = expand(key, bits), out = new Uint8Array(data.length); let prev = iv;
        for (let o = 0; o < data.length; o += 8) { const c = data.subarray(o, o + 8), p = block(c, K); for (let i = 0; i < 8; i++) out[o + i] = p[i] ^ prev[i]; prev = c; }
        return unpad(out);
      }
    };
  })();
  function rc4(key, data) {
    const S = Uint8Array.from({ length: 256 }, (_, i) => i); let j = 0;
    for (let i = 0; i < 256; i++) { j = (j + S[i] + key[i % key.length]) & 255; [S[i], S[j]] = [S[j], S[i]]; }
    const out = new Uint8Array(data.length); let i = 0; j = 0;
    for (let k = 0; k < data.length; k++) { i = (i + 1) & 255; j = (j + S[i]) & 255; [S[i], S[j]] = [S[j], S[i]]; out[k] = data[k] ^ S[(S[i] + S[j]) & 255]; }
    return out;
  }
  function unpad(b) { const n = b[b.length - 1]; if (!n || n > 8 || n > b.length) throw Error('bad padding'); for (let i = 1; i <= n; i++) if (b[b.length - i] !== n) throw Error('bad padding'); return b.subarray(0, b.length - n); }

  /* ---------- PKCS#12 ---------- */
  const PBE = { '1.2.840.113549.1.12.1.1': ['rc4', 16], '1.2.840.113549.1.12.1.2': ['rc4', 5], '1.2.840.113549.1.12.1.3': ['3des', 24], '1.2.840.113549.1.12.1.4': ['3des', 16], '1.2.840.113549.1.12.1.5': ['rc2', 16], '1.2.840.113549.1.12.1.6': ['rc2', 5] };
  const PRF = { '1.2.840.113549.2.7': 'SHA-1', '1.2.840.113549.2.9': 'SHA-256', '1.2.840.113549.2.10': 'SHA-384', '1.2.840.113549.2.11': 'SHA-512' };
  const AES = { '2.16.840.1.101.3.4.1.2': 16, '2.16.840.1.101.3.4.1.22': 24, '2.16.840.1.101.3.4.1.42': 32 };
  async function decrypt(algN, data, pw) {
    const [o, params] = kids(algN), a = oid(o);
    if (PBE[a]) {
      const [ciph, kl] = PBE[a], [salt, it] = kids(params), s = octets(salt), n = int(it);
      const pass = pw === '' ? new Uint8Array(2) : cat(...Array.from(pw, ch => new Uint8Array([ch.charCodeAt(0) >> 8, ch.charCodeAt(0) & 255])), new Uint8Array(2));
      const key = p12kdf(pass, s, n, 1, kl);
      if (ciph === 'rc4') return rc4(key, data);
      const iv = p12kdf(pass, s, n, 2, 8);
      return ciph === '3des' ? DES.decrypt(key, iv, data) : RC2.decrypt(key, kl * 8, iv, data);
    }
    if (a === '1.2.840.113549.1.5.13') {
      const [kdf, enc] = kids(params), [ko, kp] = kids(kdf);
      if (oid(ko) !== '1.2.840.113549.1.5.12') throw Error('Unsupported key derivation ' + oid(ko));
      const kk = kids(kp), salt = octets(kk[0]), iter = int(kk[1]); let prf = 'SHA-1';
      for (const x of kk.slice(2)) if (x.tag === 16) { prf = PRF[oid(kids(x)[0])]; if (!prf) throw Error('Unsupported PBKDF2 hash'); }
      const [eo, ivN] = kids(enc), e = oid(eo), iv = octets(ivN), len = AES[e] || (e === '1.2.840.113549.3.7' ? 24 : 0);
      if (!len) throw Error('Unsupported cipher ' + e);
      const base = await subtle.importKey('raw', te.encode(pw), 'PBKDF2', false, ['deriveBits']);
      const key = new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', salt, iterations: iter, hash: prf }, base, len * 8));
      if (!AES[e]) return DES.decrypt(key, iv, data);
      const ck = await subtle.importKey('raw', key, 'AES-CBC', false, ['decrypt']);
      return new Uint8Array(await subtle.decrypt({ name: 'AES-CBC', iv }, ck, data));
    }
    throw Error('Unsupported encryption ' + a);
  }
  const algName = algN => { const a = oid(kids(algN)[0]); return PBE[a] ? 'PBE-SHA1-' + { rc4: 'RC4', '3des': '3DES', rc2: 'RC2' }[PBE[a][0]] + (PBE[a][1] === 5 ? '-40' : '') : a === '1.2.840.113549.1.5.13' ? 'PBES2 (AES)' : a; };

  async function pkcs12(b, pw) {
    const pfx = kids(parse(b)), auth = kids(pfx[1]), warn = [];
    const authSafe = parse(octets(kids(auth[1])[0]));
    const certs = [], keys = []; let encrypted = false, unlocked = false, enc = new Set();
    async function bags(sc) {
      for (const bag of kids(sc)) {
        const [idN, valN, attrN] = kids(bag), id = oid(idN), val = kids(valN)[0], at = {};
        if (attrN) for (const a of kids(attrN)) { const [ao, vs] = kids(a), v = kids(vs)[0], o = oid(ao); if (o === '1.2.840.113549.1.9.20') at.name = str(v); else if (o === '1.2.840.113549.1.9.21') at.lk = hex(octets(v)); else if (o === '2.16.840.1.113894.746875.1.1') at.trusted = true; }
        if (id === '1.2.840.113549.1.12.10.1.3') { const [ct, cv] = kids(val); if (oid(ct) === '1.2.840.113549.1.9.22.1') certs.push({ ...at, c: await cert(octets(kids(cv)[0])) }); }
        else if (id === '1.2.840.113549.1.12.10.1.2' || id === '1.2.840.113549.1.12.10.1.1') keys.push(at);
        else if (id === '1.2.840.113549.1.12.10.1.5') keys.push({ ...at, secret: true });
        else if (id === '1.2.840.113549.1.12.10.1.6') await bags(val);
      }
    }
    for (const ci of kids(authSafe)) {
      const [t, c] = kids(ci), type = oid(t);
      if (type === '1.2.840.113549.1.7.1') await bags(parse(octets(kids(c)[0])));
      else if (type === '1.2.840.113549.1.7.6') {
        encrypted = true;
        const ed = kids(kids(c)[0]), eci = kids(ed[1]); enc.add(algName(eci[1]));
        if (pw == null) continue;
        let plain;
        try { plain = await decrypt(eci[1], octets(eci[2]), pw); const p = parse(plain); if (p.t !== 0x30 || p.end !== plain.length) throw 0; }
        catch (e) { if (e instanceof Error && /Unsupported/.test(e.message)) throw e; throw Object.assign(Error('Wrong password'), { needPassword: true }); }
        unlocked = true; await bags(parse(plain));
      } else warn.push('Skipped a public-key-protected section (' + type + ')');
    }
    if (encrypted && !unlocked) throw Object.assign(Error('Password needed'), { needPassword: true });
    const entries = [], used = new Set();
    for (const k of keys) {
      const chainStart = certs.find(c => k.lk && c.lk === k.lk), chain = [];
      if (chainStart) { let c = chainStart.c; used.add(chainStart); chain.push(c); for (let g = 0; g < 8 && !c.selfSigned; g++) { const nx = certs.find(x => x.c.subjectDn === c.issuerDn && x.c !== c); if (!nx) break; if (!nx.name && !nx.trusted) used.add(nx); c = nx.c; chain.push(c); } }
      entries.push({ alias: k.name || chainStart?.name || (chain[0] ? chain[0].cn : '(unnamed key)'), type: k.secret ? 'Secret key' : 'Private key', chain });
    }
    for (const c of certs) if (!used.has(c)) entries.push({ alias: c.name || c.c.cn, type: c.trusted || c.name ? 'Trusted cert' : 'Certificate', chain: [c.c] });
    return { format: 'PKCS#12', entries, warn, integrity: encrypted ? 'unlocked with password' : 'not checked', protection: [...enc].join(', ') || 'none' };
  }

  /* ---------- PEM / DER ---------- */
  async function pem(text) {
    const entries = [], re = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g; let m, n = 0;
    while ((m = re.exec(text))) {
      n++;
      const der = Uint8Array.from(atob(m[2].replace(/^[\w-]+:.*$/gm, '').replace(/\s+/g, '')), ch => ch.charCodeAt(0));
      if (/CERTIFICATE$/.test(m[1]) && !/REQUEST/.test(m[1])) { const c = await cert(der); entries.push({ alias: c.cn, type: 'Certificate', chain: [c] }); }
      else if (/PRIVATE KEY/.test(m[1])) entries.push({ alias: 'Private key ' + n, type: 'Private key', chain: [] });
    }
    if (!n) throw Error('No PEM blocks found');
    return { format: 'PEM', entries, warn: [], integrity: 'not checked' };
  }

  async function read(bytes, pw) {
    const b = new Uint8Array(bytes), m = b.length >= 4 ? new DataView(b.buffer, b.byteOffset).getUint32(0) : 0;
    if (m === 0xfeedfeed) return jks(b, pw, 'JKS');
    if (m === 0xcececece) return jks(b, pw, 'JCEKS');
    if ((m === 1 || m === 2) && b.length > 12 && new DataView(b.buffer, b.byteOffset).getUint32(4) === 20) return bks(b);
    const head = new TextDecoder().decode(b.subarray(0, 4096));
    if (head.includes('-----BEGIN')) return pem(new TextDecoder().decode(b));
    if (/^\s*\{/.test(head)) throw Error('This is a JSON file (perhaps a crypto-wallet keystore); only Java/PKCS#12/PEM keystores are supported');
    if (b[0] === 0x30) {
      let top; try { top = kids(parse(b)); } catch (e) { throw Error('Not a recognised keystore format'); }
      if (top[0] && top[0].tag === 2 && top[1] && top[1].tag === 16) return pkcs12(b, pw);
      const c = await cert(b); return { format: 'DER certificate', entries: [{ alias: c.cn, type: 'Certificate', chain: [c] }], warn: [], integrity: 'not checked' };
    }
    throw Error('Not a recognised keystore format');
  }
  return { read, _t: { DES, RC2, sha1, p12kdf } };
})();
if (typeof module !== 'undefined') module.exports = KS;
