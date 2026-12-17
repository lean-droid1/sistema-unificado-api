// ── Facturas de proveedor en PDF: lee los renglones (código, cantidad, producto, precio unitario, subtotal) ──
// Usa las posiciones del texto del PDF: arma las columnas con el encabezado (Cod / Cant / Producto / PU / Subtotal)
// y cada renglón con el número de la columna Subtotal. Los nombres que ocupan dos líneas se juntan.

async function textoPdf(buf) {
  const pdfjs = await import('pdfjs-dist/legacy/build/pdf.mjs');
  const doc = await pdfjs.getDocument({ data: new Uint8Array(buf), isEvalSupported: false, disableFontFace: true, useSystemFonts: false, verbosity: 0 }).promise;
  const paginas = [];
  try {
    for (let i = 1; i <= Math.min(doc.numPages, 30); i++) {
      const pg = await doc.getPage(i);
      const tc = await pg.getTextContent();
      paginas.push(tc.items.filter(t => t.str && t.str.trim()).map(t => ({ s: t.str.replace(/\s+/g, ' ').trim(), x: t.transform[4], y: t.transform[5] })));
    }
  } finally { await doc.destroy().catch(() => {}); }
  return paginas;
}

// "28560,00" → 28560 · "1.785.884,00" → 1785884 · "28560.00" → 28560
function num(s) {
  let t = String(s || '').replace(/[^\d,.-]/g, '');
  if (!t || !/\d/.test(t)) return NaN;
  if (t.includes(',')) t = t.replace(/\./g, '').replace(',', '.');
  else if (!/^-?\d+\.\d{1,2}$/.test(t)) t = t.replace(/\./g, '');
  return Number(t);
}

const COLS = [
  ['cod', /^c[oó]d(igo)?\.?$/i], ['cant', /^cant(idad)?\.?$/i], ['prod', /^(producto|descripci[oó]n|detalle|art[ií]culo)$/i],
  ['pu', /^(pu|p\.\s*u\.?|p\.\s*unit\.?|precio( unit\.?| unitario)?)$/i], ['bonif', /^(bonif\.?|desc\.?|dto\.?)$/i],
  ['imp', /^(impuesto|iva)$/i], ['sub', /^(subtotal|importe|total)$/i],
];

function leerPagina(its) {
  const heads = [];
  for (const [k, re] of COLS) { const h = its.find(t => re.test(t.s)); if (h) heads.push({ k, x: h.x, y: h.y }); }
  const hPU = heads.find(h => h.k === 'pu'), hSub = heads.find(h => h.k === 'sub');
  if (!hPU || !hSub) return [];
  const yHead = hSub.y;
  const colDe = (t) => { let m = null, d = Infinity; for (const h of heads) { const dd = Math.abs(t.x - h.x); if (dd < d) { d = dd; m = h.k; } } return m; };
  const pie = (t) => /p[aá]gina|^sub ?total|^total|observaci/i.test(t.s);
  const cuerpo = its.filter(t => t.y < yHead - 2).map(t => ({ ...t, c: colDe(t) }));
  const esNum = (t) => /^\$?\s*-?[\d.,]+$/.test(t.s) && Number.isFinite(num(t.s));
  const mismaFila = (t) => cuerpo.filter(u => Math.abs(u.y - t.y) < 2.5);
  const anclas = cuerpo.filter(t => t.c === 'sub' && esNum(t) && !mismaFila(t).some(pie)
    && mismaFila(t).some(u => u.c === 'pu' && esNum(u)))
    .sort((a, b) => b.y - a.y);
  // Corte de la tabla: lo primero que es pie de página (Página 1 de 2, Subtotal…)
  const yPie = Math.max(-Infinity, ...cuerpo.filter(pie).map(t => t.y).filter(y => anclas.length && y < anclas[anclas.length - 1].y));
  const filas = [];
  anclas.forEach((a, i) => {
    const sig = anclas[i + 1];
    const piso = sig ? sig.y + 2 : Math.max(yPie + 2, a.y - 40);
    const blq = cuerpo.filter(t => t.y <= a.y + 2.5 && t.y > piso && !pie(t));
    const desc = blq.filter(t => t.c === 'cant' || t.c === 'prod').sort((p, q) => (q.y - p.y) || (p.x - q.x)).map(t => t.s).join(' ').replace(/\s+/g, ' ').trim();
    const codT = blq.find(t => t.c === 'cod' && /^[A-Za-z0-9-]{1,20}$/.test(t.s));
    const puT = blq.find(t => t.c === 'pu' && Math.abs(t.y - a.y) < 2.5 && esNum(t));
    const pu = num(puT && puT.s), sub = num(a.s);
    let cant = NaN, nombre = desc;
    const m = desc.match(/^(\d+(?:[.,]\d+)?)\s*(?:u|un|uds?|unid(?:ades)?)?\.?\s+(.*)$/i);
    if (m) { cant = num(m[1]); nombre = m[2]; }
    if (!(cant > 0) && pu > 0) cant = Math.round(sub / pu);
    filas.push({ codigo: codT ? codT.s : '', cantidad: cant, nombre: nombre.trim(), costo: pu, subtotal: sub });
  });
  return filas;
}

function leerFactura(paginas) {
  const items = []; let numero = '', fecha = '', total = null;
  for (const its of paginas) {
    if (!numero) { const n = its.find(t => /N[º°o]\.?\s*:?\s*\d{1,5}-\d{3,10}/i.test(t.s)); if (n) numero = n.s.match(/\d{1,5}-\d{3,10}/)[0]; }
    if (!fecha) {
      const f = its.find(t => /^fecha:?$/i.test(t.s));
      const d = f ? its.filter(t => Math.abs(t.y - f.y) < 3 && t.x > f.x).sort((a, b) => a.x - b.x).find(t => /\d{1,2}\/\d{1,2}\/\d{2,4}/.test(t.s))
        : its.find(t => /fecha:?\s*\d{1,2}\/\d{1,2}\/\d{2,4}/i.test(t.s));
      if (d) fecha = d.s.match(/\d{1,2}\/\d{1,2}\/\d{2,4}/)[0];
    }
    for (const t of its) {
      if (!/^total\b/i.test(t.s)) continue;
      const fila = [t, ...its.filter(u => Math.abs(u.y - t.y) < 2.5 && u.x > t.x).sort((a, b) => a.x - b.x)].map(u => u.s).join(' ');
      const m = fila.match(/(\d[\d.]*,\d{2}|\d[\d.,]*)\s*$/);
      if (m && Number.isFinite(num(m[1]))) total = num(m[1]);
    }
    items.push(...leerPagina(its));
  }
  const conCVT = items.filter(i => /\bcvt\b/i.test(i.nombre)).length;
  return { numero, fecha, total, proveedor: items.length && conCVT >= items.length / 2 ? 'CVT' : '', items };
}

// ── Nombre prolijo para el producto ("MODULO CVT SAM A04S ORIGINAL" → "Módulo Samsung A04s Original") ──
const MARCAS_CEL = [
  [/^(sam|samsung|galaxy)$/i, 'Samsung', 'Samsung'], [/^(moto|motorola)$/i, 'Moto', 'Motorola'], [/^iphone$/i, 'iPhone', 'iPhone'],
  [/^redmi$/i, 'Redmi', 'Xiaomi'], [/^(xiaomi|xiomi|mi)$/i, 'Xiaomi', 'Xiaomi'], [/^poco$/i, 'Poco', 'Xiaomi'], [/^infinix$/i, 'Infinix', 'Infinix'],
  [/^tecno$/i, 'Tecno', 'Tecno'], [/^realme$/i, 'Realme', 'Realme'], [/^blade$/i, 'ZTE Blade', 'ZTE'], [/^zte$/i, 'ZTE', 'ZTE'],
  [/^(hn|honor)$/i, 'Honor', 'Honor'], [/^tcl$/i, 'TCL', 'TCL'], [/^huawei$/i, 'Huawei', 'Huawei'], [/^nokia$/i, 'Nokia', 'Nokia'],
  [/^lg$/i, 'LG', 'LG'], [/^(oppo)$/i, 'Oppo', 'Oppo'], [/^(vivo)$/i, 'Vivo', 'Vivo'], [/^alcatel$/i, 'Alcatel', 'Alcatel'], [/^(ipad)$/i, 'iPad', 'iPad'],
];
const TIPOS = [[/^m[oó]dulo$/i, 'Módulo'], [/^bater[ií]a$/i, 'Batería'], [/^tapa$/i, 'Tapa'], [/^pantalla$/i, 'Pantalla'], [/^display$/i, 'Display'], [/^flex$/i, 'Flex'], [/^pin$/i, 'Pin'], [/^placa$/i, 'Placa'], [/^vidrio$/i, 'Vidrio'], [/^visor$/i, 'Visor'], [/^touch$/i, 'Touch']];
const MAYUS = new Set(['OLED', 'FHD', 'FHD+', 'HD', 'HD+', 'IC', 'LCD', 'TFT', 'NFC', 'USB', 'AMOLED', 'II', 'III', 'SE', 'XR', 'XS', 'X', 'GT', 'TV']);
const PALABRAS = { estandar: 'Estándar', tamano: 'Tamaño', 'tamaño': 'Tamaño', bateria: 'Batería', modulo: 'Módulo', camara: 'Cámara' };
const CHICAS = new Set(['con', 'de', 'y', 'sin', 'para', 'el', 'la', 'en']);

function palabra(w, marca) {
  if (!w) return w;
  const pre = w.match(/^[(\[]*/)[0], post = w.match(/[)\],.;:]*$/)[0];
  let core = w.slice(pre.length, w.length - post.length || undefined);
  if (!core) return w;
  const low = core.toLowerCase(), up = core.toUpperCase();
  let out;
  if (MAYUS.has(up)) out = up;
  else if (/^\d+hz$/i.test(core)) out = core.replace(/hz$/i, 'Hz');
  else if (/^\d+g$/i.test(core)) out = up;                                // 4g → 4G
  else if (/\d/.test(core)) {                                               // modelo: A33, G24, E22i, A04s, 10i
    out = up;
    if (/\dI$/.test(out)) out = out.slice(0, -1) + 'i';
    else if (/\dS$/.test(out) && marca === 'Samsung') out = out.slice(0, -1) + 's';
  } else if (PALABRAS[low]) out = PALABRAS[low];
  else if (CHICAS.has(low)) out = low;
  else out = low.charAt(0).toUpperCase() + low.slice(1);
  return pre + out + post;
}

function nombreRepuesto(raw) {
  let s = String(raw || '').replace(/\s+/g, ' ').trim();
  s = s.replace(/\s*-\s*/g, ' - ').replace(/\s*\/\s*/g, ' / ').replace(/\s+/g, ' ');
  let toks = s.split(' ').filter(t => !/^cvt$/i.test(t));
  let tipo = '';
  const it = TIPOS.find(([re]) => re.test(toks[0] || ''));
  if (it) { tipo = it[1]; toks = toks.slice(1); }
  let marca = '', marcaNom = '';
  for (let i = 0; i < Math.min(2, toks.length); i++) {
    const mm = MARCAS_CEL.find(([re]) => re.test(toks[i]));
    if (mm) {
      // "Xiaomi Redmi 14C": la marca es Xiaomi y el nombre queda "Redmi 14C"
      if (mm[2] === 'Xiaomi' && /^(xiaomi|xiomi|mi)$/i.test(toks[i]) && /^(redmi|poco)$/i.test(toks[i + 1] || '')) { toks.splice(i, 1); i--; continue; }
      marca = mm[2]; marcaNom = mm[1]; toks.splice(i, 1); break;
    }
  }
  const cuerpo = toks.map((w, k) => { const p = palabra(w, marca); return k === 0 && CHICAS.has(p) ? p.charAt(0).toUpperCase() + p.slice(1) : p; }).join(' ');
  const nombre = [tipo, marcaNom, cuerpo].filter(Boolean).join(' ').replace(/\s+/g, ' ').trim();
  return { nombre, marca };
}

// Parecido entre dos nombres (0 a 1), para sugerir un producto ya cargado sin código
const VACIAS = new Set(['modulo', 'cvt', 'con', 'de', 'y', 'el', 'la', 'para', '-', '/']);
const fichas = (s) => new Set(String(s || '').toLowerCase().normalize('NFD').replace(/[̀-ͯ]/g, '').split(/[^a-z0-9+]+/).filter(t => t && !VACIAS.has(t)));
const jac = (A, B) => { if (!A.size && !B.size) return 1; let n = 0; for (const t of A) if (B.has(t)) n++; return n / (A.size + B.size - n); };
function parecido(a, b) {
  const A = fichas(a), B = fichas(b); if (!A.size || !B.size) return 0;
  // Los modelos (A54, G85, 14C…) tienen que ser los mismos: "A54 Incell" no es "A32 Incell"
  const mod = (S) => new Set([...S].filter(t => /\d/.test(t)));
  if (jac(mod(A), mod(B)) < 0.8) return 0;
  return jac(A, B);
}

module.exports = { textoPdf, leerFactura, nombreRepuesto, parecido, num };
