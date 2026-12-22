// Lee la config editable (ej: descuento_recuperacion) desde Supabase.
// También atiende el ranking del juego (goce.cl/juego) con ?juego=ranking (GET) y ?juego=guardar (POST),
// porque Vercel Hobby no permite más funciones en /api.
const SB = process.env.SUPABASE_URL || "";
const KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";

// ===================== RANKING DEL JUEGO =====================
// Se guarda PRIVADO en Supabase (config, clave admin_juego_AAAA-MM): los correos nunca salen por acá,
// el ranking público muestra solo nombre, puntaje y nivel. Se reinicia cada mes (premio a fin de mes).
// Cada fila: { n: nombre, e: correo, p: puntaje, nv: nivel, g: gozador, s: segundos jugados, f: fecha ISO }
function mesChile() {
  try { return new Intl.DateTimeFormat("en-CA", { timeZone: "America/Santiago", year: "numeric", month: "2-digit" }).format(new Date()).slice(0, 7); }
  catch (e) { return new Date().toISOString().slice(0, 7); }
}
async function leerRanking(mes) {
  const r = await fetch(SB + "/rest/v1/config?clave=eq." + encodeURIComponent("admin_juego_" + mes) + "&select=valor", {
    headers: { apikey: KEY, Authorization: "Bearer " + KEY }, signal: AbortSignal.timeout(6000)
  });
  const rows = await r.json();
  if (Array.isArray(rows) && rows[0] && rows[0].valor) { try { const a = JSON.parse(rows[0].valor); return Array.isArray(a) ? a : []; } catch (e) {} }
  return [];
}
async function guardarRanking(mes, lista) {
  const r = await fetch(SB + "/rest/v1/config?on_conflict=clave", {
    method: "POST",
    headers: { apikey: KEY, Authorization: "Bearer " + KEY, "Content-Type": "application/json", Prefer: "resolution=merge-duplicates" },
    body: JSON.stringify([{ clave: "admin_juego_" + mes, valor: JSON.stringify(lista) }]),
    signal: AbortSignal.timeout(6000)
  });
  return r.status < 300;
}
function ordenar(lista) { return lista.sort((a, b) => (b.p - a.p) || String(a.f).localeCompare(String(b.f))); }
function publico(lista) { return lista.slice(0, 10).map(x => ({ nombre: x.n, puntaje: x.p, nivel: x.nv, gozador: x.g })); }

async function juego(req, res) {
  res.setHeader("Cache-Control", "no-store");
  if (!SB || !KEY) { res.status(200).json({ ok: false, error: "server" }); return; }
  const mes = mesChile();
  if (req.query.juego === "ranking") {
    const lista = ordenar(await leerRanking(mes));
    res.status(200).json({ ok: true, mes, top: publico(lista) });
    return;
  }
  if (req.query.juego === "guardar") {
    if (req.method !== "POST") { res.status(405).json({ ok: false }); return; }
    const d = (typeof req.body === "string") ? JSON.parse(req.body || "{}") : (req.body || {});
    const nombre = String(d.nombre || "").replace(/[<>\u0000-\u001f]/g, "").replace(/\s+/g, " ").trim().slice(0, 24);
    const email = String(d.email || "").trim().toLowerCase().slice(0, 120);
    const p = Math.floor(Number(d.puntaje) || 0), nv = Math.floor(Number(d.nivel) || 0), s = Math.floor(Number(d.seg) || 0);
    if (nombre.length < 2) { res.status(200).json({ ok: false, error: "nombre" }); return; }
    if (!/^[^\s@]+@[^\s@]+\.[a-z]{2,}$/.test(email)) { res.status(200).json({ ok: false, error: "email" }); return; }
    // Revisión básica de que el puntaje sea posible (no detiene a alguien muy decidido a hacer trampa).
    if (p <= 0 || nv < 1 || nv > 300 || s < 5 || p > nv * 10000 || p > s * 800) { res.status(200).json({ ok: false, error: "puntaje" }); return; }
    const g = d.gozador === "extrahot" ? "extrahot" : "original";
    const lista = await leerRanking(mes);
    const prev = lista.find(x => x.e === email);
    if (prev) {
      prev.n = nombre;                            // usa el nombre más reciente
      if (p > prev.p) { prev.p = p; prev.nv = nv; prev.g = g; prev.s = s; prev.f = new Date().toISOString(); }
    } else {
      lista.push({ n: nombre, e: email, p: p, nv: nv, g: g, s: s, f: new Date().toISOString() });
    }
    ordenar(lista);
    const recortada = lista.slice(0, 500);
    const ok = await guardarRanking(mes, recortada);
    const puesto = recortada.findIndex(x => x.e === email) + 1;
    res.status(200).json({ ok: ok, mes, puesto: puesto, mejor: (prev && prev.p > p) ? prev.p : p, top: publico(recortada) });
    return;
  }
  res.status(400).json({ ok: false });
}

module.exports = async (req, res) => {
  if (req.query && req.query.juego) {
    try { await juego(req, res); } catch (e) { res.setHeader("Cache-Control", "no-store"); res.status(200).json({ ok: false, error: "server" }); }
    return;
  }
  try {
    const r = await fetch(SB + "/rest/v1/config?select=clave,valor", {
      headers: { apikey: KEY, Authorization: "Bearer " + KEY },
      signal: AbortSignal.timeout(6000)
    });
    const rows = await r.json();
    if (!Array.isArray(rows)) { res.setHeader("Cache-Control", "no-store"); res.status(200).json({ ok: false }); return; }
    const config = {};
    // Nunca exponer públicamente claves privadas del panel (admin_*): son datos internos (ej. gastos).
    // Tampoco credenciales (ej. ml_token de Mercado Libre): cualquier clave con token/secret/password/key queda fuera.
    rows.forEach(x => { const c = String(x.clave || ""); if (!/^admin_/.test(c) && !/(token|secret|password|key)/i.test(c)) config[c] = x.valor; });
    res.setHeader("Cache-Control", "public, s-maxage=30, stale-while-revalidate=90, max-age=0");
    res.status(200).json({ ok: true, config });
  } catch (err) {
    res.setHeader("Cache-Control", "no-store");
    res.status(200).json({ ok: false });
  }
};
