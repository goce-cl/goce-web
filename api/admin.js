// Backend ÚNICO del panel /admin (una sola función para no pasar el límite de Vercel).
// Acciones por querystring ?action=...:
//   login  (POST {password})  -> verifica la clave y entrega un token firmado con vencimiento
//   check  (GET, Bearer token) -> dice si el token sigue válido
//   (Fase 2+) movimientos, etc. -> requieren token válido
//
// Seguridad:
// - La clave (ADMIN_PASSWORD) y el secreto de firma (ADMIN_SECRET) viven en variables de
//   entorno de Vercel, NUNCA en el código (el repo es público).
// - Fail-closed: si falta alguna variable, se rechaza todo.
// - Comparación de clave a prueba de ataques de tiempo (timingSafeEqual sobre hashes).
// - El token es HMAC(expiración, ADMIN_SECRET): no se puede falsificar sin el secreto.

const crypto = require("crypto");
const SECRET = process.env.ADMIN_SECRET || "";
const PASSWORD = process.env.ADMIN_PASSWORD || "";
const TTL_MS = 7 * 24 * 60 * 60 * 1000; // el token dura 7 días
const GOCE_ID = "3676522769"; // id de la cuenta MP de GOCE (collector en las ventas)
// Clave PÚBLICA VAPID para Web Push (no es secreta; la privada va en env VAPID_PRIVATE_KEY).
const VAPID_PUBLIC = "BD2-KaBwkekI841YAwKEHKq3hiwuHAITb0s78Th3P1mj6LkeXUBMZl9GCXR1gQVVV5kXijeUqrbMzjRhuU1rPpo";

function sha(s) { return crypto.createHash("sha256").update(String(s)).digest(); }

function passwordOK(input) {
  if (!PASSWORD || !SECRET) return false; // fail-closed: sin config, nadie entra
  try { return crypto.timingSafeEqual(sha(input || ""), sha(PASSWORD)); }
  catch (e) { return false; }
}

function sign(payload) { return crypto.createHmac("sha256", SECRET).update(payload).digest("hex"); }

function issueToken() {
  const exp = String(Date.now() + TTL_MS);
  return exp + "." + sign(exp);
}

function verifyToken(token) {
  if (!SECRET || !token) return false;
  const s = String(token);
  const i = s.indexOf(".");
  if (i < 0) return false;
  const payload = s.slice(0, i), sig = s.slice(i + 1), expect = sign(payload);
  if (sig.length !== expect.length) return false;
  try { if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expect))) return false; }
  catch (e) { return false; }
  const exp = parseInt(payload, 10);
  return !!exp && Date.now() < exp;
}

function bearer(req) {
  const h = (req.headers && (req.headers.authorization || req.headers.Authorization)) || "";
  if (/^Bearer /i.test(h)) return h.slice(7);
  return (req.query && req.query.t) || "";
}

function num(x) { const n = parseFloat(String(x == null ? "" : x).replace(",", ".")); return isNaN(n) ? 0 : n; }

// Parsea el CSV del Reporte de Liberaciones de Mercado Pago (libro completo: ventas, comisiones,
// reembolsos, contracargos, retiros/payout, saldo). Detecta el separador (CL usa ';') y mapea por
// encabezado (robusto al orden y a columnas ausentes).
function parseReleaseCSV(text) {
  const lines = String(text || "").split(/\r?\n/).filter(l => l.trim().length);
  if (lines.length < 2) return [];
  const sep = (lines[0].split(";").length > lines[0].split(",").length) ? ";" : ",";
  const head = lines[0].split(sep).map(h => h.trim().toUpperCase());
  const ix = {}; head.forEach((h, i) => { ix[h] = i; });
  const g = (c, k) => (ix[k] != null ? (c[ix[k]] || "") : "");
  const out = [];
  for (let k = 1; k < lines.length; k++) {
    const c = lines[k].split(sep);
    out.push({
      fecha: (g(c, "DATE") || "").trim(),
      source: (g(c, "SOURCE_ID") || "").trim(),
      desc: (g(c, "DESCRIPTION") || "").trim(),           // payment | payout | reserve_for_payout | refund | dispute...
      credito: num(g(c, "NET_CREDIT_AMOUNT")),            // entra a la cuenta
      debito: num(g(c, "NET_DEBIT_AMOUNT")),              // sale de la cuenta
      bruto: num(g(c, "GROSS_AMOUNT")),
      comision: num(g(c, "MP_FEE_AMOUNT")),
      impuesto: num(g(c, "TAXES_AMOUNT")),
      metodo: (g(c, "PAYMENT_METHOD") || "").trim(),
      unidad: (g(c, "BUSINESS_UNIT") || "").trim(),
      subunidad: (g(c, "SUB_UNIT") || "").trim(),         // "Checkout Pro", etc. (pista de canal)
      balance: num(g(c, "BALANCE_AMOUNT")),
      compra: (g(c, "PURCHASE_ID") || "").trim()
    });
  }
  return out;
}

// Helpers de config privada en Supabase (tabla config: {clave, valor}). Devuelven/guardan el string crudo.
async function sbGet(clave) {
  const SB = process.env.SUPABASE_URL || "", KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
  if (!SB || !KEY) return null;
  const r = await fetch(SB + "/rest/v1/config?clave=eq." + encodeURIComponent(clave) + "&select=valor",
    { headers: { apikey: KEY, Authorization: "Bearer " + KEY }, signal: AbortSignal.timeout(8000) });
  const rows = await r.json();
  if (Array.isArray(rows) && rows[0] && rows[0].valor != null) return rows[0].valor;
  return null;
}
async function sbSet(clave, valor) {
  const SB = process.env.SUPABASE_URL || "", KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
  if (!SB || !KEY) return false;
  const r = await fetch(SB + "/rest/v1/config?on_conflict=clave", {
    method: "POST",
    headers: { apikey: KEY, Authorization: "Bearer " + KEY, "Content-Type": "application/json", Prefer: "resolution=merge-duplicates" },
    body: JSON.stringify([{ clave: clave, valor: String(valor) }]),
    signal: AbortSignal.timeout(8000)
  });
  return r.status < 300;
}

// Devuelve un token de ML válido {access_token, refresh_token, user_id, ...} (refresca si venció).
// null si la cuenta no está conectada o falta la credencial. Los secretos viven en Vercel.
async function mlToken() {
  let tok = null;
  try { const raw = await sbGet("ml_token"); if (raw) tok = JSON.parse(raw); } catch (e) {}
  if (!tok || !tok.refresh_token) return null;
  if (tok.access_token && tok.expires_at && Date.now() < tok.expires_at - 60000) return tok; // aún válido
  const ID = process.env.ML_CLIENT_ID || "", SEC = process.env.ML_CLIENT_SECRET || "";
  if (!ID || !SEC) return null;
  try {
    const r = await fetch("https://api.mercadolibre.com/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json" },
      body: new URLSearchParams({ grant_type: "refresh_token", client_id: ID, client_secret: SEC, refresh_token: tok.refresh_token }).toString(),
      signal: AbortSignal.timeout(12000)
    });
    const j = await r.json();
    if (!j || !j.access_token) return null;
    const store = { access_token: j.access_token, refresh_token: j.refresh_token || tok.refresh_token, user_id: j.user_id || tok.user_id, expires_at: Date.now() + ((j.expires_in || 21600) * 1000), nickname: tok.nickname || "" };
    await sbSet("ml_token", JSON.stringify(store));
    return store;
  } catch (e) { return null; }
}

module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  const action = (req.query && req.query.action) || "";
  let body = {};
  try { body = (typeof req.body === "string") ? JSON.parse(req.body || "{}") : (req.body || {}); } catch (e) {}

  // --- login ---
  if (action === "login") {
    if (req.method !== "POST") { res.status(405).json({ ok: false }); return; }
    await new Promise(r => setTimeout(r, 400)); // frena fuerza bruta
    if (!passwordOK(body.password || "")) { res.status(401).json({ ok: false, error: "clave" }); return; }
    res.status(200).json({ ok: true, token: issueToken() });
    return;
  }

  // --- check (¿el token sigue válido?) — si lo es, entrega uno fresco (renovación deslizante:
  //     mientras entres al menos una vez cada 7 días, no vuelves a poner la clave) ---
  if (action === "check") {
    const ok = verifyToken(bearer(req));
    res.status(ok ? 200 : 401).json(ok ? { ok: true, token: issueToken() } : { ok: false });
    return;
  }

  // --- notify: "vigilante" que revisa MP, detecta movimientos nuevos y manda push.
  //     Autenticado por CLAVE SECRETA en ?key= (lo dispara un cron externo cada ~5 min),
  //     NO por token de usuario. Estado en Supabase (admin_push_state) para no repetir avisos. ---
  if (action === "notify") {
    const KEYQ = (req.headers && req.headers["x-notify-key"]) || (req.query && req.query.key) || "";
    const NK = process.env.NOTIFY_KEY || "";
    if (!NK || String(KEYQ) !== NK) { res.status(401).json({ ok: false, error: "no-auth" }); return; }
    const MP = process.env.MP_ACCESS_TOKEN || "";
    const VPRIV = process.env.VAPID_PRIVATE_KEY || "";
    if (!MP || !VPRIV) { res.status(200).json({ ok: false, error: "sin-config" }); return; }
    try {
      // 1) traer pagos recientes (ventana amplia de 2 días para no perder nada si el cron se atrasa)
      const begin = new Date(Date.now() - 2 * 86400000), end = new Date();
      const url = "https://api.mercadopago.com/v1/payments/search"
        + "?sort=date_created&criteria=desc&range=date_created"
        + "&begin_date=" + encodeURIComponent(begin.toISOString())
        + "&end_date=" + encodeURIComponent(end.toISOString())
        + "&limit=100&offset=0";
      const r = await fetch(url, { headers: { Authorization: "Bearer " + MP }, signal: AbortSignal.timeout(12000) });
      const j = await r.json();
      const results = (j && Array.isArray(j.results)) ? j.results : [];
      // 2) estado: ids ya avisados
      let state = {};
      try { const raw = await sbGet("admin_push_state"); if (raw) state = JSON.parse(raw) || {}; } catch (e) {}
      const seenSet = {}; (Array.isArray(state.ids) ? state.ids : []).forEach(id => { seenSet[id] = 1; });
      const firstRun = !state.init;
      const allIds = [], nuevos = [];
      results.forEach(p => {
        const id = String(p.id);
        allIds.push(id);
        if (seenSet[id]) return;
        if (String(p.status) !== "approved") return;        // solo movimientos confirmados
        const desc = p.description || (p.additional_info && p.additional_info.items && p.additional_info.items[0] && p.additional_info.items[0].title) || "Movimiento";
        const op = p.operation_type || "";
        const col = String(p.collector_id || "") === GOCE_ID;
        let tipo;
        if (op === "account_fund") tipo = "deposito";
        else if (/^marketplace_shipment/i.test(desc)) tipo = "envio";
        else if (col) tipo = "venta";
        else tipo = "gasto";
        if (tipo === "envio") return;                        // despacho interno, no se avisa
        const td = p.transaction_details || {};
        const bruto = Math.round(Number(p.transaction_amount) || 0);
        const neto = (td.net_received_amount != null) ? Math.round(Number(td.net_received_amount)) : bruto;
        let canal = "";
        if (tipo === "venta") canal = /^goce/i.test(desc.trim()) ? "Web" : (/goce/i.test(desc) ? "Mercado Libre" : "");
        nuevos.push({ id, tipo, desc: String(desc).slice(0, 80), bruto, neto, canal });
      });
      // 3) primera corrida: NO avisar todo el histórico, solo fijar el punto de partida
      if (firstRun) {
        await sbSet("admin_push_state", JSON.stringify({ init: 1, ids: allIds.slice(0, 300) }));
        res.status(200).json({ ok: true, baseline: true, vistos: allIds.length });
        return;
      }
      // 4) enviar push por cada movimiento nuevo
      let enviados = 0;
      if (nuevos.length) {
        let subsObj = {};
        try { const raw = await sbGet("admin_push_subs"); if (raw) subsObj = JSON.parse(raw) || {}; } catch (e) {}
        const keys = Object.keys(subsObj), subs = keys.map(k => subsObj[k]).filter(Boolean);
        if (subs.length) {
          const webpush = require("web-push");
          webpush.setVapidDetails("mailto:goce.salsas@gmail.com", VAPID_PUBLIC, VPRIV);
          const clp = n => "$" + Math.round(n).toLocaleString("es-CL");
          const muertos = {};
          for (const n of nuevos) {
            let title, bodytxt;
            if (n.tipo === "venta") { title = "🍯 Nueva venta" + (n.canal ? " · " + n.canal : ""); bodytxt = n.desc + " · " + clp(n.neto); }
            else if (n.tipo === "deposito") { title = "💰 Depósito recibido"; bodytxt = clp(n.bruto); }
            else { title = "🧾 Gasto / pago"; bodytxt = n.desc + " · " + clp(n.bruto); }
            const payload = JSON.stringify({ title, body: bodytxt });
            for (const s of subs) {
              try { await webpush.sendNotification(s, payload); enviados++; }
              catch (err) { if (err && (err.statusCode === 410 || err.statusCode === 404)) muertos[s.endpoint] = 1; }
            }
          }
          if (Object.keys(muertos).length) {   // limpiar suscripciones vencidas
            const limpio = {};
            keys.forEach(k => { const ep = (subsObj[k] && subsObj[k].endpoint) || k; if (!muertos[ep]) limpio[k] = subsObj[k]; });
            await sbSet("admin_push_subs", JSON.stringify(limpio));
          }
        }
      }
      // 5) marcar como vistos los movimientos actuales
      await sbSet("admin_push_state", JSON.stringify({ init: 1, ids: allIds.slice(0, 300) }));

      // 6) ALERTA DE ATRASADOS: pedidos pagados por despacho, +24h sin enviar (y <10 días, para no avisar histórico).
      let atrasoPush = 0;
      try {
        const SB2 = process.env.SUPABASE_URL || "", KEY2 = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
        if (SB2 && KEY2) {
          const pr = await fetch(SB2 + "/rest/v1/pedidos?select=order_id,nombre,comuna,envio,paid_at,estado&estado=eq.pagado&envio=eq.despacho&order=paid_at.desc.nullslast&limit=2000",
            { headers: { apikey: KEY2, Authorization: "Bearer " + KEY2 }, signal: AbortSignal.timeout(10000) });
          const peds = await pr.json();
          let fulfill = {}; try { const raw = await sbGet("admin_fulfill"); if (raw) fulfill = JSON.parse(raw) || {}; } catch (e) {}
          let aState = { init: 0, ids: [] }; try { const raw = await sbGet("admin_push_atraso"); if (raw) aState = JSON.parse(raw) || aState; } catch (e) {}
          const aSeen = {}; (aState.ids || []).forEach(id => { aSeen[id] = 1; });
          const aFirst = !aState.init;
          const now = Date.now(); const atrasados = [], aAll = [];
          (Array.isArray(peds) ? peds : []).forEach(p => {
            const f = fulfill[p.order_id] || {};
            if (f.env || f.ent) return;                       // ya enviado/entregado
            const t = p.paid_at ? new Date(p.paid_at).getTime() : 0; if (!t) return;
            const dias = (now - t) / 86400000, horas = (now - t) / 3600000;
            if (dias > 10 || horas <= 24) return;             // histórico o aún dentro de 24h
            aAll.push(p.order_id);
            if (!aSeen[p.order_id]) atrasados.push(p);
          });
          if (aFirst) {
            await sbSet("admin_push_atraso", JSON.stringify({ init: 1, ids: aAll.slice(0, 500) }));
          } else if (atrasados.length) {
            let subsObj = {}; try { const raw = await sbGet("admin_push_subs"); if (raw) subsObj = JSON.parse(raw) || {}; } catch (e) {}
            const subs = Object.keys(subsObj).map(k => subsObj[k]).filter(Boolean);
            if (subs.length) {
              const webpush = require("web-push");
              webpush.setVapidDetails("mailto:goce.salsas@gmail.com", VAPID_PUBLIC, VPRIV);
              const n = atrasados.length;
              const title = "🔴 Pedido" + (n > 1 ? "s" : "") + " atrasado" + (n > 1 ? "s" : "");
              const body = n === 1
                ? ((atrasados[0].nombre || "Un pedido") + (atrasados[0].comuna ? " · " + atrasados[0].comuna : "") + " · pagado hace +24h sin enviar")
                : (n + " pedidos pagados hace +24h siguen sin enviar");
              const payload = JSON.stringify({ title, body });
              for (const s of subs) { try { await webpush.sendNotification(s, payload); atrasoPush++; } catch (err) {} }
            }
            const nuevoIds = (aState.ids || []).concat(atrasados.map(p => p.order_id));
            await sbSet("admin_push_atraso", JSON.stringify({ init: 1, ids: nuevoIds.slice(-500) }));
          } else {
            await sbSet("admin_push_atraso", JSON.stringify({ init: 1, ids: aAll.slice(0, 500) }));
          }
        }
      } catch (e) {}

      // 7) RESUMEN MATINAL: a las 9:30 (hora Chile), 1 vez al día, cuántos pedidos pagados quedan por gestionar (despachos + retiros).
      let dailyPush = 0;
      try {
        const pt = new Intl.DateTimeFormat("en-CA", { timeZone: "America/Santiago", year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hour12: false }).formatToParts(new Date());
        const gp = t => (pt.find(x => x.type === t) || {}).value;
        const hoyCL = gp("year") + "-" + gp("month") + "-" + gp("day");
        const minutos = parseInt(gp("hour"), 10) * 60 + parseInt(gp("minute"), 10);
        if (minutos >= 570) {                   // 9:30 = 570 min
          let ds = {}; try { const raw = await sbGet("admin_push_daily"); if (raw) ds = JSON.parse(raw) || {}; } catch (e) {}
          if (ds.date !== hoyCL) {
            const SB3 = process.env.SUPABASE_URL || "", KEY3 = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
            if (SB3 && KEY3) {
              const pr = await fetch(SB3 + "/rest/v1/pedidos?select=order_id,envio,paid_at,estado&estado=eq.pagado&limit=3000",
                { headers: { apikey: KEY3, Authorization: "Bearer " + KEY3 }, signal: AbortSignal.timeout(10000) });
              const peds2 = await pr.json();
              let fulfill2 = {}; try { const raw = await sbGet("admin_fulfill"); if (raw) fulfill2 = JSON.parse(raw) || {}; } catch (e) {}
              const now2 = Date.now(); let total = 0, atr = 0;
              (Array.isArray(peds2) ? peds2 : []).forEach(p => {
                const f = fulfill2[p.order_id] || {};
                if (f.ent) return;                               // ya entregado/retirado
                if (p.envio === "despacho" && f.env) return;     // ya enviado (en camino): no es tarea de hoy
                total++;
                if (p.envio === "despacho") {
                  const t = p.paid_at ? new Date(p.paid_at).getTime() : 0;
                  if (t) { const horas = (now2 - t) / 3600000, dias = (now2 - t) / 86400000; if (horas > 24 && dias <= 10) atr++; }
                }
              });
              if (total > 0) {
                let subsObj = {}; try { const raw = await sbGet("admin_push_subs"); if (raw) subsObj = JSON.parse(raw) || {}; } catch (e) {}
                const subs = Object.keys(subsObj).map(k => subsObj[k]).filter(Boolean);
                if (subs.length) {
                  const webpush = require("web-push");
                  webpush.setVapidDetails("mailto:goce.salsas@gmail.com", VAPID_PUBLIC, VPRIV);
                  const body = atr > 0 ? (atr + " atrasado" + (atr > 1 ? "s" : "") + " · " + (total - atr) + " por preparar") : (total + " por preparar");
                  const payload = JSON.stringify({ title: "☀️ Envíos de hoy: " + total, body: body });
                  for (const s of subs) { try { await webpush.sendNotification(s, payload); dailyPush++; } catch (e) {} }
                }
              }
              await sbSet("admin_push_daily", JSON.stringify({ date: hoyCL }));
            }
          }
        }
      } catch (e) {}

      res.status(200).json({ ok: true, nuevos: nuevos.length, enviados, atrasoPush, dailyPush });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }

  // --- fulfill_delivered: lo llama el Apps Script de Gmail cuando llega un correo de Blue "entregado".
  //     Autenticado por SYNC_TOKEN (?token= o header x-sync-token). Cruza por nombre+comuna y marca entregado. ---
  if (action === "fulfill_delivered") {
    const TK = process.env.SYNC_TOKEN || "";
    const got = (body && body.token) || (req.query && req.query.token) || (req.headers && req.headers["x-sync-token"]) || "";
    if (!TK || String(got) !== TK) { res.status(401).json({ ok: false, error: "no-auth" }); return; }
    const SB = process.env.SUPABASE_URL || "", KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
    if (!SB || !KEY) { res.status(200).json({ ok: false, error: "sin-supabase" }); return; }
    function norm(s) { return String(s || "").toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/[^a-z0-9 ]/g, " ").replace(/\s+/g, " ").trim(); }
    const dest = norm(body.destinatario), comu = norm(body.comuna), fecha = String(body.fecha || "").slice(0, 25) || new Date().toISOString(), trk = String(body.tracking || "").slice(0, 40);
    if (!dest) { res.status(200).json({ ok: false, error: "sin-destinatario" }); return; }
    try {
      const r = await fetch(SB + "/rest/v1/pedidos?select=order_id,nombre,comuna,estado,envio,paid_at&envio=eq.despacho&order=paid_at.desc.nullslast&limit=5000",
        { headers: { apikey: KEY, Authorization: "Bearer " + KEY }, signal: AbortSignal.timeout(10000) });
      const rows = await r.json();
      let fulfill = {}; try { const raw = await sbGet("admin_fulfill"); if (raw) fulfill = JSON.parse(raw) || {}; } catch (e) {}
      const cand = (Array.isArray(rows) ? rows : []).filter(p => {
        const nm = norm(p.nombre); if (!nm) return false;
        const nameOk = nm === dest || nm.indexOf(dest) !== -1 || dest.indexOf(nm) !== -1;
        if (!nameOk) return false;
        if (comu) { const pc = norm(p.comuna); if (pc && pc !== comu && pc.indexOf(comu) === -1 && comu.indexOf(pc) === -1) return false; }
        return true;
      });
      // preferir el que aún no está entregado, más reciente
      cand.sort((a, b) => String(b.paid_at || "").localeCompare(String(a.paid_at || "")));
      let pick = cand.find(p => !(fulfill[p.order_id] && fulfill[p.order_id].ent)) || cand[0];
      if (!pick) { res.status(200).json({ ok: true, matched: null, candidatos: 0 }); return; }
      const e = fulfill[pick.order_id] || {}; e.ent = fecha; if (trk) e.trk = trk; if (!e.env) e.env = fecha; fulfill[pick.order_id] = e;
      await sbSet("admin_fulfill", JSON.stringify(fulfill));
      res.status(200).json({ ok: true, matched: pick.order_id, candidatos: cand.length });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }

  // --- de aquí en adelante, todo exige token válido ---
  if (!verifyToken(bearer(req))) { res.status(401).json({ ok: false, error: "no-auth" }); return; }

  // --- push_subscribe: guarda la suscripción del navegador para mandarle notificaciones ---
  if (action === "push_subscribe") {
    if (req.method !== "POST") { res.status(405).json({ ok: false }); return; }
    const sub = body.sub;
    if (!sub || !sub.endpoint) { res.status(400).json({ ok: false, error: "sin-sub" }); return; }
    try {
      let subs = {};
      try { const raw = await sbGet("admin_push_subs"); if (raw) subs = JSON.parse(raw) || {}; } catch (e) {}
      subs[sub.endpoint] = { endpoint: sub.endpoint, keys: sub.keys || {}, label: String(body.label || "").slice(0, 40), ts: Date.now() };
      const ks = Object.keys(subs); if (ks.length > 50) delete subs[ks[0]]; // tope defensivo
      const okk = await sbSet("admin_push_subs", JSON.stringify(subs));
      res.status(200).json({ ok: okk });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }

  // --- push_unsubscribe: quita una suscripción (al desactivar notificaciones) ---
  if (action === "push_unsubscribe") {
    if (req.method !== "POST") { res.status(405).json({ ok: false }); return; }
    const ep = body.endpoint || "";
    try {
      let subs = {};
      try { const raw = await sbGet("admin_push_subs"); if (raw) subs = JSON.parse(raw) || {}; } catch (e) {}
      if (ep && subs[ep]) delete subs[ep];
      const okk = await sbSet("admin_push_subs", JSON.stringify(subs));
      res.status(200).json({ ok: okk });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }

  // --- push_test: manda una notificación de prueba a todos los dispositivos registrados ---
  if (action === "push_test") {
    const VPRIV = process.env.VAPID_PRIVATE_KEY || "";
    if (!VPRIV) { res.status(200).json({ ok: false, error: "sin-vapid" }); return; }
    try {
      let subsObj = {};
      try { const raw = await sbGet("admin_push_subs"); if (raw) subsObj = JSON.parse(raw) || {}; } catch (e) {}
      const subs = Object.keys(subsObj).map(k => subsObj[k]).filter(Boolean);
      const webpush = require("web-push");
      webpush.setVapidDetails("mailto:goce.salsas@gmail.com", VAPID_PUBLIC, VPRIV);
      const payload = JSON.stringify({ title: "🔔 Notificaciones activas", body: "Te avisaré de cada movimiento nuevo de GOCE." });
      let enviados = 0;
      for (const s of subs) { try { await webpush.sendNotification(s, payload); enviados++; } catch (e) {} }
      res.status(200).json({ ok: true, subs: subs.length, enviados });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }

  // --- movimientos: trae los pagos (cobros) de Mercado Pago en vivo ---
  if (action === "movimientos") {
    const MP = process.env.MP_ACCESS_TOKEN || "";
    if (!MP) { res.status(500).json({ ok: false, error: "sin-token-mp" }); return; }
    const dias = Math.min(370, Math.max(1, parseInt((req.query && req.query.dias) || "30", 10) || 30));
    const end = new Date();
    const begin = new Date(Date.now() - dias * 86400000);
    const movimientos = [];
    let offset = 0, total = 0, guard = 0;
    try {
      do {
        const url = "https://api.mercadopago.com/v1/payments/search"
          + "?sort=date_created&criteria=desc&range=date_created"
          + "&begin_date=" + encodeURIComponent(begin.toISOString())
          + "&end_date=" + encodeURIComponent(end.toISOString())
          + "&limit=100&offset=" + offset;
        const r = await fetch(url, { headers: { Authorization: "Bearer " + MP }, signal: AbortSignal.timeout(12000) });
        const j = await r.json();
        if (!j || !Array.isArray(j.results)) break;
        total = (j.paging && j.paging.total) || 0;
        j.results.forEach(p => {
          const fee = Array.isArray(p.fee_details) ? p.fee_details.reduce((s, f) => s + (Number(f.amount) || 0), 0) : 0;
          const bruto = Math.round(Number(p.transaction_amount) || 0);
          const td = p.transaction_details || {};
          const netoReal = (td.net_received_amount != null) ? Math.round(Number(td.net_received_amount)) : null; // neto real (ya resta comisión ML + envío)
          const desc = p.description || (p.additional_info && p.additional_info.items && p.additional_info.items[0] && p.additional_info.items[0].title) || "Pago";
          const op = p.operation_type || "";
          const col = String(p.collector_id || "") === GOCE_ID;   // GOCE cobró = venta; si no, GOCE pagó = gasto
          // tipo: deposito (plata que entra por transferencia/CCA), venta (GOCE cobra), gasto (GOCE paga)
          let tipo;
          if (op === "account_fund") tipo = "deposito";
          else if (/^marketplace_shipment/i.test(desc)) tipo = "envio"; // despacho ML: plata de envío que pasa al courier, no es venta
          else if (col) tipo = "venta";
          else tipo = "gasto";
          // canal de la venta, a partir del formato de la descripción (tienda web usa prefijo "GOCE:")
          let canal = "";
          if (tipo === "venta") canal = /^goce/i.test(desc.trim()) ? "web" : (/goce/i.test(desc) ? "ml" : "otro");
          movimientos.push({
            id: String(p.id),
            fecha: p.date_approved || p.date_created,
            descripcion: desc,
            estado: p.status,
            bruto: bruto,
            comision: Math.round(fee),
            neto: bruto - Math.round(fee),
            metodo: p.payment_method_id || p.payment_type_id || "",
            operacion: op,
            referencia: p.external_reference || "",
            tipo: tipo,
            canal: canal,
            col: col ? 1 : 0,
            netoReal: netoReal,
            orderId: (p.order && p.order.id) ? String(p.order.id) : "",      // id de la orden de ML (para cruzar botellas reales)
            orderType: (p.order && p.order.type) ? String(p.order.type) : ""
          });
        });
        offset += 100; guard++;
      } while (offset < total && guard < 10);
      res.status(200).json({ ok: true, dias: dias, total: total, movimientos: movimientos });
    } catch (e) {
      res.status(200).json({ ok: false, error: String(e.message || e) });
    }
    return;
  }

  // --- cf_generate: pide a MP generar el Reporte de Liberaciones (asíncrono) ---
  //     MP topa cada reporte a 90 días, así que partimos el rango pedido en
  //     tramos de <=90 días y pedimos uno por tramo (cf_fetch los une después). ---
  if (action === "cf_generate") {
    if (req.method !== "POST") { res.status(405).json({ ok: false }); return; }
    const MP = process.env.MP_ACCESS_TOKEN || "";
    if (!MP) { res.status(500).json({ ok: false, error: "sin-token-mp" }); return; }
    const dias = Math.min(366, Math.max(1, parseInt(body.dias || "90", 10) || 90));
    const iso = d => d.toISOString().replace(/\.\d{3}Z$/, "Z"); // MP no acepta milisegundos
    const CHUNK = 90;
    // ventanas contiguas de <=90 días que cubren [ahora-dias, ahora]
    const ventanas = [];
    let endMs = Date.now(), restante = dias, guard = 0;
    while (restante > 0 && guard < 8) {
      const span = Math.min(CHUNK, restante);
      const beginMs = endMs - span * 86400000;
      ventanas.push({ begin: iso(new Date(beginMs)), end: iso(new Date(endMs)) });
      endMs = beginMs; restante -= span; guard++;
    }
    const resultados = [];
    for (const v of ventanas) {
      try {
        // MP lee las fechas desde el querystring (en el body da "Must specify begin_date")
        const url = "https://api.mercadopago.com/v1/account/release_report"
          + "?begin_date=" + encodeURIComponent(v.begin) + "&end_date=" + encodeURIComponent(v.end);
        const r = await fetch(url, {
          method: "POST",
          headers: { Authorization: "Bearer " + MP, "Content-Type": "application/json" },
          body: JSON.stringify({ begin_date: v.begin, end_date: v.end }),
          signal: AbortSignal.timeout(20000)
        });
        const txt = await r.text();
        resultados.push({ begin: v.begin, end: v.end, status: r.status, ok: r.status < 300, resp: txt.slice(0, 160) });
      } catch (e) { resultados.push({ begin: v.begin, end: v.end, ok: false, error: String(e.message || e) }); }
    }
    res.status(200).json({ ok: resultados.some(x => x.ok), dias: dias, ventanas: resultados.length, resultados: resultados });
    return;
  }

  // --- cf_list: diagnóstico, estructura cruda de la lista de reportes ---
  if (action === "cf_list") {
    const MP = process.env.MP_ACCESS_TOKEN || "";
    if (!MP) { res.status(500).json({ ok: false, error: "sin-token-mp" }); return; }
    try {
      const r = await fetch("https://api.mercadopago.com/v1/account/release_report/list", { headers: { Authorization: "Bearer " + MP }, signal: AbortSignal.timeout(15000) });
      const j = await r.json();
      res.status(200).json({ ok: true, status: r.status, reports: j });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }

  // --- cf_fetch: lista -> reporte(s) "processed" -> descarga CSV -> movimientos normalizados.
  //     Con dias>90 une varios reportes (tramos) y recorta al rango pedido. ---
  if (action === "cf_fetch") {
    const MP = process.env.MP_ACCESS_TOKEN || "";
    if (!MP) { res.status(500).json({ ok: false, error: "sin-token-mp" }); return; }
    const dias = Math.min(366, Math.max(1, parseInt((req.query && req.query.dias) || "90", 10) || 90));
    const multi = dias > 90;
    try {
      const lr = await fetch("https://api.mercadopago.com/v1/account/release_report/list", { headers: { Authorization: "Bearer " + MP }, signal: AbortSignal.timeout(15000) });
      const list = await lr.json();
      if (!Array.isArray(list) || !list.length) { res.status(200).json({ ok: true, pending: true, movimientos: [] }); return; }
      const READY = { enabled: 1, processed: 1, completed: 1 };
      const ready = list.filter(x => x && READY[x.status] && x.file_name);
      if (!ready.length) { res.status(200).json({ ok: true, pending: true, movimientos: [] }); return; }
      ready.sort((a, b) => new Date(b.date_created || b.generation_date || b.last_modified || 0) - new Date(a.date_created || a.generation_date || a.last_modified || 0));

      // en modo "desde el inicio" unimos los reportes más recientes (varios tramos);
      // si todavía no hay uno que llegue al inicio del rango, seguimos "pendientes".
      const objetivoDesde = Date.now() - dias * 86400000;
      if (multi) {
        const cubreInicio = ready.some(r => r.begin_date && new Date(r.begin_date).getTime() <= objetivoDesde + 3 * 86400000);
        if (!cubreInicio) { res.status(200).json({ ok: true, pending: true, movimientos: [] }); return; }
      }
      const elegidos = multi ? ready.slice(0, 6) : [ready[0]];

      // descargar y unir (dedup por fila: source + desc + fecha + montos + balance)
      let movimientos = [], vistos = {}, beginMin = null, endMax = null, primero = null;
      for (const rep of elegidos) {
        try {
          const dr = await fetch("https://api.mercadopago.com/v1/account/release_report/" + encodeURIComponent(rep.file_name), { headers: { Authorization: "Bearer " + MP }, signal: AbortSignal.timeout(25000) });
          const csv = await dr.text();
          if (req.query && req.query.raw && !primero) { res.status(200).json({ ok: true, muestra: csv.slice(0, 900) }); return; }
          parseReleaseCSV(csv).forEach(function (x) {
            const key = (x.source || "") + "|" + (x.desc || "") + "|" + (x.fecha || "") + "|" + x.credito + "|" + x.debito + "|" + x.balance;
            if (vistos[key]) return; vistos[key] = 1; movimientos.push(x);
          });
          if (rep.begin_date && (!beginMin || new Date(rep.begin_date) < new Date(beginMin))) beginMin = rep.begin_date;
          if (rep.end_date && (!endMax || new Date(rep.end_date) > new Date(endMax))) endMax = rep.end_date;
          if (!primero) primero = rep;
        } catch (e) { /* si un tramo falla, seguimos con los demás */ }
      }
      // recortar al rango pedido (quita filas más viejas de reportes que se solapan)
      if (multi) {
        movimientos = movimientos.filter(function (x) { const d = new Date(x.fecha).getTime(); return isNaN(d) ? true : d >= objetivoDesde; });
        beginMin = new Date(objetivoDesde).toISOString();
      }

      // Enriquecer las SALIDAS tipo "payment" con el detalle en vivo (/v1/payments/{source})
      // para separar GASTOS (GOCE paga, no es el collector) de VENTAS DEVUELTAS (GOCE cobró).
      const salidas = movimientos.filter(function (x) { return x.desc === "payment" && x.debito > 0 && x.source; }).slice(0, 200);
      await Promise.all(salidas.map(async function (x) {
        try {
          const r = await fetch("https://api.mercadopago.com/v1/payments/" + encodeURIComponent(x.source), { headers: { Authorization: "Bearer " + MP }, signal: AbortSignal.timeout(6000) });
          if (r.status !== 200) return;
          const p = await r.json();
          if (String(p.collector_id) === GOCE_ID) {
            x.tipo = "venta_devuelta";
          } else {
            x.tipo = "gasto_mp";
            x.gastoNombre = String(p.description || p.statement_descriptor || "Pago con Mercado Pago").replace(/\s+/g, " ").trim().slice(0, 60);
          }
        } catch (e) { /* si falla, el front lo trata como venta devuelta */ }
      }));
      res.status(200).json({ ok: true, pending: false, ventanas: elegidos.length, file: primero ? primero.file_name : null, begin: beginMin, end: endMax, creado: (primero && (primero.date_created || primero.generation_date)) || null, total: movimientos.length, movimientos: movimientos });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }

  // --- ranking del juego (goce.cl/juego): lista PRIVADA por mes en config admin_juego_AAAA-MM (con correos) ---
  if (action === "juego_get") {
    const mes = /^\d{4}-\d{2}$/.test(String(req.query.mes || "")) ? String(req.query.mes) : "";
    if (!mes) { res.status(200).json({ ok: false, error: "mes" }); return; }
    try {
      let lista = [];
      try { const raw = await sbGet("admin_juego_" + mes); if (raw) lista = JSON.parse(raw) || []; } catch (e) {}
      res.status(200).json({ ok: true, mes: mes, lista: Array.isArray(lista) ? lista : [] });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }
  if (action === "juego_borrar") {
    if (req.method !== "POST") { res.status(405).json({ ok: false }); return; }
    try {
      const body = (typeof req.body === "string") ? JSON.parse(req.body || "{}") : (req.body || {});
      const mes = /^\d{4}-\d{2}$/.test(String(body.mes || "")) ? String(body.mes) : "";
      const email = String(body.email || "").toLowerCase();
      if (!mes || !email) { res.status(200).json({ ok: false }); return; }
      let lista = [];
      try { const raw = await sbGet("admin_juego_" + mes); if (raw) lista = JSON.parse(raw) || []; } catch (e) {}
      lista = lista.filter(function (x) { return x.e !== email; });
      const okk = await sbSet("admin_juego_" + mes, JSON.stringify(lista));
      res.status(200).json({ ok: !!okk, lista: lista });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }

  // --- cupones de descuento: lista PRIVADA en Supabase (config, clave admin_cupones). La usa
  //     /api/checkout para validar. Los usos salen de los pedidos PAGADOS con "cupon CODIGO" en el detalle. ---
  if (action === "cupones_get") {
    const SB = process.env.SUPABASE_URL || "", KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
    if (!SB || !KEY) { res.status(200).json({ ok: true, cupones: [], usos: {} }); return; }
    try {
      let cupones = [];
      try { const raw = await sbGet("admin_cupones"); if (raw) cupones = JSON.parse(raw) || []; } catch (e) {}
      const usos = {};
      const r = await fetch(SB + "/rest/v1/pedidos?select=detalle,total,paid_at&estado=eq.pagado&detalle=ilike." + encodeURIComponent("*cupon *"), { headers: { apikey: KEY, Authorization: "Bearer " + KEY }, signal: AbortSignal.timeout(8000) });
      const rows = await r.json();
      if (Array.isArray(rows)) rows.forEach(function (x) {
        const m = /cupon ([A-Z0-9_-]+)/.exec(String(x.detalle || ""));
        if (!m) return;
        const u = usos[m[1]] || (usos[m[1]] = { n: 0, total: 0, ultimo: "" });
        u.n++; u.total += Number(x.total) || 0;
        if (x.paid_at && String(x.paid_at) > u.ultimo) u.ultimo = String(x.paid_at);
      });
      res.status(200).json({ ok: true, cupones: Array.isArray(cupones) ? cupones : [], usos: usos });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }
  if (action === "cupones_save") {
    if (req.method !== "POST") { res.status(405).json({ ok: false }); return; }
    try {
      const body = (typeof req.body === "string") ? JSON.parse(req.body || "{}") : (req.body || {});
      const vistos = {};
      const limpio = (Array.isArray(body.cupones) ? body.cupones : []).map(function (c) {
        const codigo = String(c.codigo || "").trim().toUpperCase().replace(/[^A-Z0-9_-]/g, "").slice(0, 30);
        const tipo = c.tipo === "monto" ? "monto" : "pct";
        let valor = Math.round(Number(c.valor) || 0);
        if (tipo === "pct") valor = Math.min(90, Math.max(0, valor)); else valor = Math.max(0, Math.min(200000, valor));
        const vence = /^\d{4}-\d{2}-\d{2}$/.test(String(c.vence || "")) ? String(c.vence) : "";
        return { codigo: codigo, tipo: tipo, valor: valor, activo: c.activo !== false, vence: vence,
                 maxUsos: Math.max(0, parseInt(c.maxUsos, 10) || 0), minBotellas: Math.max(0, parseInt(c.minBotellas, 10) || 0),
                 creado: String(c.creado || new Date().toISOString().slice(0, 10)).slice(0, 10) };
      }).filter(function (c) { if (!c.codigo || !c.valor || vistos[c.codigo]) return false; vistos[c.codigo] = 1; return true; }).slice(0, 200);
      const okk = await sbSet("admin_cupones", JSON.stringify(limpio));
      res.status(200).json({ ok: !!okk, cupones: limpio });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }

  // --- pedidos de la tienda goce.cl: lee la tabla `pedidos` de Supabase (la misma que llena el
  //     checkout y que se espeja al Google Sheet de Enrique). Solo lectura, token requerido. ---
  if (action === "pedidos") {
    const SB = process.env.SUPABASE_URL || "", KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
    if (!SB || !KEY) { res.status(200).json({ ok: true, pedidos: [] }); return; }
    try {
      const sel = "order_id,detalle,items,envio,total,estado,nombre,rut,telefono,email,direccion,comuna,region,payment_id,paid_at";
      const r = await fetch(SB + "/rest/v1/pedidos?select=" + encodeURIComponent(sel) + "&order=order_id.desc&limit=5000",
        { headers: { apikey: KEY, Authorization: "Bearer " + KEY }, signal: AbortSignal.timeout(12000) });
      const rows = await r.json();
      res.status(200).json({ ok: Array.isArray(rows), pedidos: Array.isArray(rows) ? rows : [] });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e), pedidos: [] }); }
    return;
  }

  // --- fulfill_get: estado de despacho/entrega por pedido (mapa privado en config admin_fulfill). ---
  if (action === "fulfill_get") {
    let fulfill = {};
    try { const raw = await sbGet("admin_fulfill"); if (raw) fulfill = JSON.parse(raw) || {}; } catch (e) {}
    res.status(200).json({ ok: true, fulfill: (fulfill && typeof fulfill === "object") ? fulfill : {} });
    return;
  }
  // --- fulfill_set: marca enviado/entregado a mano desde el panel. POST token. ---
  //     body { order_id | order_ids:[], enviado:bool?, entregado:bool? }  (true = marca ahora; false = deshace)
  if (action === "fulfill_set") {
    if (req.method !== "POST") { res.status(405).json({ ok: false }); return; }
    let oids = [];
    if (Array.isArray(body && body.order_ids)) oids = body.order_ids.map(x => String(x || "").slice(0, 80)).filter(Boolean);
    else if (body && body.order_id) oids = [String(body.order_id).slice(0, 80)];
    oids = oids.slice(0, 500);
    if (!oids.length) { res.status(200).json({ ok: false, error: "sin-order_id" }); return; }
    let fulfill = {};
    try { const raw = await sbGet("admin_fulfill"); if (raw) fulfill = JSON.parse(raw) || {}; } catch (e) {}
    const now = new Date().toISOString();
    const entries = {};
    oids.forEach(oid => {
      const e = fulfill[oid] || {};
      if (body.enviado === true) e.env = e.env || now;
      if (body.enviado === false) { delete e.env; }
      if (body.entregado === true) { e.ent = now; if (!e.env) e.env = now; }
      if (body.entregado === false) { delete e.ent; }
      if (e.env || e.ent || e.trk) fulfill[oid] = e; else delete fulfill[oid];
      entries[oid] = fulfill[oid] || null;
    });
    try { await sbSet("admin_fulfill", JSON.stringify(fulfill)); res.status(200).json({ ok: true, n: oids.length, entries: entries, order_id: oids[0], entry: entries[oids[0]] }); }
    catch (err) { res.status(200).json({ ok: false, error: String(err.message || err) }); }
    return;
  }

  // --- stock_extra_get: centros manuales (MiMarket, etc.) guardados PRIVADOS en config. ---
  if (action === "stock_extra_get") {
    let mimarket = { suave: 0, extrahot: 0 };
    try { const raw = await sbGet("admin_stock_mimarket"); if (raw) { const o = JSON.parse(raw) || {}; mimarket = { suave: parseInt(o.suave, 10) || 0, extrahot: parseInt(o.extrahot, 10) || 0 }; } } catch (e) {}
    res.status(200).json({ ok: true, mimarket: mimarket });
    return;
  }

  // --- stock_set: editar stock manual desde el panel. Protegido por token.
  //     body: { centro:"oxford"|"mimarket", id:"suave"|"extrahot", stock:N }  (fija)  ó  { ..., add:X } (suma/resta).
  //     oxford -> tabla "stock" (la que usa la tienda);  mimarket -> config privado (admin_stock_mimarket). ---
  if (action === "stock_set") {
    if (req.method !== "POST") { res.status(405).json({ ok: false }); return; }
    const SB = process.env.SUPABASE_URL || "", KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
    if (!SB || !KEY) { res.status(500).json({ ok: false, error: "sin-supabase" }); return; }
    const centro = String((body && body.centro) || "oxford").trim();
    const id = String((body && body.id) || "").trim();
    if (id !== "suave" && id !== "extrahot") { res.status(400).json({ ok: false, error: "id-invalido" }); return; }
    try {
      if (centro === "mimarket") {
        let obj = {}; try { const raw = await sbGet("admin_stock_mimarket"); if (raw) obj = JSON.parse(raw) || {}; } catch (e) {}
        let nuevo;
        if (body.add != null) nuevo = Math.max(0, (parseInt(obj[id], 10) || 0) + Math.round(Number(body.add) || 0));
        else nuevo = Math.max(0, Math.round(Number(body.stock) || 0));
        obj[id] = nuevo;
        await sbSet("admin_stock_mimarket", JSON.stringify({ suave: parseInt(obj.suave, 10) || 0, extrahot: parseInt(obj.extrahot, 10) || 0 }));
        res.status(200).json({ ok: true, centro: centro, id: id, stock: nuevo });
        return;
      }
      // oxford: tabla stock
      const H = { apikey: KEY, Authorization: "Bearer " + KEY, "Content-Type": "application/json" };
      let nuevo;
      if (body.add != null) {
        const cr = await fetch(SB + "/rest/v1/stock?id=eq." + encodeURIComponent(id) + "&select=stock", { headers: H, signal: AbortSignal.timeout(8000) });
        const arr = await cr.json();
        const actual = (Array.isArray(arr) && arr[0]) ? (parseInt(arr[0].stock, 10) || 0) : 0;
        nuevo = Math.max(0, actual + Math.round(Number(body.add) || 0));
      } else {
        nuevo = Math.max(0, Math.round(Number(body.stock) || 0));
      }
      const r = await fetch(SB + "/rest/v1/stock?id=eq." + encodeURIComponent(id), {
        method: "PATCH", headers: Object.assign({}, H, { Prefer: "return=minimal" }),
        body: JSON.stringify({ stock: nuevo }), signal: AbortSignal.timeout(8000)
      });
      res.status(200).json({ ok: r.status < 300, centro: "oxford", id: id, stock: nuevo, status: r.status });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }

  // --- gastos externos (fuera de MP): persistidos PRIVADOS en Supabase (tabla config, clave admin_gastos).
  //     El endpoint público /api/config nunca expone claves admin_*. ---
  if (action === "gastos_list") {
    const SB = process.env.SUPABASE_URL || "", KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
    if (!SB || !KEY) { res.status(200).json({ ok: true, gastos: [] }); return; }
    try {
      const r = await fetch(SB + "/rest/v1/config?clave=eq.admin_gastos&select=valor", { headers: { apikey: KEY, Authorization: "Bearer " + KEY }, signal: AbortSignal.timeout(8000) });
      const rows = await r.json();
      let gastos = [];
      if (Array.isArray(rows) && rows[0] && rows[0].valor) { try { gastos = JSON.parse(rows[0].valor) || []; } catch (e) {} }
      res.status(200).json({ ok: true, gastos: Array.isArray(gastos) ? gastos : [] });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }
  if (action === "gastos_save") {
    if (req.method !== "POST") { res.status(405).json({ ok: false }); return; }
    const SB = process.env.SUPABASE_URL || "", KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
    if (!SB || !KEY) { res.status(500).json({ ok: false, error: "sin-supabase" }); return; }
    let gastos = Array.isArray(body.gastos) ? body.gastos : [];
    gastos = gastos.slice(0, 3000).map(function (g) {
      return {
        id: String(g.id || "").slice(0, 40),
        fecha: String(g.fecha || "").slice(0, 10),
        categoria: String(g.categoria || "").slice(0, 40),
        desc: String(g.desc || "").slice(0, 140),
        por: String(g.por || "").slice(0, 20),
        monto: Math.round(Number(g.monto) || 0)
      };
    });
    try {
      const r = await fetch(SB + "/rest/v1/config?on_conflict=clave", {
        method: "POST",
        headers: { apikey: KEY, Authorization: "Bearer " + KEY, "Content-Type": "application/json", Prefer: "resolution=merge-duplicates" },
        body: JSON.stringify([{ clave: "admin_gastos", valor: JSON.stringify(gastos) }]),
        signal: AbortSignal.timeout(8000)
      });
      const txt = await r.text();
      res.status(200).json({ ok: r.status < 300, status: r.status, resp: (r.status < 300 ? "" : txt.slice(0, 300)) });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }

  // --- saldo en caja: ancla manual (monto + fecha) en Supabase privado (config, clave admin_saldo).
  //     El saldo actual se calcula en el front: ancla + (entradas − salidas) de movimientos posteriores. ---
  if (action === "saldo_get") {
    const SB = process.env.SUPABASE_URL || "", KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
    if (!SB || !KEY) { res.status(200).json({ ok: true, saldo: null }); return; }
    try {
      const r = await fetch(SB + "/rest/v1/config?clave=eq.admin_saldo&select=valor", { headers: { apikey: KEY, Authorization: "Bearer " + KEY }, signal: AbortSignal.timeout(8000) });
      const rows = await r.json();
      let saldo = null;
      if (Array.isArray(rows) && rows[0] && rows[0].valor) { try { saldo = JSON.parse(rows[0].valor); } catch (e) {} }
      res.status(200).json({ ok: true, saldo: saldo });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }
  if (action === "saldo_set") {
    if (req.method !== "POST") { res.status(405).json({ ok: false }); return; }
    const SB = process.env.SUPABASE_URL || "", KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
    if (!SB || !KEY) { res.status(500).json({ ok: false, error: "sin-supabase" }); return; }
    const val = JSON.stringify({ monto: Math.round(Number(body.monto) || 0), fecha: String(body.fecha || new Date().toISOString()).slice(0, 30) });
    try {
      const r = await fetch(SB + "/rest/v1/config?on_conflict=clave", {
        method: "POST",
        headers: { apikey: KEY, Authorization: "Bearer " + KEY, "Content-Type": "application/json", Prefer: "resolution=merge-duplicates" },
        body: JSON.stringify([{ clave: "admin_saldo", valor: val }]),
        signal: AbortSignal.timeout(8000)
      });
      res.status(200).json({ ok: r.status < 300, status: r.status });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }

  // --- notas por movimiento: mapa { clave_movimiento: texto } privado en Supabase (config, clave admin_notas) ---
  if (action === "notas_get") {
    const SB = process.env.SUPABASE_URL || "", KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
    if (!SB || !KEY) { res.status(200).json({ ok: true, notas: {} }); return; }
    try {
      const r = await fetch(SB + "/rest/v1/config?clave=eq.admin_notas&select=valor", { headers: { apikey: KEY, Authorization: "Bearer " + KEY }, signal: AbortSignal.timeout(8000) });
      const rows = await r.json();
      let notas = {};
      if (Array.isArray(rows) && rows[0] && rows[0].valor) { try { notas = JSON.parse(rows[0].valor) || {}; } catch (e) {} }
      res.status(200).json({ ok: true, notas: (notas && typeof notas === "object") ? notas : {} });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }
  if (action === "notas_save") {
    if (req.method !== "POST") { res.status(405).json({ ok: false }); return; }
    const SB = process.env.SUPABASE_URL || "", KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
    if (!SB || !KEY) { res.status(500).json({ ok: false, error: "sin-supabase" }); return; }
    const src = (body && body.notas && typeof body.notas === "object") ? body.notas : {};
    const limpio = {};
    let n = 0;
    for (const k in src) {
      if (!Object.prototype.hasOwnProperty.call(src, k)) continue;
      if (n++ >= 2500) break;
      const v = String(src[k] || "").slice(0, 300);
      if (v) limpio[String(k).slice(0, 80)] = v;
    }
    try {
      const r = await fetch(SB + "/rest/v1/config?on_conflict=clave", {
        method: "POST",
        headers: { apikey: KEY, Authorization: "Bearer " + KEY, "Content-Type": "application/json", Prefer: "resolution=merge-duplicates" },
        body: JSON.stringify([{ clave: "admin_notas", valor: JSON.stringify(limpio) }]),
        signal: AbortSignal.timeout(8000)
      });
      res.status(200).json({ ok: r.status < 300, status: r.status });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }

  // --- mayoristas: set de claves de movimiento marcadas como venta mayorista (config admin_mayorista) ---
  if (action === "mayorista_get") {
    const SB = process.env.SUPABASE_URL || "", KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
    if (!SB || !KEY) { res.status(200).json({ ok: true, mayorista: {} }); return; }
    try {
      const r = await fetch(SB + "/rest/v1/config?clave=eq.admin_mayorista&select=valor", { headers: { apikey: KEY, Authorization: "Bearer " + KEY }, signal: AbortSignal.timeout(8000) });
      const rows = await r.json();
      let may = {};
      if (Array.isArray(rows) && rows[0] && rows[0].valor) { try { may = JSON.parse(rows[0].valor) || {}; } catch (e) {} }
      res.status(200).json({ ok: true, mayorista: (may && typeof may === "object") ? may : {} });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }
  if (action === "mayorista_save") {
    if (req.method !== "POST") { res.status(405).json({ ok: false }); return; }
    const SB = process.env.SUPABASE_URL || "", KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
    if (!SB || !KEY) { res.status(500).json({ ok: false, error: "sin-supabase" }); return; }
    const src = (body && body.mayorista && typeof body.mayorista === "object") ? body.mayorista : {};
    const limpio = {};
    let n = 0;
    for (const k in src) {
      if (!Object.prototype.hasOwnProperty.call(src, k)) continue;
      if (n++ >= 3000) break;
      if (src[k]) limpio[String(k).slice(0, 80)] = 1;
    }
    try {
      const r = await fetch(SB + "/rest/v1/config?on_conflict=clave", {
        method: "POST",
        headers: { apikey: KEY, Authorization: "Bearer " + KEY, "Content-Type": "application/json", Prefer: "resolution=merge-duplicates" },
        body: JSON.stringify([{ clave: "admin_mayorista", valor: JSON.stringify(limpio) }]),
        signal: AbortSignal.timeout(8000)
      });
      res.status(200).json({ ok: r.status < 300, status: r.status });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }

  // --- ocultos: set de claves de movimiento marcadas como prueba/ocultas (config admin_oculto) ---
  if (action === "oculto_get") {
    const SB = process.env.SUPABASE_URL || "", KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
    if (!SB || !KEY) { res.status(200).json({ ok: true, oculto: {} }); return; }
    try {
      const r = await fetch(SB + "/rest/v1/config?clave=eq.admin_oculto&select=valor", { headers: { apikey: KEY, Authorization: "Bearer " + KEY }, signal: AbortSignal.timeout(8000) });
      const rows = await r.json();
      let oc = {};
      if (Array.isArray(rows) && rows[0] && rows[0].valor) { try { oc = JSON.parse(rows[0].valor) || {}; } catch (e) {} }
      res.status(200).json({ ok: true, oculto: (oc && typeof oc === "object") ? oc : {} });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }
  if (action === "oculto_save") {
    if (req.method !== "POST") { res.status(405).json({ ok: false }); return; }
    const SB = process.env.SUPABASE_URL || "", KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
    if (!SB || !KEY) { res.status(500).json({ ok: false, error: "sin-supabase" }); return; }
    const src = (body && body.oculto && typeof body.oculto === "object") ? body.oculto : {};
    const limpio = {};
    let n = 0;
    for (const k in src) {
      if (!Object.prototype.hasOwnProperty.call(src, k)) continue;
      if (n++ >= 3000) break;
      if (src[k]) limpio[String(k).slice(0, 80)] = 1;
    }
    try {
      const r = await fetch(SB + "/rest/v1/config?on_conflict=clave", {
        method: "POST",
        headers: { apikey: KEY, Authorization: "Bearer " + KEY, "Content-Type": "application/json", Prefer: "resolution=merge-duplicates" },
        body: JSON.stringify([{ clave: "admin_oculto", valor: JSON.stringify(limpio) }]),
        signal: AbortSignal.timeout(8000)
      });
      res.status(200).json({ ok: r.status < 300, status: r.status });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }

  // --- categoría de gastos pagados con MP: mapa { clave_movimiento: categoria } (config admin_gastocat) ---
  if (action === "gastocat_get") {
    const SB = process.env.SUPABASE_URL || "", KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
    if (!SB || !KEY) { res.status(200).json({ ok: true, gastocat: {} }); return; }
    try {
      const r = await fetch(SB + "/rest/v1/config?clave=eq.admin_gastocat&select=valor", { headers: { apikey: KEY, Authorization: "Bearer " + KEY }, signal: AbortSignal.timeout(8000) });
      const rows = await r.json();
      let gc = {};
      if (Array.isArray(rows) && rows[0] && rows[0].valor) { try { gc = JSON.parse(rows[0].valor) || {}; } catch (e) {} }
      res.status(200).json({ ok: true, gastocat: (gc && typeof gc === "object") ? gc : {} });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }
  if (action === "gastocat_save") {
    if (req.method !== "POST") { res.status(405).json({ ok: false }); return; }
    const SB = process.env.SUPABASE_URL || "", KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
    if (!SB || !KEY) { res.status(500).json({ ok: false, error: "sin-supabase" }); return; }
    const src = (body && body.gastocat && typeof body.gastocat === "object") ? body.gastocat : {};
    const limpio = {};
    let n = 0;
    for (const k in src) {
      if (!Object.prototype.hasOwnProperty.call(src, k)) continue;
      if (n++ >= 3000) break;
      const v = String(src[k] || "").slice(0, 40);
      if (v) limpio[String(k).slice(0, 80)] = v;
    }
    try {
      const r = await fetch(SB + "/rest/v1/config?on_conflict=clave", {
        method: "POST",
        headers: { apikey: KEY, Authorization: "Bearer " + KEY, "Content-Type": "application/json", Prefer: "resolution=merge-duplicates" },
        body: JSON.stringify([{ clave: "admin_gastocat", valor: JSON.stringify(limpio) }]),
        signal: AbortSignal.timeout(8000)
      });
      res.status(200).json({ ok: r.status < 300, status: r.status });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }

  // --- clasificación de retiros (payouts): mapa { clave: categoria } (config admin_payoutcat) ---
  //     sin entrada = retiro real al banco; categoría normal = pago a proveedor; "Retiro de socio · X" = gasto personal
  if (action === "payoutcat_get") {
    const SB = process.env.SUPABASE_URL || "", KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
    if (!SB || !KEY) { res.status(200).json({ ok: true, payoutcat: {} }); return; }
    try {
      const r = await fetch(SB + "/rest/v1/config?clave=eq.admin_payoutcat&select=valor", { headers: { apikey: KEY, Authorization: "Bearer " + KEY }, signal: AbortSignal.timeout(8000) });
      const rows = await r.json();
      let pc = {};
      if (Array.isArray(rows) && rows[0] && rows[0].valor) { try { pc = JSON.parse(rows[0].valor) || {}; } catch (e) {} }
      res.status(200).json({ ok: true, payoutcat: (pc && typeof pc === "object") ? pc : {} });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }
  if (action === "payoutcat_save") {
    if (req.method !== "POST") { res.status(405).json({ ok: false }); return; }
    const SB = process.env.SUPABASE_URL || "", KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
    if (!SB || !KEY) { res.status(500).json({ ok: false, error: "sin-supabase" }); return; }
    const src = (body && body.payoutcat && typeof body.payoutcat === "object") ? body.payoutcat : {};
    const limpio = {};
    let n = 0;
    for (const k in src) {
      if (!Object.prototype.hasOwnProperty.call(src, k)) continue;
      if (n++ >= 3000) break;
      const v = String(src[k] || "").slice(0, 40);
      if (v) limpio[String(k).slice(0, 80)] = v;
    }
    try {
      const r = await fetch(SB + "/rest/v1/config?on_conflict=clave", {
        method: "POST",
        headers: { apikey: KEY, Authorization: "Bearer " + KEY, "Content-Type": "application/json", Prefer: "resolution=merge-duplicates" },
        body: JSON.stringify([{ clave: "admin_payoutcat", valor: JSON.stringify(limpio) }]),
        signal: AbortSignal.timeout(8000)
      });
      res.status(200).json({ ok: r.status < 300, status: r.status });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }

  // --- clasificación de transferencias sin detalle: mapa { clave: {tipo, quien, items:[{p,q}]} } (config admin_transfer) ---
  if (action === "transfer_get") {
    const SB = process.env.SUPABASE_URL || "", KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
    if (!SB || !KEY) { res.status(200).json({ ok: true, transfer: {} }); return; }
    try {
      const r = await fetch(SB + "/rest/v1/config?clave=eq.admin_transfer&select=valor", { headers: { apikey: KEY, Authorization: "Bearer " + KEY }, signal: AbortSignal.timeout(8000) });
      const rows = await r.json();
      let tf = {};
      if (Array.isArray(rows) && rows[0] && rows[0].valor) { try { tf = JSON.parse(rows[0].valor) || {}; } catch (e) {} }
      res.status(200).json({ ok: true, transfer: (tf && typeof tf === "object") ? tf : {} });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }
  if (action === "transfer_save") {
    if (req.method !== "POST") { res.status(405).json({ ok: false }); return; }
    const SB = process.env.SUPABASE_URL || "", KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
    if (!SB || !KEY) { res.status(500).json({ ok: false, error: "sin-supabase" }); return; }
    const src = (body && body.transfer && typeof body.transfer === "object") ? body.transfer : {};
    const limpio = {};
    let n = 0;
    for (const k in src) {
      if (!Object.prototype.hasOwnProperty.call(src, k)) continue;
      if (n++ >= 3000) break;
      const o = src[k] || {};
      const tipo = String(o.tipo || "").slice(0, 12);
      if (tipo !== "venta" && tipo !== "aporte" && tipo !== "reembolso") continue;
      const ent = { tipo: tipo };
      if (tipo === "aporte" || tipo === "reembolso") ent.quien = String(o.quien || "").slice(0, 24);
      if (tipo === "venta" && Array.isArray(o.items)) {
        ent.items = o.items.slice(0, 20).map(function (it) { return { p: String((it && it.p) || "").slice(0, 60), q: Math.max(1, Math.min(9999, parseInt((it && it.q) || 1, 10) || 1)) }; }).filter(function (it) { return it.p; });
      }
      limpio[String(k).slice(0, 80)] = ent;
    }
    try {
      const r = await fetch(SB + "/rest/v1/config?on_conflict=clave", {
        method: "POST",
        headers: { apikey: KEY, Authorization: "Bearer " + KEY, "Content-Type": "application/json", Prefer: "resolution=merge-duplicates" },
        body: JSON.stringify([{ clave: "admin_transfer", valor: JSON.stringify(limpio) }]),
        signal: AbortSignal.timeout(8000)
      });
      res.status(200).json({ ok: r.status < 300, status: r.status });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }

  // ===== Mercado Libre: conexión OAuth + órdenes reales (token-gated) =====
  // Secretos (ML_CLIENT_ID, ML_CLIENT_SECRET) en Vercel. Redirect fijo = la propia página del panel.
  const ML_REDIRECT = "https://goce.cl/admin";

  // ml_status: ¿está conectada la cuenta de ML?
  if (action === "ml_status") {
    let tok = null;
    try { const raw = await sbGet("ml_token"); if (raw) tok = JSON.parse(raw); } catch (e) {}
    res.status(200).json({ ok: true, connected: !!(tok && tok.refresh_token), user_id: (tok && tok.user_id) || null, nickname: (tok && tok.nickname) || null });
    return;
  }

  // ml_exchange: cambia el "code" de autorización por tokens y los guarda en Supabase.
  if (action === "ml_exchange") {
    if (req.method !== "POST") { res.status(405).json({ ok: false }); return; }
    const ID = process.env.ML_CLIENT_ID || "", SEC = process.env.ML_CLIENT_SECRET || "";
    if (!ID || !SEC) { res.status(500).json({ ok: false, error: "sin-ml-cred" }); return; }
    const code = String((body && body.code) || "").trim();
    if (!code) { res.status(400).json({ ok: false, error: "sin-code" }); return; }
    try {
      const r = await fetch("https://api.mercadolibre.com/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json" },
        body: new URLSearchParams({ grant_type: "authorization_code", client_id: ID, client_secret: SEC, code: code, redirect_uri: ML_REDIRECT }).toString(),
        signal: AbortSignal.timeout(12000)
      });
      const j = await r.json();
      if (!j || !j.access_token) { res.status(200).json({ ok: false, error: (j && (j.message || j.error)) || "sin-token" }); return; }
      let nickname = "";
      try { const ur = await fetch("https://api.mercadolibre.com/users/me", { headers: { Authorization: "Bearer " + j.access_token }, signal: AbortSignal.timeout(8000) }); const uj = await ur.json(); nickname = (uj && uj.nickname) || ""; } catch (e) {}
      const store = { access_token: j.access_token, refresh_token: j.refresh_token, user_id: j.user_id, expires_at: Date.now() + ((j.expires_in || 21600) * 1000), nickname: nickname };
      await sbSet("ml_token", JSON.stringify(store));
      res.status(200).json({ ok: true, nickname: nickname, user_id: j.user_id });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }

  // ml_orders: trae las órdenes reales de ML (solo título, cantidad y variación de cada ítem;
  //            NUNCA datos del comprador) y las devuelve en un mapa por id de orden.
  // ml_oxford_sync: descuenta de Oxford las ventas de ML que se despachan DESDE Oxford (no-Full).
  //   Idempotente: guarda en config (admin_ml_ox_done) los ids de orden ya procesados -> nunca resta dos veces.
  //   Primera corrida: marca todo lo actual como "visto" y NO resta nada (no toca el histórico ya contado a mano).
  if (action === "ml_oxford_sync") {
    const tok = await mlToken();
    if (!tok || !tok.user_id) { res.status(200).json({ ok: false, error: "no-conectado" }); return; }
    const SB = process.env.SUPABASE_URL || "", KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
    if (!SB || !KEY) { res.status(200).json({ ok: false, error: "sin-supabase" }); return; }
    const Hsb = { apikey: KEY, Authorization: "Bearer " + KEY, "Content-Type": "application/json" };
    let st = { init: 0, ids: [] };
    try { const raw = await sbGet("admin_ml_ox_done"); if (raw) st = JSON.parse(raw) || st; } catch (e) {}
    const firstRun = !st.init;
    const seen = {}; (st.ids || []).forEach(function (id) { seen[id] = 1; });
    const from = new Date(Date.now() - 60 * 86400000).toISOString();  // ventana de 60 días
    let offset = 0, guard = 0, total = 0, shipCalls = 0;
    const addedIds = []; let totS = 0, totE = 0, flexCount = 0;
    try {
      do {
        const url = "https://api.mercadolibre.com/orders/search?seller=" + encodeURIComponent(tok.user_id)
          + "&order.date_created.from=" + encodeURIComponent(from) + "&sort=date_desc&limit=50&offset=" + offset;
        const r = await fetch(url, { headers: { Authorization: "Bearer " + tok.access_token }, signal: AbortSignal.timeout(12000) });
        const j = await r.json();
        if (!j || !Array.isArray(j.results)) break;
        total = (j.paging && j.paging.total) || 0;
        for (const o of j.results) {
          const oid = String(o.id);
          if (seen[oid]) continue;
          if (firstRun) { seen[oid] = 1; addedIds.push(oid); continue; }  // baseline: todo lo actual = visto, no restar
          if ((o.status || "") !== "paid") continue;                      // aún no confirmada: reevaluar luego
          let lt = (o.shipping && o.shipping.logistic_type) ? o.shipping.logistic_type : "";
          const sid = (o.shipping && o.shipping.id) ? String(o.shipping.id) : "";
          if (!lt && sid && shipCalls < 40) {
            shipCalls++;
            try {
              const sr = await fetch("https://api.mercadolibre.com/shipments/" + encodeURIComponent(sid), { headers: { Authorization: "Bearer " + tok.access_token, "x-format-new": "true" }, signal: AbortSignal.timeout(9000) });
              const sj = await sr.json(); lt = (sj && sj.logistic_type) || "";
            } catch (e) {}
          }
          if (!lt) continue;                       // indeterminado: no marcar, reevaluar luego
          seen[oid] = 1; addedIds.push(oid);
          if (lt === "fulfillment") continue;      // Full: sale de ML, no toca Oxford
          let s = 0, e = 0;
          (o.order_items || []).forEach(function (it) {
            const t = ((it.item && it.item.title) || "").toLowerCase(), q = Number(it.quantity) || 0;
            if (t.indexOf("pack") !== -1) { s += q; e += q; }
            else if (t.indexOf("extra") !== -1) e += q;
            else if (t.indexOf("original") !== -1) s += q;
          });
          if (s || e) { totS += s; totE += e; flexCount++; }
        }
        offset += 50; guard++;
      } while (offset < total && guard < 12);

      if (!firstRun) {
        if (totS > 0) { try { await fetch(SB + "/rest/v1/rpc/descontar_stock", { method: "POST", headers: Hsb, body: JSON.stringify({ p_id: "suave", p_qty: totS }), signal: AbortSignal.timeout(8000) }); } catch (e) {} }
        if (totE > 0) { try { await fetch(SB + "/rest/v1/rpc/descontar_stock", { method: "POST", headers: Hsb, body: JSON.stringify({ p_id: "extrahot", p_qty: totE }), signal: AbortSignal.timeout(8000) }); } catch (e) {} }
      }
      let ids = (st.ids || []).concat(addedIds);
      if (ids.length > 1500) ids = ids.slice(ids.length - 1500);
      await sbSet("admin_ml_ox_done", JSON.stringify({ init: 1, ids: ids }));

      let oxford = null;
      try {
        const sr = await fetch(SB + "/rest/v1/stock?select=id,stock", { headers: { apikey: KEY, Authorization: "Bearer " + KEY }, signal: AbortSignal.timeout(6000) });
        const rows = await sr.json(); const mm = {}; if (Array.isArray(rows)) rows.forEach(function (x) { mm[x.id] = Math.max(0, parseInt(x.stock, 10) || 0); });
        oxford = { suave: mm.suave || 0, extrahot: mm.extrahot || 0 };
      } catch (e) {}
      res.status(200).json({ ok: true, init: firstRun, flexCount: firstRun ? 0 : flexCount, applied: { suave: firstRun ? 0 : totS, extrahot: firstRun ? 0 : totE }, oxford: oxford });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }

  if (action === "ml_orders") {
    const tok = await mlToken();
    if (!tok || !tok.user_id) { res.status(200).json({ ok: false, error: "no-conectado" }); return; }
    const dias = Math.min(370, Math.max(1, parseInt((req.query && req.query.dias) || "90", 10) || 90));
    const from = new Date(Date.now() - dias * 86400000).toISOString();
    const map = {}; const ships = {}; let offset = 0, guard = 0, total = 0;
    try {
      do {
        const url = "https://api.mercadolibre.com/orders/search?seller=" + encodeURIComponent(tok.user_id)
          + "&order.date_created.from=" + encodeURIComponent(from)
          + "&sort=date_desc&limit=50&offset=" + offset;
        const r = await fetch(url, { headers: { Authorization: "Bearer " + tok.access_token }, signal: AbortSignal.timeout(12000) });
        const j = await r.json();
        if (!j || !Array.isArray(j.results)) break;
        total = (j.paging && j.paging.total) || 0;
        j.results.forEach(o => {
          const items = (o.order_items || []).map(it => {
            const v = (it.item && Array.isArray(it.item.variation_attributes)) ? it.item.variation_attributes.map(a => a.value_name || "").join(" ") : "";
            return { title: (it.item && it.item.title) || "", qty: Number(it.quantity) || 1, variation: v };
          });
          map[String(o.id)] = items;
          // id de envío de la orden (para cruzar el subsidio de envío con su venta). Solo el id, sin datos del comprador.
          const sid = (o.shipping && o.shipping.id) ? String(o.shipping.id) : "";
          if (sid) ships[String(o.id)] = sid;
        });
        offset += 50; guard++;
      } while (offset < total && guard < 12);
      res.status(200).json({ ok: true, orders: map, ships: ships, total: Object.keys(map).length });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }

  // ml_stock: stock disponible en Mercado Libre por publicación/variación. Solo cantidades (nunca datos de compradores).
  if (action === "ml_stock") {
    const tok = await mlToken();
    if (!tok || !tok.user_id) { res.status(200).json({ ok: false, error: "no-conectado" }); return; }
    const jget = async function (u) {
      const r = await fetch(u, { headers: { Authorization: "Bearer " + tok.access_token, Accept: "application/json" }, signal: AbortSignal.timeout(12000) });
      const t = await r.text();
      let j = null; try { j = JSON.parse(t); } catch (e) {}
      return { status: r.status, json: j, text: t };
    };
    try {
      let ids = [], scroll = null, guard = 0, dbg = null;
      do {
        const u = "https://api.mercadolibre.com/users/" + encodeURIComponent(tok.user_id) + "/items/search?limit=100&search_type=scan" + (scroll ? "&scroll_id=" + encodeURIComponent(scroll) : "");
        const g = await jget(u);
        if (!g.json || !Array.isArray(g.json.results)) { dbg = { step: "search", status: g.status, snippet: String(g.text || "").slice(0, 200) }; break; }
        ids = ids.concat(g.json.results);
        scroll = g.json.scroll_id || null;
        guard++;
      } while (scroll && ids.length < 400 && guard < 10);
      if (dbg) { res.status(200).json({ ok: false, debug: dbg }); return; }
      const items = [];
      for (let i = 0; i < ids.length && i < 60; i++) {
        const g = await jget("https://api.mercadolibre.com/items/" + encodeURIComponent(ids[i]) + "?attributes=id,title,status,available_quantity,variations,shipping");
        const b = g.json; if (!b || !b.id) continue;
        const vars = Array.isArray(b.variations) ? b.variations.map(function (v) {
          const attrs = (Array.isArray(v.attribute_combinations) ? v.attribute_combinations.map(function (a) { return a.value_name || ""; }).join(" ") : "");
          return { available_quantity: Number(v.available_quantity) || 0, attrs: attrs };
        }) : [];
        const logi = (b.shipping && b.shipping.logistic_type) ? b.shipping.logistic_type : "";
        items.push({ id: b.id, title: b.title || "", status: b.status || "", available_quantity: Number(b.available_quantity) || 0, logistic_type: logi, variations: vars });
      }
      res.status(200).json({ ok: true, count: items.length, items: items });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }

  // ml_shipment: costos de envío REALES de una orden de ML (bruto, lo que paga el cliente,
  //              lo que paga GOCE y el descuento/subsidio de ML). Solo montos, sin datos del comprador.
  if (action === "ml_shipment") {
    const tok = await mlToken();
    if (!tok) { res.status(200).json({ ok: false, error: "no-conectado" }); return; }
    const oid = String((req.query && req.query.order) || "").trim();
    if (!oid) { res.status(400).json({ ok: false, error: "sin-order" }); return; }
    try {
      const or = await fetch("https://api.mercadolibre.com/orders/" + encodeURIComponent(oid), { headers: { Authorization: "Bearer " + tok.access_token }, signal: AbortSignal.timeout(10000) });
      const oj = await or.json();
      const sid = (oj && oj.shipping && oj.shipping.id) ? String(oj.shipping.id) : "";
      if (!sid) { res.status(200).json({ ok: true, shipping_id: "", costs: null, note: "sin-envio" }); return; }
      const cr = await fetch("https://api.mercadolibre.com/shipments/" + encodeURIComponent(sid) + "/costs", { headers: { Authorization: "Bearer " + tok.access_token }, signal: AbortSignal.timeout(10000) });
      const cj = await cr.json() || {};
      // Depuramos: SOLO montos (nunca user_id del comprador ni direcciones).
      const recv = cj.receiver || {};
      const snd = (Array.isArray(cj.senders) && cj.senders[0]) ? cj.senders[0] : {};
      const sum = (arr, ks) => Array.isArray(arr) ? arr.reduce((s, d) => { for (const k of ks) { if (d && d[k] != null) return s + (Number(d[k]) || 0); } return s; }, 0) : 0;
      const subsidio = (Number(snd.compensation) || 0) + (Number(snd.save) || 0)
        + sum(snd.discounts, ["promoted_amount", "amount", "rate"]) + sum(snd.compensations, ["amount", "promoted_amount"]);
      const envio = {
        bruto: Math.round(Number(cj.gross_amount) || 0),       // costo total del envío
        pagaCliente: Math.round(Number(recv.cost) || 0),        // lo que pagó el comprador
        pagaGoce: Math.round(Number(snd.cost) || 0),            // lo que pagó GOCE (despacho absorbido)
        subsidioML: Math.round(subsidio)                        // descuento/compensación de ML al vendedor
      };
      res.status(200).json({ ok: true, envio: envio });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }

  // --- detalle de un pago (items/cantidad) para la pestaña "Productos" del panel ---
  //     Solo devuelve status, descripción e items (sin datos del comprador). Token-gated.
  if (action === "pay_detail") {
    const MP = process.env.MP_ACCESS_TOKEN || "";
    const id = (req.query && req.query.id) || "";
    if (!MP || !id) { res.status(200).json({ ok: false, error: "falta token o id" }); return; }
    try {
      const r = await fetch("https://api.mercadopago.com/v1/payments/" + encodeURIComponent(id), { headers: { Authorization: "Bearer " + MP }, signal: AbortSignal.timeout(8000) });
      const p = await r.json();
      // investigación comisión ML (sin datos del comprador): montos y desglose de cargos/fees
      const td = p.transaction_details || {};
      res.status(200).json({ ok: true, status: p.status, desc: p.description, items: (p.additional_info && p.additional_info.items) || [],
        bruto: p.transaction_amount, neto_recibido: td.net_received_amount, total_pagado: td.total_paid_amount,
        fee_details: p.fee_details || [], charges_details: p.charges_details || [], money_release: p.money_release_date });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }

  // --- Meta Ads: resumen de campañas en vivo (token-gated). Lee META_ACCESS_TOKEN + META_AD_ACCOUNT_ID
  //     de variables de entorno de Vercel (NUNCA en el código). META_API_VERSION es opcional. ---
  if (action === "metaads") {
    const TOK = process.env.META_ACCESS_TOKEN || "";
    const ACC = String(process.env.META_AD_ACCOUNT_ID || "").replace(/^act_/, "").replace(/[^0-9]/g, "");
    const VER = String(process.env.META_API_VERSION || "v22.0").replace(/[^v0-9.]/gi, "");
    if (!TOK || !ACC) { res.status(200).json({ ok: false, error: "sin-token-meta" }); return; }
    const preset = String((req.query && req.query.preset) || "maximum").replace(/[^a-z0-9_]/gi, "") || "maximum";
    const base = "https://graph.facebook.com/" + VER + "/act_" + ACC;
    const tk = "access_token=" + encodeURIComponent(TOK);
    const nivel = ((req.query && req.query.nivel) === "ad") ? "ad" : "campaign";
    const campana = String((req.query && req.query.campana) || "").replace(/[^0-9]/g, "");
    function actVal(arr, type) { if (!Array.isArray(arr)) return 0; for (let i = 0; i < arr.length; i++) { if (arr[i] && arr[i].action_type === type) return Number(arr[i].value) || 0; } return 0; }

    // --- desglose: anuncios de una campaña ---
    if (nivel === "ad" && campana) {
      const cb = "https://graph.facebook.com/" + VER + "/" + campana;
      try {
        const ar = await fetch(cb + "/ads?fields=name,effective_status&limit=200&" + tk, { signal: AbortSignal.timeout(12000) });
        const aj = await ar.json();
        if (aj && aj.error) { res.status(200).json({ ok: false, error: String(aj.error.message || "error-meta").slice(0, 200), code: aj.error.code || 0 }); return; }
        const ads = Array.isArray(aj.data) ? aj.data : [];
        const ir = await fetch(cb + "/insights?level=ad&fields=ad_id,spend,impressions,reach,clicks,ctr,cpc,cpm,frequency,actions,cost_per_action_type&date_preset=" + preset + "&limit=500&" + tk, { signal: AbortSignal.timeout(15000) });
        const ij = await ir.json();
        const ins = {};
        if (ij && Array.isArray(ij.data)) ij.data.forEach(function (x) { if (x && x.ad_id) ins[x.ad_id] = x; });
        const out = ads.map(function (a) {
          const m = ins[a.id] || {};
          return {
            id: String(a.id),
            nombre: String(a.name || "").slice(0, 120),
            estado: String(a.effective_status || ""),
            gasto: Math.round(Number(m.spend) || 0),
            impresiones: Math.round(Number(m.impressions) || 0),
            alcance: Math.round(Number(m.reach) || 0),
            clics: Math.round(Number(m.clicks) || 0),
            linkClicks: Math.round(actVal(m.actions, "link_click")),
            ctr: Number(m.ctr) || 0,
            cpc: Math.round(Number(m.cpc) || 0),
            cpm: Math.round(Number(m.cpm) || 0),
            frecuencia: Number(m.frequency) || 0,
            costoLinkClick: Math.round(actVal(m.cost_per_action_type, "link_click"))
          };
        });
        res.status(200).json({ ok: true, campana: campana, preset: preset, anuncios: out });
      } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
      return;
    }

    try {
      // 1) campañas: nombre, estado, objetivo, presupuesto (CLP = sin decimales, 1:1)
      const cr = await fetch(base + "/campaigns?fields=name,effective_status,objective,daily_budget,lifetime_budget&limit=200&" + tk, { signal: AbortSignal.timeout(12000) });
      const cj = await cr.json();
      if (cj && cj.error) { res.status(200).json({ ok: false, error: String(cj.error.message || "error-meta").slice(0, 200), code: cj.error.code || 0 }); return; }
      const camps = Array.isArray(cj.data) ? cj.data : [];
      // 2) insights por campaña (gasto, impresiones, alcance, clics, ctr, cpc, cpm, frecuencia, acciones)
      const ir = await fetch(base + "/insights?level=campaign&fields=campaign_id,spend,impressions,reach,clicks,ctr,cpc,cpm,frequency,actions,cost_per_action_type&date_preset=" + preset + "&limit=500&" + tk, { signal: AbortSignal.timeout(15000) });
      const ij = await ir.json();
      const ins = {};
      if (ij && Array.isArray(ij.data)) ij.data.forEach(function (x) { if (x && x.campaign_id) ins[x.campaign_id] = x; });
      const out = camps.map(function (c) {
        const m = ins[c.id] || {};
        return {
          id: String(c.id),
          nombre: String(c.name || "").slice(0, 120),
          estado: String(c.effective_status || ""),
          objetivo: String(c.objetivo || c.objective || ""),
          presupuestoDia: Math.round(Number(c.daily_budget) || 0),
          gasto: Math.round(Number(m.spend) || 0),
          impresiones: Math.round(Number(m.impressions) || 0),
          alcance: Math.round(Number(m.reach) || 0),
          clics: Math.round(Number(m.clicks) || 0),
          linkClicks: Math.round(actVal(m.actions, "link_click")),
          compras: Math.round(actVal(m.actions, "purchase") || actVal(m.actions, "omni_purchase")),
          mensajes: Math.round(actVal(m.actions, "onsite_conversion.messaging_conversation_started_7d")),
          ctr: Number(m.ctr) || 0,
          cpc: Math.round(Number(m.cpc) || 0),
          cpm: Math.round(Number(m.cpm) || 0),
          frecuencia: Number(m.frequency) || 0,
          costoLinkClick: Math.round(actVal(m.cost_per_action_type, "link_click"))
        };
      });
      res.status(200).json({ ok: true, cuenta: ACC, preset: preset, campanas: out });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }

  // --- ga: métricas de la página web desde Google Analytics 4 (Data API) ---
  //     Credencial: cuenta de servicio de Google con acceso de "Lector" a la propiedad.
  //     GA_SA_JSON = el JSON completo de la llave (variable de entorno en Vercel, nunca en el código).
  //     Solo cuenta tráfico de goce.cl (filtra pruebas locales y de Vercel por hostName).
  if (action === "ga") {
    let sa = null;
    try { sa = JSON.parse(process.env.GA_SA_JSON || "null"); } catch (e) { sa = null; }
    const PROP = String(process.env.GA_PROPERTY_ID || "555268104").replace(/[^0-9]/g, "");
    if (!sa || !sa.client_email || !sa.private_key) { res.status(200).json({ ok: false, error: "sin-llave-ga" }); return; }
    const rango = String((req.query && req.query.rango) || "28d");
    const hoyCL = new Intl.DateTimeFormat("en-CA", { timeZone: "America/Santiago" }).format(new Date()); // AAAA-MM-DD
    let desde = "27daysAgo";
    if (rango === "7d") desde = "6daysAgo";
    else if (rango === "90d") desde = "89daysAgo";
    else if (rango === "mes") desde = hoyCL.slice(0, 8) + "01";
    const fechas = [{ startDate: desde, endDate: "today" }];
    try {
      // 1) Token de acceso con la cuenta de servicio (JWT firmado RS256)
      const b64 = o => Buffer.from(typeof o === "string" ? o : JSON.stringify(o)).toString("base64url");
      const iat = Math.floor(Date.now() / 1000);
      const unsigned = b64({ alg: "RS256", typ: "JWT" }) + "." + b64({ iss: sa.client_email, scope: "https://www.googleapis.com/auth/analytics.readonly", aud: "https://oauth2.googleapis.com/token", iat: iat, exp: iat + 3600 });
      const firma = crypto.createSign("RSA-SHA256").update(unsigned).sign(sa.private_key).toString("base64url");
      const tr = await fetch("https://oauth2.googleapis.com/token", {
        method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: "grant_type=" + encodeURIComponent("urn:ietf:params:oauth:grant-type:jwt-bearer") + "&assertion=" + unsigned + "." + firma,
        signal: AbortSignal.timeout(8000)
      });
      const tj = await tr.json();
      if (!tj.access_token) { res.status(200).json({ ok: false, error: "google-token: " + (tj.error_description || tj.error || tr.status) }); return; }

      // 2) Informes
      const SITIO = { filter: { fieldName: "hostName", inListFilter: { values: ["goce.cl", "www.goce.cl"] } } };
      const EVENTOS = ["session_start", "view_products", "add_to_cart", "begin_checkout", "purchase"];
      const conEventos = lista => ({ andGroup: { expressions: [SITIO, { filter: { fieldName: "eventName", inListFilter: { values: lista } } }] } });
      async function informe(cuerpo, sinFiltroSitio) {
        const c = Object.assign({ dateRanges: fechas, limit: 1000 }, cuerpo);
        if (!c.dimensionFilter && !sinFiltroSitio) c.dimensionFilter = SITIO;
        const r = await fetch("https://analyticsdata.googleapis.com/v1beta/properties/" + PROP + ":runReport", {
          method: "POST", headers: { Authorization: "Bearer " + tj.access_token, "Content-Type": "application/json" },
          body: JSON.stringify(c), signal: AbortSignal.timeout(12000)
        });
        const j = await r.json();
        if (j.error) throw new Error(j.error.message || "error GA");
        return j;
      }
      const filas = j => (j.rows || []).map(r => ({ d: (r.dimensionValues || []).map(x => x.value), m: (r.metricValues || []).map(x => Number(x.value) || 0) }));
      const [rDia, rEmb, rCan, rLan, rPag, rItm] = await Promise.all([
        informe({ dimensions: [{ name: "date" }], metrics: [{ name: "activeUsers" }, { name: "screenPageViews" }, { name: "sessions" }], orderBys: [{ dimension: { dimensionName: "date" } }], metricAggregations: ["TOTAL"] }),
        informe({ dimensions: [{ name: "eventName" }], metrics: [{ name: "totalUsers" }, { name: "eventCount" }], dimensionFilter: conEventos(EVENTOS) }),
        informe({ dimensions: [{ name: "sessionDefaultChannelGroup" }, { name: "eventName" }], metrics: [{ name: "totalUsers" }], dimensionFilter: conEventos(["session_start", "add_to_cart", "begin_checkout", "purchase"]) }),
        informe({ dimensions: [{ name: "landingPage" }, { name: "eventName" }], metrics: [{ name: "totalUsers" }], dimensionFilter: conEventos(["session_start", "add_to_cart", "begin_checkout", "purchase"]) }),
        informe({ dimensions: [{ name: "pagePath" }], metrics: [{ name: "screenPageViews" }, { name: "activeUsers" }], orderBys: [{ metric: { metricName: "screenPageViews" }, desc: true }], limit: 12 }),
        informe({ dimensions: [{ name: "itemName" }], metrics: [{ name: "itemsAddedToCart" }], orderBys: [{ metric: { metricName: "itemsAddedToCart" }, desc: true }] })
          .catch(() => informe({ dimensions: [{ name: "itemName" }], metrics: [{ name: "itemsAddedToCart" }], orderBys: [{ metric: { metricName: "itemsAddedToCart" }, desc: true }] }, true))
          .catch(() => ({ rows: [] }))
      ]);

      const t = (rDia.totals && rDia.totals[0] && rDia.totals[0].metricValues) || [];
      const totales = { visitantes: Number(t[0] && t[0].value) || 0, vistas: Number(t[1] && t[1].value) || 0, sesiones: Number(t[2] && t[2].value) || 0 };
      const diario = filas(rDia).map(f => ({ fecha: f.d[0].slice(0, 4) + "-" + f.d[0].slice(4, 6) + "-" + f.d[0].slice(6, 8), visitantes: f.m[0], vistas: f.m[1] }));
      const embudo = {}; EVENTOS.forEach(e => { embudo[e] = 0; });
      filas(rEmb).forEach(f => { embudo[f.d[0]] = f.m[0]; });
      const can = {};
      filas(rCan).forEach(f => { const k = f.d[0] || "(sin dato)"; can[k] = can[k] || { canal: k, visitas: 0, agregan: 0, pagan: 0, compran: 0 };
        const campo = { session_start: "visitas", add_to_cart: "agregan", begin_checkout: "pagan", purchase: "compran" }[f.d[1]]; if (campo) can[k][campo] += f.m[0]; });
      const canales = Object.keys(can).map(k => can[k]).sort((a, b) => b.visitas - a.visitas);
      const rec = { visitas: 0, agregan: 0, pagan: 0, compran: 0 }, otr = { visitas: 0, agregan: 0, pagan: 0, compran: 0 };
      filas(rLan).forEach(f => { const g = /^\/recetas/.test(f.d[0] || "") ? rec : otr;
        const campo = { session_start: "visitas", add_to_cart: "agregan", begin_checkout: "pagan", purchase: "compran" }[f.d[1]]; if (campo) g[campo] += f.m[0]; });
      const paginas = filas(rPag).map(f => ({ ruta: f.d[0], vistas: f.m[0], personas: f.m[1] }));
      const productos = filas(rItm).filter(f => f.d[0] && f.d[0] !== "(not set)").map(f => ({ nombre: f.d[0], agregados: f.m[0] }));
      res.status(200).json({ ok: true, rango: rango, desde: desde, totales, diario, embudo, canales, recetas: { recetas: rec, otras: otr }, paginas, productos });
    } catch (e) { res.status(200).json({ ok: false, error: String(e.message || e) }); }
    return;
  }

  res.status(400).json({ ok: false, error: "accion-desconocida" });
};
