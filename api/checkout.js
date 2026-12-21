// Checkout FASE 2: todo directo desde Vercel + base de datos Supabase.
//  1) guarda el pedido en Supabase (~100ms, no 4,5s como Google Sheets)
//  2) crea la preferencia de Mercado Pago (~200ms)
// Ambas cosas EN PARALELO => checkout bajo 1 segundo.
// El pago se confirma después en /api/webhook (marca pagado + descuenta stock).
//
// Respaldo: si falta algún secreto o algo falla, cae al método viejo (Apps Script)
// para no romper la tienda en vivo durante la transición.

const APPS = "https://script.google.com/macros/s/AKfycbx5ZiSJmMtZFFO2Tii167dicuyL_rt3rOWh0b0W-uKUvrEavqbu0Ajo7EmaKBndVioo/exec";
const SITE = "https://goce.cl";
const MP_TOKEN = process.env.MP_ACCESS_TOKEN || "";
const SB = process.env.SUPABASE_URL || "";
const KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";

// waitUntil deja correr una tarea EN SEGUNDO PLANO después de responder al cliente
// (Vercel mantiene viva la función hasta que termina). Así espejamos el pedido a Google
// sin frenar el checkout. Si el paquete no está, degradamos a fire-and-forget.
let waitUntil = (p) => { try { if (p && p.catch) p.catch(() => {}); } catch (e) {} };
try { const vf = require("@vercel/functions"); if (vf && vf.waitUntil) waitUntil = vf.waitUntil; } catch (e) {}

const PRECIO = 9990;
const DESCUENTO_PCT = 0.10;      // 10% al llevar 2 o más
const ENVIO_FALLBACK = 5600;
const NOMBRES = { suave: "Hot Honey Original", extrahot: "Hot Honey Extra Hot" };
// Tarifas Blue Express Talla S (origen Santiago), actualizadas 2026-10-15:
//  RM $4.200 · Centro (Atacama a Los Lagos) $5.600 · Zonas extremas $9.500.
// Atacama y Los Lagos salen $5.600 (sus ciudades principales Copiapó y Pto Montt son "centro";
// las zonas extremas de esas regiones cuestan $9.500 pero el cobro es por región).
const ENVIOS = {
  "Región de Arica y Parinacota": 9500, "Región de Tarapacá": 9500, "Región de Antofagasta": 9500,
  "Región de Atacama": 5600, "Región de Coquimbo": 5600, "Región de Valparaíso": 5600,
  "Región Metropolitana de Santiago": 4200, "Región del Libertador General Bernardo O'Higgins": 5600,
  "Región del Maule": 5600, "Región de Ñuble": 5600, "Región del Biobío": 5600,
  "Región de la Araucanía": 5600, "Región de Los Ríos": 5600, "Región de Los Lagos": 5600,
  "Región de Aysén del General Carlos Ibáñez del Campo": 9500, "Región de Magallanes y de la Antártica Chilena": 9500
};

function parseItems(str) {
  const out = [];
  String(str || "").split(",").forEach(part => {
    const kv = part.split(":");
    if (kv.length === 2 && kv[0]) { const q = parseInt(kv[1], 10) || 0; if (q > 0) out.push({ id: kv[0].trim(), qty: Math.min(6, q) }); }
  });
  return out;
}
function unidades(items) { let u = 0; items.forEach(it => { u += it.qty; }); return u; }
function computeTotal(items, envio, region, enviosMap, cupon) {
  let sub = 0, units = 0;
  items.forEach(it => { sub += PRECIO * it.qty; units += it.qty; });
  // El descuento se redondea hacia abajo a la decena para que el total termine en 0 (2 botellas = $17.990)
  const desc10 = (units >= 2) ? Math.floor(sub * DESCUENTO_PCT / 10) * 10 : 0;
  // El cupón se SUMA al 10% (decisión de Enrique, dic-2026)
  const desc = desc10 + descuentoCupon(cupon, sub, desc10);
  const map = (enviosMap && Object.keys(enviosMap).length) ? enviosMap : ENVIOS;  // ENVIOS = respaldo hardcoded
  const costoEnvio = (envio === "retiro") ? 0 : (typeof map[region] === "number" ? map[region] : ENVIO_FALLBACK);
  return sub - desc + costoEnvio;
}

// ===== CUPONES =====
// Se crean en el panel /admin (Ventas > Cupones) y viven PRIVADOS en Supabase (config, clave
// admin_cupones). El navegador solo manda el código: el % o monto SIEMPRE se lee acá.
// Cada cupón: { codigo, tipo: "pct"|"monto", valor, activo, vence: "AAAA-MM-DD"|"", maxUsos: n|0, minBotellas: n|0 }
// Los usos se cuentan con los pedidos PAGADOS que llevan la marca "cupon CODIGO" en el detalle.
function descuentoCupon(c, sub, desc10) {
  if (!c) return 0;
  const v = Number(c.valor) || 0;
  if (c.tipo === "monto") return Math.max(0, Math.min(Math.round(v), sub - desc10));
  return Math.floor(sub * Math.min(100, Math.max(0, v)) / 100 / 10) * 10;
}
function normCodigo(x) { return String(x || "").trim().toUpperCase().replace(/[^A-Z0-9_-]/g, "").slice(0, 30); }
function hoyChile() {
  try { return new Intl.DateTimeFormat("en-CA", { timeZone: "America/Santiago", year: "numeric", month: "2-digit", day: "2-digit" }).format(new Date()); }
  catch (e) { return new Date().toISOString().slice(0, 10); }
}
async function leerCupones() {
  try {
    const r = await fetch(SB + "/rest/v1/config?clave=eq.admin_cupones&select=valor", {
      headers: { apikey: KEY, Authorization: "Bearer " + KEY }, signal: AbortSignal.timeout(6000)
    });
    const rows = await r.json();
    if (Array.isArray(rows) && rows[0] && rows[0].valor) { const a = JSON.parse(rows[0].valor); return Array.isArray(a) ? a : []; }
  } catch (e) {}
  return [];
}
async function usosCupon(codigo) {
  try {
    const r = await fetch(SB + "/rest/v1/pedidos?select=order_id&estado=eq.pagado&detalle=ilike." + encodeURIComponent("*cupon " + codigo + "*"), {
      headers: { apikey: KEY, Authorization: "Bearer " + KEY }, signal: AbortSignal.timeout(6000)
    });
    const rows = await r.json();
    return Array.isArray(rows) ? rows.length : 0;
  } catch (e) { return 0; }
}
// Devuelve { ok:true, cupon } o { ok:false, error } con error = cupon_invalido | cupon_vencido | cupon_agotado | cupon_minimo
async function validarCupon(codigoRaw, items) {
  const codigo = normCodigo(codigoRaw);
  if (!codigo || !SB || !KEY) return { ok: false, error: "cupon_invalido" };
  const lista = await leerCupones();
  const c = lista.find(x => normCodigo(x.codigo) === codigo);
  if (!c || c.activo === false) return { ok: false, error: "cupon_invalido" };
  if (c.vence && String(c.vence) < hoyChile()) return { ok: false, error: "cupon_vencido" };
  const minB = parseInt(c.minBotellas, 10) || 0;
  if (minB > 0 && unidades(items) < minB) return { ok: false, error: "cupon_minimo", minBotellas: minB };
  const maxU = parseInt(c.maxUsos, 10) || 0;
  if (maxU > 0 && (await usosCupon(codigo)) >= maxU) return { ok: false, error: "cupon_agotado" };
  return { ok: true, cupon: { codigo, tipo: c.tipo === "monto" ? "monto" : "pct", valor: Number(c.valor) || 0, minBotellas: minB } };
}

// Lee las tarifas de envío en vivo (editables en la planilla "Envíos" → Supabase).
// Si falla, devuelve null y computeTotal usa el mapa ENVIOS hardcoded de respaldo.
async function leerEnvios() {
  try {
    const r = await fetch(SITE + "/api/envios", { signal: AbortSignal.timeout(4000) });
    const d = await r.json();
    if (d && d.ok && d.envios && Object.keys(d.envios).length) return d.envios;
  } catch (e) {}
  return null;
}
function tituloDe(items) { return items.map(it => (NOMBRES[it.id] || it.id) + " x" + it.qty).join(" + "); }
function detalleDe(items) { return items.map(it => (NOMBRES[it.id] || it.id) + " x" + it.qty).join(", "); }

async function crearPreferencia(orderId, titulo, total, email) {
  try {
    const body = {
      items: [{ title: "GOCE: " + titulo, quantity: 1, unit_price: total, currency_id: "CLP" }],
      external_reference: orderId,
      notification_url: SITE + "/api/webhook",   // el webhook ahora vive en Vercel (Supabase)
      back_urls: { success: SITE + "/gracias", pending: SITE + "/gracias", failure: SITE + "/?pago=fallo" },
      auto_return: "approved"
    };
    if (email) body.payer = { email: String(email) };
    const r = await fetch("https://api.mercadopago.com/checkout/preferences", {
      method: "POST",
      headers: { "Authorization": "Bearer " + MP_TOKEN, "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(15000)
    });
    const j = await r.json();
    return j.init_point || j.sandbox_init_point || null;
  } catch (e) { return null; }
}

// Guarda el pedido en Supabase (upsert por order_id). Devuelve true si OK.
async function guardarPedido(o) {
  try {
    const r = await fetch(SB + "/rest/v1/pedidos?on_conflict=order_id", {
      method: "POST",
      headers: {
        apikey: KEY, Authorization: "Bearer " + KEY,
        "Content-Type": "application/json",
        Prefer: "resolution=merge-duplicates,return=minimal"
      },
      body: JSON.stringify(o),
      signal: AbortSignal.timeout(8000)
    });
    return r.ok;
  } catch (e) { return false; }
}

// Lee stock de Supabase para el chequeo previo (rápido). Devuelve {id:stock} o null.
async function leerStock() {
  try {
    const r = await fetch(SB + "/rest/v1/stock?select=id,stock", {
      headers: { apikey: KEY, Authorization: "Bearer " + KEY },
      signal: AbortSignal.timeout(5000)
    });
    const rows = await r.json();
    if (!Array.isArray(rows)) return null;
    const m = {}; rows.forEach(x => { m[x.id] = Math.max(0, parseInt(x.stock, 10) || 0); });
    return m;
  } catch (e) { return null; }
}

module.exports = async (req, res) => {
  if (req.method !== "POST") { res.status(405).json({ ok: false, error: "method" }); return; }
  res.setHeader("Cache-Control", "no-store");
  try {
    const d = (typeof req.body === "string") ? JSON.parse(req.body || "{}") : (req.body || {});

    // Solo revisar un cupón (botón "Aplicar" del checkout): no crea pedido ni pago.
    if (d.validarCupon != null) {
      const v = await validarCupon(d.validarCupon, parseItems(String(d.items || "")));
      res.status(200).json(v); return;
    }

    const orderId = String(d.orderId || "");
    const itemsStr = String(d.items || "");
    const envio = (String(d.envio || "despacho") === "retiro") ? "retiro" : "despacho";
    const region = String(d.region || "");
    if (!orderId || !itemsStr) { res.status(200).json({ ok: false, error: "empty" }); return; }

    const items = parseItems(itemsStr);
    // Cupón: se valida de nuevo acá (puede haber vencido o agotado desde que lo aplicó).
    let cupon = null;
    if (d.cupon) {
      const v = await validarCupon(d.cupon, items);
      if (!v.ok) { res.status(200).json(v); return; }
      cupon = v.cupon;
    }
    const enviosMap = await leerEnvios();                      // tarifas en vivo (o null → respaldo)
    const total = computeTotal(items, envio, region, enviosMap, cupon);

    // ===== CAMINO RÁPIDO: Supabase + Mercado Pago (si están los secretos) =====
    if (MP_TOKEN && SB && KEY) {
      const pedido = {
        order_id: orderId, detalle: detalleDe(items) + (cupon ? " · cupon " + cupon.codigo : ""), items: itemsStr, envio: envio, total: total,
        estado: "pendiente", nombre: d.nombre || "", rut: d.rut || "", telefono: d.telefono || "",
        email: d.email || "", direccion: d.direccion || "", comuna: d.comuna || "", region: region
      };

      // Las tres cosas AL MISMO TIEMPO (no en fila): stock + guardar pedido + crear pago.
      const stockPromise = leerStock();
      const guardarPromise = guardarPedido(pedido);
      const prefPromise = crearPreferencia(orderId, tituloDe(items), total, d.email);
      const [stockMap, , initPoint] = await Promise.all([stockPromise, guardarPromise, prefPromise]);

      // Espejo a Google (fila "pendiente" para el WhatsApp de recuperación de Enrique).
      // EN SEGUNDO PLANO (waitUntil) → no frena la respuesta al cliente. Al pagar, el
      // webhook marca esa misma fila como "pagado".
      const crearGoogle = new URLSearchParams({
        accion: "crear", orderId, items: itemsStr, envio, total: String(total),
        nombre: d.nombre || "", rut: d.rut || "", telefono: d.telefono || "", email: d.email || "",
        direccion: d.direccion || "", comuna: d.comuna || "", region: region
      });
      waitUntil(fetch(APPS, { method: "POST", body: crearGoogle, signal: AbortSignal.timeout(20000) }).catch(() => {}));

      // Si alcanzamos a ver que ya no hay stock, no dejamos avanzar el pago.
      if (stockMap) {
        const need = {}; items.forEach(it => { need[it.id] = (need[it.id] || 0) + it.qty; });
        for (const id in need) {
          const have = (typeof stockMap[id] === "number") ? stockMap[id] : 0;
          if (have < need[id]) { res.status(200).json({ ok: false, error: "sold_out" }); return; }
        }
      }

      if (initPoint) { res.status(200).json({ ok: true, initPoint }); return; }
      // Con cupón NO caemos al respaldo viejo: ese no conoce cupones y cobraría sin descuento.
      if (cupon) { res.status(200).json({ ok: false, error: "server" }); return; }
      // Si MP falló, caemos al respaldo de abajo.
    }

    // ===== RESPALDO (método viejo): todo vía Apps Script =====
    const crear = new URLSearchParams({
      accion: "crear", orderId, items: itemsStr, envio, total: String(total),
      nombre: d.nombre || "", rut: d.rut || "", telefono: d.telefono || "", email: d.email || "",
      direccion: d.direccion || "", comuna: d.comuna || "", region: region
    });
    await fetch(APPS, { method: "POST", body: crear }).catch(() => {});
    const payUrl = APPS + "?action=pay&orderId=" + encodeURIComponent(orderId) +
                   "&items=" + encodeURIComponent(itemsStr) + "&envio=" + encodeURIComponent(envio) +
                   "&region=" + encodeURIComponent(region);
    const r = await fetch(payUrl);
    const text = await r.text();
    let out; try { out = JSON.parse(text); } catch (e) { out = { ok: false, error: "parse" }; }
    res.status(200).json(out);
  } catch (err) {
    res.status(200).json({ ok: false, error: "server" });
  }
};
