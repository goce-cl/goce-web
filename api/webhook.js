// Webhook de Mercado Pago (FASE 2, sobre Supabase).
// MP avisa acá cuando hay un pago. Nosotros: consultamos el pago real en MP,
// y si está aprobado marcamos el pedido como "pagado" y descontamos stock.
// Es IDEMPOTENTE: aunque MP avise varias veces, se procesa una sola vez.

const { avisarVenta } = require("../lib/aviso-venta");

const MP_TOKEN = process.env.MP_ACCESS_TOKEN || "";
const SB = process.env.SUPABASE_URL || "";
const KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
const APPS = "https://script.google.com/macros/s/AKfycbx5ZiSJmMtZFFO2Tii167dicuyL_rt3rOWh0b0W-uKUvrEavqbu0Ajo7EmaKBndVioo/exec";

// Marca como "pagado" en la planilla de Google la MISMA fila pendiente que se creó al
// hacer checkout (para Enrique). Reusa el webhook que YA existe en Apps Script (busca el
// pedido por orderId y lo marca pagado) → no hace falta tocar el Apps Script. Va después
// del pago, fuera del camino del cliente. Best-effort: la verdad vive en Supabase.
async function marcarPagadoGoogle(orderId, paymentId, monto) {
  try {
    // Vercel YA verificó el pago. Le pasamos a Google el orderId directo para que marque
    // esa fila como pagada y descuente stock, SIN que Google tenga que re-verificar con el
    // token de MP (que se rompe). El POST lleva body (Google rechaza POST vacíos con 411).
    // Pasamos también el MONTO real pagado para que la planilla muestre lo exacto.
    const body = new URLSearchParams({
      accion: "marcarpagado", orderId: String(orderId || ""), paymentId: String(paymentId || "")
    });
    if (monto > 0) body.set("total", String(monto));
    await fetch(APPS, { method: "POST", body, signal: AbortSignal.timeout(15000) });
  } catch (e) {}
}

function parseItems(str) {
  const out = [];
  String(str || "").split(",").forEach(part => {
    const kv = part.split(":");
    if (kv.length === 2 && kv[0]) { const q = parseInt(kv[1], 10) || 0; if (q > 0) out.push({ id: kv[0].trim(), qty: Math.min(6, q) }); }
  });
  return out;
}

async function getPaymentId(req) {
  const q = req.query || {};
  let id = q["data.id"] || q.id || null;
  if (!id && req.body) {
    try {
      const b = (typeof req.body === "string") ? JSON.parse(req.body || "{}") : req.body;
      if (b && b.data && b.data.id) id = b.data.id;
      else if (b && b.id) id = b.id;
    } catch (e) {}
  }
  return id ? String(id) : null;
}

async function descontar(id, qty) {
  try {
    await fetch(SB + "/rest/v1/rpc/descontar_stock", {
      method: "POST",
      headers: { apikey: KEY, Authorization: "Bearer " + KEY, "Content-Type": "application/json" },
      body: JSON.stringify({ p_id: id, p_qty: qty }),
      signal: AbortSignal.timeout(6000)
    });
  } catch (e) {}
}

// Prueba del aviso de venta (venta ficticia). Va dentro del webhook porque el plan
// Hobby de Vercel permite máximo 12 funciones.
//  - Versión de prueba (Preview, protegida por el login de Vercel): abrir /api/webhook?prueba=aviso
//  - goce.cl: POST /api/webhook?prueba=aviso con { "token": SYNC_TOKEN }
async function pruebaAviso(req, res) {
  const esPreview = process.env.VERCEL_ENV === "preview";
  if (!esPreview) {
    const d = (typeof req.body === "string") ? (() => { try { return JSON.parse(req.body || "{}"); } catch (e) { return {}; } })() : (req.body || {});
    const TOKEN = process.env.SYNC_TOKEN || "";
    if (req.method !== "POST" || !TOKEN || d.token !== TOKEN) { res.status(403).json({ ok: false }); return; }
  }
  try {
    const r = await avisarVenta({
      order_id: "PRUEBA", detalle: "PRUEBA: Pack Gozador x1", envio: "despacho",
      nombre: "Cliente de prueba", telefono: "+56 9 0000 0000", email: "prueba@ejemplo.com",
      direccion: "Calle Falsa 123", comuna: "Vitacura", region: "Metropolitana"
    }, 17990);
    res.status(200).json(r);
  } catch (e) {
    res.status(200).json({ ok: false, error: String(e.message || e) });
  }
}

module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  if (req.query && req.query.prueba === "aviso") { await pruebaAviso(req, res); return; }
  try {
    const paymentId = await getPaymentId(req);
    if (!paymentId) { res.status(200).send("sin id"); return; }
    if (!MP_TOKEN || !SB || !KEY) { res.status(200).send("config"); return; }

    // 1) Consultar el pago real en Mercado Pago
    const pr = await fetch("https://api.mercadopago.com/v1/payments/" + encodeURIComponent(paymentId), {
      headers: { Authorization: "Bearer " + MP_TOKEN },
      signal: AbortSignal.timeout(10000)
    });
    const pay = await pr.json();
    if (!pay || pay.status !== "approved" || !pay.external_reference) { res.status(200).send("ok"); return; }
    const orderId = String(pay.external_reference);
    const monto = Math.round(Number(pay.transaction_amount) || 0);  // lo que realmente pagó

    // 2) Marcar pagado SOLO si aún no lo está (idempotente y atómico a nivel de fila).
    //    Si devuelve una fila => fuimos los primeros => descontamos stock.
    //    Si devuelve vacío => ya estaba pagado (o no existe) => no tocamos stock.
    const patch = await fetch(
      SB + "/rest/v1/pedidos?order_id=eq." + encodeURIComponent(orderId) + "&estado=neq.pagado",
      {
        method: "PATCH",
        headers: {
          apikey: KEY, Authorization: "Bearer " + KEY,
          "Content-Type": "application/json", Prefer: "return=representation"
        },
        body: JSON.stringify(monto > 0
          ? { estado: "pagado", payment_id: String(paymentId), paid_at: new Date().toISOString(), total: monto }
          : { estado: "pagado", payment_id: String(paymentId), paid_at: new Date().toISOString() }),
        signal: AbortSignal.timeout(8000)
      }
    );
    const rows = await patch.json();
    if (Array.isArray(rows) && rows.length > 0) {
      // Primera vez que se marca pagado => descontar stock en Supabase.
      const demand = {};
      parseItems(rows[0].items).forEach(it => { demand[it.id] = (demand[it.id] || 0) + it.qty; });
      await Promise.all(Object.keys(demand).map(id => descontar(id, demand[id])));
      // Aviso por correo a Enrique y Gonzalo (una sola vez por venta). Si falla, no
      // afecta el pago ni el stock.
      try { await avisarVenta(rows[0], monto); } catch (e) {}
    }

    // Marcar pagado en Google (idempotente en Apps Script: si ya está, no hace nada).
    // Se llama siempre que el pago esté aprobado, así los reintentos de MP también
    // alcanzan a actualizar Google aunque Supabase ya estuviera marcado.
    await marcarPagadoGoogle(orderId, paymentId, monto);

    res.status(200).send("ok");
  } catch (err) {
    // Respondemos 200 igual para que MP no reintente en loop; el pago queda registrado en MP.
    res.status(200).send("ok");
  }
};
