// "Completar mi compra" (recuperación de carrito). El botón del correo de recuperación
// apunta acá: goce.cl/api/recuperar?o=<orderId>. Busca el pedido pendiente, aplica el
// % de descuento (editable en la planilla → Supabase config), crea un pago NUEVO de
// Mercado Pago con ese total y redirige directo a pagar. El % NUNCA viene de la URL
// (se lee de Supabase), así que no se puede trucar.

const MP_TOKEN = process.env.MP_ACCESS_TOKEN || "";
const SB = process.env.SUPABASE_URL || "";
const KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
const SITE = "https://goce.cl";

const PRECIO = 9990;
const ENVIO_FALLBACK = 5600;
const NOMBRES = { suave: "Hot Honey Original", extrahot: "Hot Honey Extra Hot" };

function parseItems(str) {
  const out = [];
  String(str || "").split(",").forEach(part => {
    const kv = part.split(":");
    if (kv.length === 2 && kv[0]) { const q = parseInt(kv[1], 10) || 0; if (q > 0) out.push({ id: kv[0].trim(), qty: Math.min(6, q) }); }
  });
  return out;
}
const H = () => ({ apikey: KEY, Authorization: "Bearer " + KEY });
const goTo = (res, url) => { res.statusCode = 302; res.setHeader("Location", url); res.setHeader("Cache-Control", "no-store"); res.end(); };

async function crearPreferencia(orderId, titulo, total, email) {
  const body = {
    items: [{ title: "GOCE: " + titulo, quantity: 1, unit_price: total, currency_id: "CLP" }],
    external_reference: orderId,
    notification_url: SITE + "/api/webhook",
    back_urls: { success: SITE + "/gracias", pending: SITE + "/gracias", failure: SITE + "/?pago=fallo" },
    auto_return: "approved"
  };
  if (email) body.payer = { email: String(email) };
  const r = await fetch("https://api.mercadopago.com/checkout/preferences", {
    method: "POST",
    headers: { "Authorization": "Bearer " + MP_TOKEN, "Content-Type": "application/json" },
    body: JSON.stringify(body), signal: AbortSignal.timeout(15000)
  });
  const j = await r.json();
  return j.init_point || j.sandbox_init_point || null;
}

module.exports = async (req, res) => {
  const orderId = String((req.query && req.query.o) || "");
  if (!orderId || !MP_TOKEN || !SB || !KEY) { goTo(res, SITE); return; }
  try {
    // 1) Pedido
    const or = await fetch(SB + "/rest/v1/pedidos?order_id=eq." + encodeURIComponent(orderId) + "&select=*", { headers: H(), signal: AbortSignal.timeout(6000) });
    const rows = await or.json();
    const order = Array.isArray(rows) && rows[0];
    if (!order) { goTo(res, SITE); return; }
    if (String(order.estado).toLowerCase() === "pagado") { goTo(res, SITE + "/gracias?ya=1"); return; }

    // 2) Descuento: SOLO si el pedido tiene 24h+ de antigüedad. Así el recordatorio
    //    (que se manda a las ~3h) lleva a precio COMPLETO, y el descuento recién aplica
    //    pasadas 24h. El % sale de Supabase config (editable en la planilla). Es seguro:
    //    el cliente no puede "envejecer" su pedido, la fecha está en la base.
    let desc = 0;
    const creado = order.created_at ? new Date(order.created_at).getTime() : 0;
    const edadH = creado ? (Date.now() - creado) / 3600000 : 0;
    if (edadH >= 24) {
      try {
        const cr = await fetch(SB + "/rest/v1/config?clave=eq.descuento_recuperacion&select=valor", { headers: H(), signal: AbortSignal.timeout(4000) });
        const cfg = await cr.json();
        desc = parseInt(cfg && cfg[0] && cfg[0].valor, 10);
      } catch (e) {}
      if (isNaN(desc) || desc < 0) desc = 0;
      if (desc > 50) desc = 50;
    }

    // 3) Envío (tarifas en vivo)
    let env = {};
    try { const er = await fetch(SITE + "/api/envios", { signal: AbortSignal.timeout(4000) }); const ed = await er.json(); if (ed && ed.ok) env = ed.envios || {}; } catch (e) {}

    // 4) Total con descuento
    const items = parseItems(order.items);
    if (!items.length) { goTo(res, SITE + "/#productos"); return; }
    let sub = 0; items.forEach(it => { sub += PRECIO * it.qty; });
    const descMonto = Math.round(sub * desc / 100);
    const costoEnvio = (order.envio === "retiro") ? 0 : (typeof env[order.region] === "number" ? env[order.region] : ENVIO_FALLBACK);
    const total = sub - descMonto + costoEnvio;

    // 5) Guardar el nuevo total en el pedido (para que cuadre la contabilidad)
    fetch(SB + "/rest/v1/pedidos?order_id=eq." + encodeURIComponent(orderId), {
      method: "PATCH",
      headers: Object.assign(H(), { "Content-Type": "application/json", Prefer: "return=minimal" }),
      body: JSON.stringify({ total: total }), signal: AbortSignal.timeout(6000)
    }).catch(() => {});

    // 6) Crear pago y redirigir
    const titulo = items.map(it => (NOMBRES[it.id] || it.id) + " x" + it.qty).join(" + ") + (desc > 0 ? (" (" + desc + "% off)") : "");
    const initPoint = await crearPreferencia(orderId, titulo, total, order.email);
    goTo(res, initPoint || (SITE + "/#productos"));
  } catch (err) {
    goTo(res, SITE);
  }
};
