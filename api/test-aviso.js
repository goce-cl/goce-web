// Prueba del aviso de venta: manda un correo de ejemplo (venta ficticia) a Enrique y
// Gonzalo para confirmar que la configuración de correo funciona.
// Protegido por el mismo token compartido de los otros endpoints (SYNC_TOKEN).
// Uso: POST /api/test-aviso con { "token": "..." }

const { avisarVenta } = require("../lib/aviso-venta");
const TOKEN = process.env.SYNC_TOKEN || "";

module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  // En la versión de prueba (Preview) el sitio ya está protegido por el login de Vercel,
  // así que basta con abrir /api/test-aviso. En goce.cl (Production) exige el token.
  const esPreview = process.env.VERCEL_ENV === "preview";
  if (!esPreview && req.method !== "POST") { res.status(405).json({ ok: false, error: "method" }); return; }
  try {
    const d = (typeof req.body === "string") ? JSON.parse(req.body || "{}") : (req.body || {});
    const token = d.token || (req.query && req.query.k) || "";
    if (!esPreview && (!TOKEN || token !== TOKEN)) { res.status(403).json({ ok: false }); return; }
    const r = await avisarVenta({
      order_id: "PRUEBA", detalle: "PRUEBA: Pack Gozador x1", envio: "despacho",
      nombre: "Cliente de prueba", telefono: "+56 9 0000 0000", email: "prueba@ejemplo.com",
      direccion: "Calle Falsa 123", comuna: "Vitacura", region: "Metropolitana"
    }, 17990);
    res.status(200).json(r);
  } catch (e) {
    res.status(200).json({ ok: false, error: String(e.message || e) });
  }
};
