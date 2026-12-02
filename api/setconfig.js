// Sincroniza la config (ej: descuento_recuperacion) desde la pestaña "Config" de Google
// → Supabase. Lo llama el disparador del Apps Script. Mismo token que setstock/setenvios.
const SB = process.env.SUPABASE_URL || "";
const KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
const TOKEN = process.env.SYNC_TOKEN || "";

module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  if (req.method !== "POST") { res.status(405).json({ ok: false, error: "method" }); return; }
  try {
    const d = (typeof req.body === "string") ? JSON.parse(req.body || "{}") : (req.body || {});
    const token = d.token || (req.query && req.query.k) || "";
    if (!TOKEN || token !== TOKEN) { res.status(403).json({ ok: false }); return; }
    if (!SB || !KEY) { res.status(500).json({ ok: false, error: "config" }); return; }

    const config = d.config || {};
    const updated = {};
    for (const clave in config) {
      const c = String(clave).trim();
      if (!c) continue;
      const r = await fetch(SB + "/rest/v1/config?clave=eq." + encodeURIComponent(c), {
        method: "PATCH",
        headers: {
          apikey: KEY, Authorization: "Bearer " + KEY,
          "Content-Type": "application/json", Prefer: "return=minimal"
        },
        body: JSON.stringify({ valor: String(config[clave]) }),
        signal: AbortSignal.timeout(8000)
      });
      updated[c] = r.ok ? String(config[clave]) : ("err" + r.status);
    }
    res.status(200).json({ ok: true, updated });
  } catch (e) {
    res.status(200).json({ ok: false, error: String(e.message || e) });
  }
};
