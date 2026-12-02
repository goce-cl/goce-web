// Sincroniza las tarifas de envío desde la planilla "Envíos" de Google → Supabase.
// Lo llama el disparador del Apps Script cuando Enrique edita la pestaña "Envíos".
// Mismo token compartido que setstock (no expone la llave de Supabase a Google).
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

    const envios = d.envios || {};
    const updated = {};
    for (const region in envios) {
      const reg = String(region).trim();
      if (!reg) continue;
      const t = Math.max(0, parseInt(envios[region], 10) || 0);
      const r = await fetch(SB + "/rest/v1/envios?region=eq." + encodeURIComponent(reg), {
        method: "PATCH",
        headers: {
          apikey: KEY, Authorization: "Bearer " + KEY,
          "Content-Type": "application/json", Prefer: "return=minimal"
        },
        body: JSON.stringify({ tarifa: t }),
        signal: AbortSignal.timeout(8000)
      });
      updated[reg] = r.ok ? t : ("err" + r.status);
    }
    res.status(200).json({ ok: true, updated });
  } catch (e) {
    res.status(200).json({ ok: false, error: String(e.message || e) });
  }
};
