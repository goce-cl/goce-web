// Sincroniza el stock desde la planilla de Google → Supabase (la web lee de Supabase).
// Lo llama un disparador (trigger) del Apps Script cada vez que Enrique edita la pestaña
// "Stock". Protegido por un token compartido (no expone la llave de Supabase a Google).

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

    const stock = d.stock || {};
    const updated = {};
    for (const id in stock) {
      const n = Math.max(0, parseInt(stock[id], 10) || 0);
      const r = await fetch(SB + "/rest/v1/stock?id=eq." + encodeURIComponent(id), {
        method: "PATCH",
        headers: {
          apikey: KEY, Authorization: "Bearer " + KEY,
          "Content-Type": "application/json", Prefer: "return=minimal"
        },
        body: JSON.stringify({ stock: n }),
        signal: AbortSignal.timeout(8000)
      });
      updated[id] = r.ok ? n : ("err" + r.status);
    }
    res.status(200).json({ ok: true, updated });
  } catch (e) {
    res.status(200).json({ ok: false, error: String(e.message || e) });
  }
};
