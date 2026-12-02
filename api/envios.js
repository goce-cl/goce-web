// Tarifas de envío desde Supabase (editables por Enrique en la planilla "Envíos").
// El navegador y el checkout llaman /api/envios → { ok, envios: { "Región ...": 4200, ... } }.
const SB = process.env.SUPABASE_URL || "";
const KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";

module.exports = async (req, res) => {
  try {
    const r = await fetch(SB + "/rest/v1/envios?select=region,tarifa", {
      headers: { apikey: KEY, Authorization: "Bearer " + KEY },
      signal: AbortSignal.timeout(6000)
    });
    const rows = await r.json();
    if (!Array.isArray(rows)) { res.setHeader("Cache-Control", "no-store"); res.status(200).json({ ok: false }); return; }
    const envios = {};
    rows.forEach(x => { envios[x.region] = Math.max(0, parseInt(x.tarifa, 10) || 0); });
    // Caché corta en CDN: rápido, y un cambio de tarifa en la planilla se refleja en ~30s.
    res.setHeader("Cache-Control", "public, s-maxage=30, stale-while-revalidate=90, max-age=0");
    res.status(200).json({ ok: true, envios });
  } catch (err) {
    res.setHeader("Cache-Control", "no-store");
    res.status(200).json({ ok: false });
  }
};
