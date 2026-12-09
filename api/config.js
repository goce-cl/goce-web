// Lee la config editable (ej: descuento_recuperacion) desde Supabase.
const SB = process.env.SUPABASE_URL || "";
const KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";

module.exports = async (req, res) => {
  try {
    const r = await fetch(SB + "/rest/v1/config?select=clave,valor", {
      headers: { apikey: KEY, Authorization: "Bearer " + KEY },
      signal: AbortSignal.timeout(6000)
    });
    const rows = await r.json();
    if (!Array.isArray(rows)) { res.setHeader("Cache-Control", "no-store"); res.status(200).json({ ok: false }); return; }
    const config = {};
    // Nunca exponer públicamente claves privadas del panel (admin_*): son datos internos (ej. gastos).
    rows.forEach(x => { if (!/^admin_/.test(String(x.clave || ""))) config[x.clave] = x.valor; });
    res.setHeader("Cache-Control", "public, s-maxage=30, stale-while-revalidate=90, max-age=0");
    res.status(200).json({ ok: true, config });
  } catch (err) {
    res.setHeader("Cache-Control", "no-store");
    res.status(200).json({ ok: false });
  }
};
