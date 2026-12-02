// Stock desde Supabase (rápido y confiable). El navegador llama /api/stock y esto
// lee la tabla "stock" por la API REST de Supabase con la llave service_role (server-side).
// Devuelve el MISMO formato de siempre: { ok, stock: { suave:{...}, extrahot:{...} } }.

const SB = process.env.SUPABASE_URL || "";
const KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";

module.exports = async (req, res) => {
  try {
    const r = await fetch(SB + "/rest/v1/stock?select=id,nombre,precio,stock", {
      headers: { apikey: KEY, Authorization: "Bearer " + KEY },
      signal: AbortSignal.timeout(6000)
    });
    const rows = await r.json();
    if (!Array.isArray(rows)) { res.setHeader("Cache-Control", "no-store"); res.status(200).json({ ok: false }); return; }

    const stock = {};
    rows.forEach(row => {
      stock[row.id] = { nombre: row.nombre, precio: Number(row.precio) || 0, stock: Math.max(0, parseInt(row.stock, 10) || 0) };
    });

    // Caché corta en el CDN de Vercel (igual que antes): stock casi instantáneo y sin
    // "salto" disponible→agotado. El pago revalida el stock real, así que es seguro.
    res.setHeader("Cache-Control", "public, s-maxage=15, stale-while-revalidate=60, max-age=0");
    res.status(200).json({ ok: true, stock });
  } catch (err) {
    res.setHeader("Cache-Control", "no-store");
    res.status(200).json({ ok: false });
  }
};
