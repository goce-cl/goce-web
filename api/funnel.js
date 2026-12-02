// Datos del embudo: el panel /stats llama a /api/funnel (mismo dominio) y esta
// función pide al Apps Script los conteos agregados (sin datos de clientes).

const APPS = "https://script.google.com/macros/s/AKfycbx5ZiSJmMtZFFO2Tii167dicuyL_rt3rOWh0b0W-uKUvrEavqbu0Ajo7EmaKBndVioo/exec";

module.exports = async (req, res) => {
  try {
    const days = (req.query && req.query.days) ? "&days=" + encodeURIComponent(req.query.days) : "";
    const r = await fetch(APPS + "?action=funnel" + days);
    const text = await r.text();
    let out; try { out = JSON.parse(text); } catch (e) { out = { ok: false }; }
    res.setHeader("Cache-Control", "public, s-maxage=60, stale-while-revalidate=300, max-age=0");
    res.status(200).json(out);
  } catch (err) {
    res.status(200).json({ ok: false });
  }
};
