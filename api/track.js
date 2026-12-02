// Registro de eventos del embudo — PAUSADO temporalmente.
// El guardado en Google Apps Script se cuelga (HTTP 400) y comparte script con los
// pagos, así que por ahora NO reenviamos a Apps Script para no consumir su cuota.
// El navegador sigue llamando aquí (fire-and-forget); respondemos 204 al instante.
// Cuando tengamos un destino confiable para los eventos, se reactiva el reenvío.

module.exports = async (req, res) => {
  res.status(204).end();
};
