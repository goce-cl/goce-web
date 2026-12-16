// Aviso interno de venta: manda un correo a Enrique y Gonzalo cada vez que un pedido
// queda pagado. Se envía por SMTP de Google con una contraseña de aplicación.
//
// Variables de entorno (en Vercel):
//   GMAIL_USER          cuenta que envía (ej: enrique@goce.cl o goce.salsas@gmail.com)
//   GMAIL_APP_PASSWORD  contraseña de aplicación de esa cuenta (16 letras)
//   AVISO_VENTA_PARA    opcional; destinatarios separados por coma

const USER = process.env.GMAIL_USER || "";
const PASS = (process.env.GMAIL_APP_PASSWORD || "").replace(/\s+/g, "");
const PARA = process.env.AVISO_VENTA_PARA || "enrique@goce.cl, gonzalo@goce.cl";

function clp(n) {
  return "$" + Math.round(Number(n) || 0).toLocaleString("es-CL");
}

function esc(s) {
  return String(s == null ? "" : s)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

function fechaChile(iso) {
  const d = iso ? new Date(iso) : new Date();
  return d.toLocaleString("es-CL", { timeZone: "America/Santiago", dateStyle: "short", timeStyle: "short" });
}

// pedido: fila de la tabla "pedidos" en Supabase. monto: lo que realmente pagó en MP.
async function avisarVenta(pedido, monto) {
  if (!USER || !PASS) return { ok: false, error: "faltan GMAIL_USER o GMAIL_APP_PASSWORD" };
  const p = pedido || {};
  const total = monto > 0 ? monto : p.total;
  const detalle = p.detalle || p.items || "";
  const esRetiro = p.envio === "retiro";
  const direccion = esRetiro ? "Retiro en tienda" : [p.direccion, p.comuna, p.region].filter(Boolean).join(", ");

  const filas = [
    ["Productos", detalle],
    ["Total pagado", clp(total)],
    ["Entrega", esRetiro ? "Retiro en tienda" : "Despacho a domicilio"],
    ["Cliente", p.nombre],
    ["Teléfono", p.telefono],
    ["Correo", p.email],
    ["RUT", p.rut],
    ["Dirección", direccion],
    ["Fecha", fechaChile(p.paid_at)],
    ["N° de pedido", p.order_id],
    ["Pago Mercado Pago", p.payment_id]
  ].filter(f => f[1]);

  const texto = "Nueva venta en goce.cl\n\n" + filas.map(f => f[0] + ": " + f[1]).join("\n");
  const html =
    '<div style="font-family:Arial,sans-serif;font-size:15px;color:#2a1006">' +
    '<h2 style="margin:0 0 14px">Nueva venta en goce.cl</h2>' +
    '<table cellpadding="6" style="border-collapse:collapse">' +
    filas.map(f => '<tr><td style="color:#8a5a3c"><b>' + esc(f[0]) + "</b></td><td>" + esc(f[1]) + "</td></tr>").join("") +
    "</table></div>";

  // Se carga acá adentro (no arriba) para que un problema con la librería nunca
  // impida que el webhook marque el pago y descuente stock.
  const nodemailer = require("nodemailer");
  const transport = nodemailer.createTransport({
    host: "smtp.gmail.com", port: 465, secure: true,
    auth: { user: USER, pass: PASS },
    connectionTimeout: 8000, greetingTimeout: 8000, socketTimeout: 10000
  });
  await transport.sendMail({
    from: '"GOCE ventas" <' + USER + ">",
    to: PARA,
    subject: "Nueva venta GOCE: " + clp(total) + (detalle ? " (" + detalle + ")" : ""),
    text: texto,
    html: html
  });
  return { ok: true };
}

module.exports = { avisarVenta };
