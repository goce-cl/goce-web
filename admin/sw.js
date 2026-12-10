/* GOCE Admin — service worker (PWA offline shell).
   OJO privacidad/seguridad: NUNCA se cachea /api/ (datos token-gated del negocio).
   Solo se cachea el "cascarón" (HTML + íconos + manifest) para que abra sin conexión. */
const CACHE = "goce-admin-v2";
const SHELL = [
  "/admin",
  "/admin/manifest.webmanifest",
  "/admin/icons/icon-192.png",
  "/admin/icons/icon-512.png",
  "/admin/icons/icon-maskable-512.png",
  "/admin/icons/apple-touch-icon.png"
];

self.addEventListener("install", function(e){
  e.waitUntil(
    caches.open(CACHE).then(function(c){ return c.addAll(SHELL).catch(function(){}); })
      .then(function(){ return self.skipWaiting(); })
  );
});

self.addEventListener("activate", function(e){
  e.waitUntil(
    caches.keys().then(function(ks){
      return Promise.all(ks.map(function(k){ if(k !== CACHE) return caches.delete(k); }));
    }).then(function(){ return self.clients.claim(); })
  );
});

self.addEventListener("fetch", function(e){
  var req = e.request;
  if(req.method !== "GET") return;
  var url;
  try { url = new URL(req.url); } catch(err){ return; }
  if(url.origin !== self.location.origin) return;         // no tocar terceros
  if(url.pathname.indexOf("/api/") === 0) return;         // la API SIEMPRE a la red (nunca cache)

  // El panel (navegación): red primero, y si no hay conexión, el cascarón guardado.
  if(req.mode === "navigate"){
    e.respondWith(
      fetch(req).then(function(r){
        var copy = r.clone(); caches.open(CACHE).then(function(c){ c.put("/admin", copy); });
        return r;
      }).catch(function(){ return caches.match("/admin"); })
    );
    return;
  }

  // Íconos y manifest del panel: cache primero (rápido), red de respaldo.
  if(url.pathname.indexOf("/admin/") === 0){
    e.respondWith(
      caches.match(req).then(function(hit){
        return hit || fetch(req).then(function(r){
          var copy = r.clone(); caches.open(CACHE).then(function(c){ c.put(req, copy); });
          return r;
        });
      })
    );
  }
});
