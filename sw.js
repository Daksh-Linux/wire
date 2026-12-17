// wire service worker. Bump CACHE whenever this file's behavior changes -
// that's what forces every installed client to pick up the new version.
var CACHE = "wire-v2";
var SHELL = ["/manifest.json", "/icons/192.png", "/icons/512.png"];

self.addEventListener("install", function (event) {
  event.waitUntil(
    caches.open(CACHE).then(function (cache) {
      return cache.addAll(SHELL);
    }).then(function () {
      return self.skipWaiting();
    })
  );
});

self.addEventListener("activate", function (event) {
  event.waitUntil(
    caches.keys().then(function (keys) {
      return Promise.all(
        keys.filter(function (key) { return key !== CACHE; })
            .map(function (key) { return caches.delete(key); })
      );
    }).then(function () {
      return self.clients.claim();
    })
  );
});

self.addEventListener("fetch", function (event) {
  var url = new URL(event.request.url);

  // API calls always go to the network, live data is never cached
  if (url.pathname.startsWith("/api/")) {
    return;
  }

  // the app shell HTML: try the network first so code changes show up
  // immediately, fall back to the cached copy only if offline
  if (url.pathname === "/" || url.pathname === "/index.html") {
    event.respondWith(
      fetch(event.request).then(function (res) {
        var copy = res.clone();
        caches.open(CACHE).then(function (cache) { cache.put(event.request, copy); });
        return res;
      }).catch(function () {
        return caches.match(event.request);
      })
    );
    return;
  }

  // everything else (icons, manifest): cache-first, network as a fallback
  event.respondWith(
    caches.match(event.request).then(function (cached) {
      return cached || fetch(event.request);
    })
  );
});

// Wakes this service worker even when no wire tab is open. All this can do
// is show a system notification - there's no document/DOM here, so there's
// no way to actually save a file to disk from this handler. Tapping the
// notification (below) is what opens wire and lets the existing
// auto-receive logic take it from there.
self.addEventListener("push", function (event) {
  var data = {};
  try { data = event.data.json(); } catch (e) {}
  var title = data.title || "wire";
  var body = data.body || "New transfer waiting";
  event.waitUntil(
    self.registration.showNotification(title, {
      body: body,
      icon: "/icons/192.png",
      badge: "/icons/192.png",
      tag: "wire-transfer", // collapses multiple pending notifications into one
    })
  );
});

self.addEventListener("notificationclick", function (event) {
  event.notification.close();
  event.waitUntil(
    clients.matchAll({type: "window", includeUncontrolled: true}).then(function (list) {
      for (var i = 0; i < list.length; i++) {
        if ("focus" in list[i]) return list[i].focus();
      }
      if (clients.openWindow) return clients.openWindow("/");
    })
  );
});
