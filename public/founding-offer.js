/* Founding-member offer on the pricing page: shown only while places are
   left, with the live count from /api/offer. Nothing here sets a price; the
   server applies the founding coupon to annual checkouts while it is open. */
(function () {
  "use strict";
  var box = document.getElementById("founding");
  if (!box || !window.fetch) return;
  fetch("/api/offer", { credentials: "same-origin" })
    .then(function (r) { return r.ok ? r.json() : null; })
    .then(function (o) {
      if (!o || !o.open || !(o.remaining > 0)) return;
      function set(key, text) {
        Array.prototype.forEach.call(document.querySelectorAll('[data-offer="' + key + '"]'), function (el) { el.textContent = text; });
      }
      set("remaining", String(o.remaining));
      set("seats", String(o.seats));
      set("price", o.price);
      set("regular", o.regular);
      set("ends", o.endsLabel);
      var fill = box.querySelector('[data-offer="fill"]');
      if (fill) fill.style.width = Math.max(4, Math.min(100, (o.seats - o.remaining) / o.seats * 100)) + "%";
      var link = document.querySelector('[data-offer="annual-link"]');
      if (link) link.textContent = "Or start with yearly billing: " + o.price + " a year as a founding member";
      box.hidden = false;
      if (location.hash === "#founding") box.scrollIntoView({ block: "center" });
    })
    .catch(function () {});
})();
