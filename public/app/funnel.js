/* ═══════════════════════════════════════════════════════════════════════════
   Funnel: the owner's private view of where visitors come from and how many
   sign up, start a trial and pay. /admin/funnel

   Opens with the admin secret (typed here, sent once, never stored in the
   browser); the server keeps an admin flag on the session after that.
   ═══════════════════════════════════════════════════════════════════════════ */
(function () {
  "use strict";
  var IL = window.IL, h = IL.h;
  var days = 30;
  try { days = Number(sessionStorage.getItem("il-funnel-days")) || 30; } catch (_) {}

  function main() { return document.getElementById("main"); }
  function int(v) { return Number(v || 0).toLocaleString("en-US"); }
  function rate(a, b) { return b > 0 ? (a / b * 100).toFixed(a / b >= 0.1 ? 0 : 1) + "%" : "—"; }

  function login(msg) {
    main().innerHTML =
      '<div class="dh"><div><h1 class="dh-t">Funnel</h1><p class="muted">Private to the site owner.</p></div></div>' +
      '<section class="card" style="max-width:460px"><h2 class="card-t">Open the funnel</h2>' +
        '<p class="muted" style="font-size:13.5px">Type the admin secret (the <code>ADMIN_SECRET</code> value in Render). It is sent once and not saved in this browser.</p>' +
        '<label class="field">Admin secret<input class="input" type="password" id="fn-secret" autocomplete="off" spellcheck="false"></label>' +
        '<p class="note" id="fn-msg" role="status">' + h(msg || "") + '</p>' +
        '<div class="row"><button class="btn primary" type="button" id="fn-go">Open</button></div></section>';
    var input = document.getElementById("fn-secret"), go = document.getElementById("fn-go");
    function submit() {
      go.disabled = true;
      IL.api("/api/admin/login", { method: "POST", body: { secret: input.value } }).then(function (r) {
        input.value = "";
        go.disabled = false;
        if (r.ok) load(); else document.getElementById("fn-msg").textContent = (r.data && r.data.error) || "That did not work.";
      });
    }
    go.addEventListener("click", submit);
    input.addEventListener("keydown", function (e) { if (e.key === "Enter") submit(); });
    input.focus();
  }

  function load() {
    main().innerHTML = '<div class="sk" style="height:84px;border-radius:14px"></div><div class="sk" style="height:420px;border-radius:14px"></div>';
    IL.api("/api/admin/funnel?days=" + days, { fresh: true }).then(function (r) {
      if (r.status === 403) return login();
      if (!r.ok || !r.data) { main().innerHTML = '<section class="card"><p class="muted">' + h((r.data && r.data.error) || "The funnel could not be loaded.") + "</p></section>"; return; }
      render(r.data);
    });
  }

  function step(label, value, from, fromLabel) {
    return '<div class="fn-step"><span class="k">' + h(label) + '</span><span class="v num">' + int(value) + "</span>" +
      (fromLabel ? '<span class="fn-rate">' + rate(value, from) + " of " + h(fromLabel) + "</span>" : '<span class="fn-rate">&nbsp;</span>') + "</div>";
  }
  function bars(list) {
    var max = Math.max.apply(null, list.map(function (x) { return x.v; }).concat([1]));
    return '<div class="fn-bars">' + list.map(function (x) {
      return '<div class="fn-bar"><span>' + h(x.k) + '</span><div class="fn-track"><i style="width:' + Math.max(x.v ? 1.5 : 0, x.v / max * 100) + '%"></i></div><b class="num">' + int(x.v) + "</b></div>";
    }).join("") + "</div>";
  }
  function table(head, rows, empty) {
    if (!rows.length) return '<p class="muted" style="font-size:13.5px;padding:0 20px 16px">' + h(empty) + "</p>";
    return '<div class="tbl-wrap"><table class="tbl"><thead><tr>' + head.map(function (x, i) { return "<th" + (i ? "" : ' style="text-align:left"') + ">" + h(x) + "</th>"; }).join("") + "</tr></thead><tbody>" +
      rows.map(function (r) { return "<tr>" + r.map(function (c, i) { return i ? '<td class="num">' + c + "</td>" : '<td style="text-align:left;font-family:var(--sans)">' + c + "</td>"; }).join("") + "</tr>"; }).join("") + "</tbody></table></div>";
  }

  /* New accounts in the period, and how far each got. */
  var STEP_NAMES = ["", "Experience", "Company", "Grades", "Exercise", "Valuation", "Watchlist", "What's next"];
  function activation(a) {
    var s = a.signups;
    return '<section class="card"><h2 class="card-t">Activation: accounts created in this period</h2><div class="fn-steps">' +
        step("Sign-ups", s) + step("Started the walkthrough", a.started, s, "sign-ups") + step("Finished it", a.completed, s, "sign-ups") +
        step("Looked at a company", a.analysed, s, "sign-ups") + step("Followed a company", a.watchlist, s, "sign-ups") +
        step("Started a trial", a.trials, s, "sign-ups") + step("Paying", a.paying, s, "sign-ups") +
      "</div>" +
      (a.steps && a.steps.length ? bars(a.steps.map(function (x) { return { k: (STEP_NAMES[x.step] || "Step " + x.step), v: x.n }; })) : "") +
      '<p class="note">' + int(a.skipped) + " skipped the walkthrough. “Looked at a company” means they opened at least one research page. The bars show how many people reached each step of the walkthrough.</p></section>";
  }

  function render(d) {
    var f = d.funnel, now = d.now, o = d.offer;
    var daily = (d.daily || []).slice(-21);
    var dmax = Math.max.apply(null, daily.map(function (x) { return Number(x.visitors || 0); }).concat([1]));
    main().innerHTML =
      '<div class="dh"><div><h1 class="dh-t">Funnel</h1><p class="muted">Where visitors come from, and how many sign up, start a trial and pay. Sources are tracked from ' + h(IL.fmt.date(d.trackingSince)) + '; older accounts show as “before tracking”.</p></div>' +
        '<div class="row wrap"><div class="seg" role="group" aria-label="Period" id="fn-days">' + [7, 30, 90, 365].map(function (n) { return '<button type="button" data-d="' + n + '" aria-pressed="' + (n === d.days) + '">' + (n === 365 ? "Year" : n + " days") + "</button>"; }).join("") + "</div>" +
        '<button class="btn sm ghost" type="button" id="fn-out">Sign out of admin</button></div></div>' +

      '<section class="card"><h2 class="card-t">Last ' + (d.days === 365 ? "year" : d.days + " days") + '</h2><div class="fn-steps">' +
        step("Visitors", f.visitors) + step("Sign-ups", f.signups, f.visitors, "visitors") + step("Trials started", f.trials, f.signups, "sign-ups") + step("Became paying", f.becamePaying, f.trials, "trials") +
      "</div>" + bars([{ k: "Visitors", v: f.visitors }, { k: "Sign-ups", v: f.signups }, { k: "Trials", v: f.trials }, { k: "Paying", v: f.becamePaying }]) +
      '<p class="note">A visitor is one browser in one day. “Became paying” counts trials that turned into a paid subscription in this period.' + (f.foundingTrials ? " " + int(f.foundingTrials) + " of the trials were founding members." : "") + "</p></section>" +

      (d.activation ? activation(d.activation) : "") +

      '<div class="grid-2">' +
        '<section class="card"><h2 class="card-t">Right now</h2>' +
          '<div class="stat"><span class="k">Paying Pro</span><span class="v num">' + int(now.pro) + "</span></div>" +
          '<div class="stat"><span class="k">On a free trial</span><span class="v num">' + int(now.trial) + "</span></div>" +
          '<div class="stat"><span class="k">Free accounts</span><span class="v num">' + int(now.free) + "</span></div>" +
          '<div class="stat"><span class="k">Founding members</span><span class="v num">' + int(now.founding) + "</span></div>" +
          (o ? '<p class="note">Founding offer: ' + (o.open ? int(o.remaining) + " of " + int(o.seats) + " places left at " + h(o.price) + " a year, until " + h(o.endsLabel) + "." : "closed.") + "</p>" : "") +
        "</section>" +
        '<section class="card"><h2 class="card-t">Visitors each day</h2>' +
          (daily.length ? '<div class="fn-days" role="img" aria-label="Visitors per day">' + daily.map(function (x) {
            var v = Number(x.visitors || 0);
            return '<div class="fn-day" title="' + h(x.day + ": " + v + " visitors, " + (x.signups || 0) + " sign-ups, " + (x.trials || 0) + " trials") + '"><i style="height:' + Math.max(v ? 3 : 0, v / dmax * 100) + '%"></i></div>';
          }).join("") + '</div><p class="note">' + h(daily[0].day) + " to " + h(daily[daily.length - 1].day) + ". Hover a day for its sign-ups and trials.</p>"
            : '<p class="muted" style="font-size:13.5px">No visits recorded yet. They start with this update.</p>') +
        "</section>" +
      "</div>" +

      '<section class="card flush"><div class="card-h"><h2 class="card-t">By source</h2><span class="card-sub">Where each person first came from</span></div>' +
        table(["Source", "Visitors", "Sign-ups", "Trials", "Paying now", "Visitor → sign-up"], (d.sources || []).map(function (s) {
          return [h(s.source), int(s.visitors), int(s.signups), int(s.trials), int(s.paying), s.visitors ? rate(s.signups, s.visitors) : "—"];
        }), "No sources yet.") + "</section>" +

      '<div class="grid-2">' +
        '<section class="card flush"><div class="card-h"><h2 class="card-t">Campaigns</h2><span class="card-sub">Links tagged ?c= or utm_campaign</span></div>' +
          table(["Campaign", "Source", "Visitors"], (d.campaigns || []).map(function (c) { return [h(c.campaign), h(c.src || ""), int(c.visitors)]; }), "No tagged links yet.") + "</section>" +
        '<section class="card flush"><div class="card-h"><h2 class="card-t">First pages</h2><span class="card-sub">Where new visitors land</span></div>' +
          table(["Page", "New visitors"], (d.landings || []).map(function (l) { return [h(l.path || "/"), int(l.n)]; }), "No visits yet.") + "</section>" +
      "</div>" +

      '<section class="card"><h2 class="card-t">Tagging your links</h2><p class="muted" style="font-size:13.5px;line-height:1.6">Add <code>?ref=</code> for where the link is posted and <code>&amp;c=</code> for which post or video, and every visit, sign-up, trial and payment is credited to it. For example:<br>' +
        '<code>impliedlens.com/founding?ref=x&amp;c=pinned</code> · <code>impliedlens.com/research/TSM?ref=youtube&amp;c=tsmc-asml</code> · <code>impliedlens.com/founding?ref=creatorname</code></p></section>';

    document.getElementById("fn-days").addEventListener("click", function (e) {
      var b = e.target.closest("[data-d]"); if (!b) return;
      days = Number(b.getAttribute("data-d"));
      try { sessionStorage.setItem("il-funnel-days", String(days)); } catch (_) {}
      load();
    });
    document.getElementById("fn-out").addEventListener("click", function () {
      IL.api("/api/admin/logout", { method: "POST", body: {} }).then(function () { login("Signed out of admin."); });
    });
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", load);
  else load();
})();
