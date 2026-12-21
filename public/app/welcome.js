/* ═══════════════════════════════════════════════════════════════════════════
   /welcome: a short walkthrough on one real company, for new members.

   1 How much investing you have done   (shapes the wording that follows)
   2 Pick a company you know
   3 Its LensScore and five grades, explained
   4 One question about its own numbers
   5 What its price assumes, with two settings to change
   6 Follow it on your watchlist
   7 What the free plan does, and what Pro adds (no trial button)

   Optional: "Skip" on every step, and /welcome?restart=1 starts again.
   Progress is saved on the account (routes/onboarding.js), so it resumes
   where it stopped and is not offered again once finished or skipped.
   Every figure comes from the company's stored grades and filing figures.
   ═══════════════════════════════════════════════════════════════════════════ */
(function () {
  "use strict";
  var IL = window.IL, F = IL.fmt, h = IL.h;
  var TOTAL = 7;
  var SUGGEST = ["AAPL", "MSFT", "NVDA", "AMZN", "COST", "KO", "NKE", "TSM"];
  var FACTORS = [
    ["value", "Value", "How cheap the shares are for what the company earns and sells, compared with similar companies."],
    ["growth", "Growth", "How fast its revenue and earnings are growing."],
    ["profitability", "Profitability", "How much of each dollar of sales becomes profit, and the return on the money invested in the business."],
    ["health", "Financial health", "Its debt, its cash and its ability to pay its bills."],
    ["momentum", "Momentum", "How the share price has moved against the market. The one grade about the price, not the business."],
  ];
  var S = { step: 1, level: null, ticker: null, co: null, answered: false, ret: 10, pe: 20, onList: null };

  function main() { return document.getElementById("main"); }
  function post(event, extra) {
    var body = { event: event, step: S.step, level: S.level, ticker: S.ticker };
    for (var k in extra || {}) body[k] = extra[k];
    return IL.api("/api/onboarding/event", { method: "POST", body: body }).catch(function () {});
  }
  function name() { return S.co ? IL.cleanName(S.co.name || S.ticker) : S.ticker; }
  function isNew() { return S.level === "new"; }
  function isPro() { return IL.isPro(IL.user); }

  /* ── Frame ─────────────────────────────────────────────────────────────── */
  function frame(title, lede, body, opts) {
    opts = opts || {};
    main().innerHTML =
      '<div class="wl">' +
        '<div class="wl-top"><span class="wl-count">Step ' + S.step + " of " + TOTAL + '</span><button type="button" class="btn sm ghost" id="wl-skip">Skip the walkthrough</button></div>' +
        '<div class="wl-bar" aria-hidden="true"><i style="width:' + (S.step / TOTAL * 100) + '%"></i></div>' +
        '<section class="card wl-card" aria-labelledby="wl-h"><h1 id="wl-h">' + title + "</h1>" +
          (lede ? '<p class="lede">' + lede + "</p>" : "") + body +
          '<div class="wl-nav">' + (S.step > 1 ? '<button type="button" class="btn" id="wl-back">Back</button>' : "") +
            '<span class="spacer"></span>' +
            '<button type="button" class="btn primary" id="wl-next"' + (opts.ready === false ? " disabled" : "") + ">" + (opts.nextLabel || "Continue") + "</button></div>" +
        "</section>" +
      "</div>";
    document.getElementById("wl-skip").addEventListener("click", skip);
    var back = document.getElementById("wl-back");
    if (back) back.addEventListener("click", function () { go(S.step - 1, true); });
    document.getElementById("wl-next").addEventListener("click", opts.onNext || function () { go(S.step + 1); });
    var hEl = document.getElementById("wl-h"); if (hEl) { hEl.setAttribute("tabindex", "-1"); hEl.focus({ preventScroll: true }); }
    window.scrollTo(0, 0);
  }
  function ready(on) { var b = document.getElementById("wl-next"); if (b) b.disabled = !on; }

  function go(step, quiet) {
    S.step = Math.max(1, Math.min(TOTAL, step));
    if (!quiet) post("step");
    [null, stepLevel, stepCompany, stepGrades, stepQuestion, stepValue, stepWatch, stepNext][S.step]();
  }
  function skip() {
    post("skipped").then(function () { location.assign("/"); });
  }

  /* ── 1 Experience ──────────────────────────────────────────────────────── */
  function stepLevel() {
    var opts = [
      ["new", "I'm new to investing", "Plain-English explanations of every number."],
      ["some", "I've bought a few stocks", "A quick refresher, then the tools."],
      ["experienced", "I research companies regularly", "Less explaining, more of the detail."],
    ];
    frame("Welcome to ImpliedLens", "In about three minutes you will research one company you already know: how it compares with its peers, what its own numbers say and what its share price assumes. First, how much investing have you done?",
      '<div class="wl-opts" role="group" aria-label="Your investing experience">' + opts.map(function (o) {
        return '<button type="button" class="wl-opt" data-l="' + o[0] + '" aria-pressed="' + (S.level === o[0]) + '"><span class="wl-radio" aria-hidden="true"></span><span><b>' + o[1] + '</b><span class="sub">' + o[2] + "</span></span></button>";
      }).join("") + "</div>", { ready: !!S.level });
    main().querySelector(".wl-opts").addEventListener("click", function (e) {
      var b = e.target.closest("[data-l]"); if (!b) return;
      S.level = b.getAttribute("data-l");
      main().querySelectorAll(".wl-opt").forEach(function (x) { x.setAttribute("aria-pressed", String(x === b)); });
      ready(true);
    });
  }

  /* ── 2 Company ─────────────────────────────────────────────────────────── */
  function stepCompany() {
    frame("Pick a company you know", (isNew() ? "Choose a business whose products you use. It is easier to judge numbers about something familiar." : "Choose any company we grade, or one of these.") ,
      '<div class="wl-chips" role="group" aria-label="Suggested companies">' + SUGGEST.map(function (t) {
        return '<button type="button" class="wl-chip" data-t="' + t + '" aria-pressed="' + (S.ticker === t) + '">' + IL.mono(t, null, "sm") + h(t) + "</button>";
      }).join("") + "</div>" +
      '<div class="il-search" role="search"><label class="il-search-box">' + IL.icon("search", 18) +
        '<input id="wl-q" type="search" autocomplete="off" placeholder="Or search a company or ticker" aria-label="Search a company" role="combobox" aria-expanded="false" aria-controls="wl-sugg"></label>' +
        '<div class="il-sugg" id="wl-sugg" role="listbox" hidden></div></div>' +
      '<div id="wl-picked" aria-live="polite"></div>', { ready: !!S.co });
    if (S.co) showPicked();
    main().querySelector(".wl-chips").addEventListener("click", function (e) {
      var b = e.target.closest("[data-t]"); if (b) pick(b.getAttribute("data-t"));
    });
    IL.wireSearchPick(document.getElementById("wl-q"), document.getElementById("wl-sugg"), pick);
  }
  function pick(t) {
    t = String(t || "").toUpperCase();
    if (!t) return;
    S.ticker = t; S.co = null; S.answered = false; S.onList = null;
    main().querySelectorAll(".wl-chip").forEach(function (x) { x.setAttribute("aria-pressed", String(x.getAttribute("data-t") === t)); });
    var box = document.getElementById("wl-picked");
    if (box) box.innerHTML = '<div class="sk" style="height:58px;border-radius:10px"></div>';
    ready(false);
    loadCompany(t).then(function (ok) {
      if (S.ticker !== t) return;
      if (ok) { showPicked(); ready(true); }
      else if (box) box.innerHTML = '<p class="wl-err">' + h(loadError || "We could not load that company.") + "</p>";
    });
  }
  var loadError = "";
  function loadCompany(t) {
    return IL.api("/api/onboarding/company/" + encodeURIComponent(t)).then(function (r) {
      if (r.ok && r.data && r.data.summary) { S.co = r.data.summary; return true; }
      loadError = (r.data && r.data.error) || ""; return false;
    }).catch(function () { loadError = ""; return false; });
  }
  function showPicked() {
    var box = document.getElementById("wl-picked"); if (!box || !S.co) return;
    box.innerHTML = '<div class="wl-picked">' + IL.mono(S.ticker, S.co.sector) + '<div><b>' + h(name()) + '</b><div class="faint" style="font-size:13px">' + h(S.ticker) + (S.co.groupName ? " · " + h(S.co.groupName) : "") + "</div></div></div>";
  }

  /* ── 3 Grades ──────────────────────────────────────────────────────────── */
  function stepGrades() {
    var c = S.co, by = {};
    (c.factors || []).forEach(function (f) { by[f.key] = f; });
    var rank = c.groupRank && c.groupCount ? " It ranks #" + c.groupRank + " of " + c.groupCount + "." : "";
    frame(h(name()) + "'s report card",
      isNew()
        ? "LensScore compares a company with similar businesses, from 0 to 10, using its reported figures and its share price. It is a quick way to see where to look harder, not a verdict on whether to buy."
        : "LensScore ranks a company against its industry peers on five factors, from reported figures and market data. The method is published in full.",
      '<div class="wl-score"><span class="big num" style="color:' + toneColor(c.score) + '">' + F.num(c.score, 1) + '</span><span class="of">out of 10 against ' + h(c.groupName || "its peers") + "." + h(rank) + "</span></div>" +
      '<div class="wl-grades">' + FACTORS.map(function (f) {
        var g = by[f[0]]; if (!g) return "";
        var detail = isNew() ? f[2] : (g.percentile != null ? "Beats " + g.percentile + "% of its peers. " : "") + f[2];
        return '<div class="wl-g">' + IL.gchip(g.grade) + "<div><b>" + h(f[1]) + "</b><span>" + h(detail) + "</span></div></div>";
      }).join("") + "</div>" +
      ((c.sentences || [])[1] ? '<p class="lede">' + h(c.sentences[1]) + "</p>" : ""));
  }
  function toneColor(s) { var t = IL.scoreTone(s); return t === "good" ? "var(--gain)" : t === "bad" ? "var(--loss)" : "var(--text)"; }

  /* ── 4 One question about its own numbers ──────────────────────────────── */
  function question() {
    var r = S.co.raw || {}, nm = name();
    function money(v) { return "$" + (v >= 10 ? Math.round(v) : v.toFixed(1)); }
    if (S.level === "experienced" && r.pe) {
      var ey = 100 / r.pe;
      return {
        q: nm + " trades at " + r.pe.toFixed(1) + " times its last twelve months' earnings. What is its earnings yield?",
        options: [ey.toFixed(1) + "%", r.pe.toFixed(1) + "%", (ey * 3).toFixed(1) + "%", (ey / 2).toFixed(1) + "%"],
        answer: 0,
        why: "The earnings yield is the P/E turned upside down: 1 ÷ " + r.pe.toFixed(1) + " = " + ey.toFixed(1) + "%. It is the profit you are buying for each dollar of share price, and it is easy to compare with a bond or a savings rate.",
        lesson: ["/learn/valuation-multiples", "P/E, EV/EBITDA and other multiples"],
      };
    }
    if (r.netMargin != null && r.netMargin > 0 && r.netMargin < 100) {
      var m = r.netMargin;
      return {
        q: "Over the last twelve months, for every $100 of sales, how much did " + nm + " keep as net profit?",
        options: [money(m), money(100 - m), money(Math.max(0.5, m / 10))],
        answer: 0,
        why: "Its net margin is " + m.toFixed(1) + "%, so about " + money(m) + " of every $100 of sales was left after every cost, interest and tax. " +
          (m >= 20 ? "That is high for most industries." : m >= 8 ? "That is in the normal range for many businesses." : "That is thin, which leaves less room for a bad year."),
        lesson: ["/learn/quality-ratios", "Five ratios that separate great businesses from average ones"],
      };
    }
    if (r.revenueGrowth != null) {
      var g = r.revenueGrowth;
      return {
        q: nm + "'s revenue " + (g >= 0 ? "grew " : "fell ") + Math.abs(g).toFixed(1) + "% on the year before. If it was $100 million a year earlier, about how much is it now?",
        options: ["$" + Math.round(100 + g) + " million", "$" + Math.round(100 * (1 + Math.abs(g) / 10)) + " million", "$" + Math.round(Math.max(1, 100 - g)) + " million"],
        answer: 0,
        why: "A change of " + g.toFixed(1) + "% on $100 million is $" + Math.abs(g).toFixed(1) + " million, so revenue is about $" + Math.round(100 + g) + " million.",
        lesson: ["/learn/income-statement", "Read an income statement in ten minutes"],
      };
    }
    return null;
  }
  function stepQuestion() {
    var q = question();
    if (!q) { go(S.step + 1, true); return; }
    // Shuffle once per company so the right answer is not always first.
    var order = q.options.map(function (_, i) { return i; }), seed = S.ticker.charCodeAt(0) % order.length;
    order = order.slice(seed).concat(order.slice(0, seed));
    var seen = {};
    order = order.filter(function (i) { if (seen[q.options[i]]) return false; seen[q.options[i]] = 1; return true; });
    frame("A quick question on " + h(name()) + "'s numbers", isNew() ? "No pressure: the answer comes with an explanation." : "From its latest reported figures.",
      '<p class="wl-q">' + h(q.q) + "</p>" +
      '<div class="wl-answers" role="group" aria-label="Answers">' + order.map(function (i) {
        return '<button type="button" class="wl-ans" data-i="' + i + '">' + h(q.options[i]) + "</button>";
      }).join("") + "</div>" +
      '<div id="wl-why" aria-live="polite"></div>', { ready: S.answered });
    main().querySelector(".wl-answers").addEventListener("click", function (e) {
      var b = e.target.closest("[data-i]"); if (!b || S.answered && b.disabled) return;
      var i = Number(b.getAttribute("data-i")), right = i === q.answer;
      main().querySelectorAll(".wl-ans").forEach(function (x) {
        x.disabled = true;
        if (Number(x.getAttribute("data-i")) === q.answer) x.classList.add("right");
        else if (x === b) x.classList.add("wrong");
      });
      document.getElementById("wl-why").innerHTML = '<div class="wl-why"><b>' + (right ? "Right." : "Not quite.") + "</b> " + h(q.why) +
        ' <a href="' + q.lesson[0] + '" target="_blank" rel="noopener">' + h(q.lesson[1]) + " →</a></div>";
      S.answered = true; ready(true);
    });
  }

  /* ── 5 What the price assumes ──────────────────────────────────────────── */
  function required() {
    var r = S.co.raw || {};
    if (!r.marketCap || !r.ps || !(r.netMargin > 0)) return null;
    var revenue = r.marketCap / r.ps;                       // $ millions, last twelve months
    var futureValue = r.marketCap * Math.pow(1 + S.ret / 100, 5);
    var profitNeeded = futureValue / S.pe;
    var revenueNeeded = profitNeeded / (r.netMargin / 100);
    return (Math.pow(revenueNeeded / revenue, 1 / 5) - 1) * 100;
  }
  function seg(id, label, values, cur, fmt) {
    return '<div class="wl-control"><span id="' + id + '-l">' + label + '</span><div class="seg" role="group" aria-labelledby="' + id + '-l" id="' + id + '">' +
      values.map(function (v) { return '<button type="button" data-v="' + v + '" aria-pressed="' + (v === cur) + '">' + fmt(v) + "</button>"; }).join("") + "</div></div>";
  }
  function stepValue() {
    var r = S.co.raw || {}, nm = name(), year = new Date().getFullYear() + 5;
    var open = '<a class="btn" href="/research/' + encodeURIComponent(S.ticker) + '/projection" target="_blank" rel="noopener">Open ' + h(S.ticker) + " in the Projection Lab</a>";
    if (required() == null) {
      frame("What is the price assuming?", h(nm) + " is not making a net profit at the moment, so this shortcut does not apply. The Projection Lab handles companies like this by working from sales instead of profit.",
        '<div class="row wrap">' + open + "</div>");
      return;
    }
    frame("What is " + h(nm) + "'s price assuming?",
      isNew()
        ? "Every share price carries a forecast. Pick the yearly return you would want and what investors might pay for its earnings in " + year + ", and see how fast the business would have to grow."
        : "A reverse valuation on today's market value: hold the net margin, choose a return and an exit P/E, and solve for five-year revenue growth.",
      '<div class="wl-controls">' +
        seg("wl-ret", "Return you want each year", [8, 10, 12], S.ret, function (v) { return v + "%"; }) +
        seg("wl-pe", "P/E investors pay in " + year, [15, 20, 25, 30], S.pe, function (v) { return v + "×"; }) +
      "</div>" +
      '<div class="wl-result" aria-live="polite" id="wl-res"></div>' +
      (S.level === "experienced" ? '<p class="wl-formula">Required growth = (market value × (1 + return)⁵ ÷ exit P/E ÷ net margin ÷ revenue)^(1/5) − 1</p>' : "") +
      '<p class="lede" style="font-size:13.5px">This is arithmetic on your two settings and its reported ' + F.num(r.netMargin, 1) + "% net margin, not a forecast. It ignores dividends, buybacks and new shares. The Projection Lab does the full version, with bear, base and bull cases.</p>" +
      '<div class="row wrap">' + open + "</div>");
    paintValue();
    ["wl-ret", "wl-pe"].forEach(function (id) {
      document.getElementById(id).addEventListener("click", function (e) {
        var b = e.target.closest("[data-v]"); if (!b) return;
        if (id === "wl-ret") S.ret = Number(b.getAttribute("data-v")); else S.pe = Number(b.getAttribute("data-v"));
        this.querySelectorAll("[data-v]").forEach(function (x) { x.setAttribute("aria-pressed", String(x === b)); });
        paintValue();
      });
    });
  }
  function paintValue() {
    var g = required(), r = S.co.raw || {}, el = document.getElementById("wl-res"); if (!el) return;
    var past = r.revenueGrowth != null ? " Over the last year its revenue " + (r.revenueGrowth >= 0 ? "grew " : "fell ") + Math.abs(r.revenueGrowth).toFixed(1) + "%." : "";
    el.innerHTML = '<div class="big num">' + (g >= 0 ? "" : "−") + Math.abs(g).toFixed(1) + '% a year</div>' +
      "<p>The revenue growth " + h(name()) + " would need for five years for the shares to return " + S.ret + "% a year, if investors pay " + S.pe + "× its earnings at the end." + h(past) +
      (isNew() ? " If the growth it needs is far above anything it has done, the price is assuming a lot." : "") + "</p>";
  }

  /* ── 6 Watchlist ───────────────────────────────────────────────────────── */
  function stepWatch() {
    frame("Follow " + h(name()), "Add it to your watchlist and its price, LensScore and any grade changes appear on your dashboard. You also get a short weekly email when grades on your watchlist change, which you can turn off any time.",
      '<div class="row wrap" id="wl-wbox"><span class="sk" style="height:38px;width:200px;border-radius:10px"></span></div>');
    IL.api("/api/workspace/watchlist", { fresh: true }).then(function (r) {
      var list = (r.ok && Array.isArray(r.data)) ? r.data : [];
      S.onList = list.some(function (x) { return String(x.ticker).toUpperCase() === S.ticker; });
      paintWatch();
    });
  }
  function paintWatch() {
    var box = document.getElementById("wl-wbox"); if (!box) return;
    if (S.onList) { box.innerHTML = '<span class="pill" style="color:var(--gain)">' + IL.icon("check", 14) + " On your watchlist</span>"; return; }
    box.innerHTML = '<button type="button" class="btn primary" id="wl-add">' + IL.icon("star", 16) + " Add " + h(S.ticker) + " to my watchlist</button>";
    document.getElementById("wl-add").addEventListener("click", function () {
      this.disabled = true;
      IL.api("/api/workspace/watchlist/" + encodeURIComponent(S.ticker), { method: "PUT", body: {} }).then(function (r) {
        if (r.ok) { S.onList = true; paintWatch(); }
        else { IL.toast((r.data && r.data.error) || "Could not add it. Try again."); var b = document.getElementById("wl-add"); if (b) b.disabled = false; }
      });
    });
  }

  /* ── 7 What's next ─────────────────────────────────────────────────────── */
  function stepNext() {
    var t = encodeURIComponent(S.ticker), nm = h(name());
    var next = isNew()
      ? [["/start-investing", "The beginner's guide: how to start investing, one step at a time"], ["/learn/what-is-a-stock", "Lesson 1: what you actually own when you buy a stock"], ["/research/" + t, "The full research page for " + nm]]
      : S.level === "some"
        ? [["/research/" + t + "/financials", nm + "'s financial statements, from its SEC filings"], ["/learn/quality-ratios", "Five ratios that separate great businesses from average ones"], ["/compare", "Compare it with a rival"]]
        : [["/research/" + t, "The full research page for " + nm], ["/research/" + t + "/projection", "Bear, base and bull cases in the Projection Lab"], ["/methodology", "How LensScore is calculated"]];
    var free = '<div><h2>On your free plan</h2><ul class="wl-list">' +
      "<li>LensScore report cards and financial statements from SEC filings</li>" +
      "<li>The Projection Lab over 3 or 5 years</li>" +
      "<li>Watchlists, email alerts and every Academy lesson</li></ul></div>";
    var pro = isPro()
      ? '<div><h2>Your Pro tools</h2><ul class="wl-list"><li><a href="/research/' + t + '/projection#pj-dcf">Cash-flow (DCF) model</a></li><li><a href="/screener">Grade screener</a></li><li><a href="/research/' + t + '">SEC filings, insiders and 13F holders on each company</a></li></ul></div>'
      : '<div><h2>When you want more</h2><ul class="wl-list">' +
          "<li>Unlimited company analyses</li><li>The cash-flow (DCF) model and a 10-year projection horizon</li>" +
          "<li>The grade screener, SEC filings browser, insider trades and famous investors' holdings</li></ul>" +
          '<p style="margin:10px 0 0;font-size:13.5px"><a href="/pricing">See what Pro adds</a></p></div>';
    frame("You're set up", "That is the whole method in small: compare a company with its peers, check its own numbers, and ask what its price assumes. Here is where to go next.",
      '<ul class="wl-list">' + next.map(function (x) { return '<li><a href="' + x[0] + '">' + x[1] + "</a></li>"; }).join("") + "</ul>" +
      '<div class="wl-two">' + free + pro + "</div>" +
      '<p class="faint" style="font-size:13px;margin:0">You can take this walkthrough again from your dashboard at any time.</p>',
      { nextLabel: "Go to my dashboard", onNext: function () { post("completed").then(function () { location.assign("/"); }); } });
  }

  /* ── Start ─────────────────────────────────────────────────────────────── */
  function start() {
    IL.shell(null);
    var restart = /[?&]restart=1/.test(location.search);
    IL.me().then(function (u) {
      if (!u) { location.assign("/signup?next=%2Fwelcome"); return; }
      return IL.api("/api/onboarding/state", { fresh: true }).then(function (r) {
        var st = (r.ok && r.data && r.data.state) || null;
        if (st && st.level) S.level = st.level;
        var resume = !restart && st && st.status === "in_progress" && st.ticker && st.step > 2;
        if (!resume) {
          post(st ? "restarted" : "started").then(function () { go(1, true); });
          return;
        }
        S.ticker = st.ticker;
        loadCompany(st.ticker).then(function (ok) { go(ok ? st.step : 2, true); });
      });
    });
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start); else start();
})();
