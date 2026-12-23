/* ═══════════════════════════════════════════════════════════════════════════
   Compare: up to four stocks side by side. /compare?t=NVDA,AMD,AVGO

   Grades, valuation (including what growth each price implies), growth,
   margins, risk and the Lens Report's flags, with the best value in each row
   marked, and a one-year performance chart rebased to 0%.
   ═══════════════════════════════════════════════════════════════════════════ */
(function () {
  "use strict";
  var IL = window.IL, F = IL.fmt, h = IL.h, A = function () { return IL.analysis; };
  var MAX = 4;
  /* Series colours tell the lines apart. None is green or red, which mean
     gain and loss everywhere else on the site. They are theme tokens
     (lens.css), checked for colour-blind separation and 3:1 contrast against
     the card in each theme, and they follow the company, not its rank. */
  var SERIES = ["--chart-brand", "--chart-s2", "--chart-s3", "--chart-s4"];
  function dot(i, cls) { return '<i' + (cls ? ' class="' + cls + '"' : "") + ' style="background:var(' + SERIES[i] + ')"></i>'; }
  /* The share image is always drawn on a dark plate, so it keeps the dark set. */
  var SHARE_COLORS = ["#E5B65A", "#2F7FE0", "#D55181", "#B39DEB"];
  var PRESETS = [
    { label: "Chip makers", t: ["NVDA", "AMD", "AVGO", "INTC"] },
    { label: "Big tech", t: ["AAPL", "MSFT", "GOOGL", "AMZN"] },
    { label: "Retail", t: ["COST", "WMT", "TGT"] },
    { label: "Banks", t: ["JPM", "BAC", "WFC"] },
    { label: "Streaming", t: ["NFLX", "DIS", "SPOT"] },
  ];
  var tickers = [], data = {}, chart = null;

  function readUrl() {
    var q = new URLSearchParams(location.search).get("t") || "";
    tickers = q.split(",").map(function (x) { return x.trim().toUpperCase(); }).filter(function (x, i, a) { return /^[A-Z0-9.^-]{1,15}$/.test(x) && a.indexOf(x) === i; }).slice(0, MAX);
  }
  function writeUrl() {
    history.replaceState(null, "", "/compare" + (tickers.length ? "?t=" + tickers.join(",") : ""));
    document.title = (tickers.length ? tickers.join(" vs ") + " · " : "") + "Compare stocks · ImpliedLens";
  }

  function load(t) {
    if (data[t]) return data[t].ready;
    var d = data[t] = { t: t };
    d.ready = Promise.all([
      IL.api("/api/quote/" + t + "?range=2y"),
      IL.api("/api/lens-score/" + t + "?card=1"),
      IL.api("/api/fundamentals/history/" + t),
    ]).then(function (r) {
      d.quoteRes = r[0]; d.lensRes = r[1]; d.histRes = r[2];
      var s = r[0].ok ? IL.seriesFrom(r[0].data) : null;
      d.series = s;
      d.meta = s ? s.meta : {};
      d.p = s ? A().priceFacts(s.bars, s.meta) : null;
      d.g = r[1].ok && r[1].data.grades && r[1].data.grades.status === "graded" ? r[1].data.grades : null;
      if (d.g) IL.explainData[t] = Object.assign({ ticker: t, name: r[1].data.company && r[1].data.company.name }, d.g);
      d.f = r[2].ok ? A().fundamentals(r[2].data) : null;
      d.v = A().valuation(d.f, d.p, IL.n(d.meta.trailingPE));
      d.flags = A().flags({ fundamentals: d.f, price: d.p, grades: d.g, valuation: d.v });
      d.name = shortName(d.meta.shortName || d.meta.longName || (r[1].data && r[1].data.company) || t);
    });
    return d.ready;
  }
  function shortName(n) {
    n = String(n || "");
    if (n === n.toUpperCase()) n = n.toLowerCase().replace(/\b([a-z])/g, function (m) { return m.toUpperCase(); });
    return n.replace(/,? (Inc|Corp|Corporation|Co|Company|Ltd|Plc|Holdings|Group)\.?$/i, "");
  }

  /* Rows: label, value getter, formatter, which way is better, tip. */
  function grade(k) { return function (d) { var f = d.g && (d.g.factors || []).filter(function (x) { return x.key === k; })[0]; return f ? f.grade : null; }; }
  var GROUPS = [
    { title: "At a glance", rows: [
      { k: "Price", get: function (d) { return d.p && d.p.price; }, f: F.price },
      { k: "Today", get: function (d) { return d.p && d.p.chgPct; }, f: function (v) { return F.spct(v, 2); }, color: true },
      { k: "Market cap", get: function (d) { return IL.n(d.meta.marketCap); }, f: F.money },
      { k: "Past year", get: function (d) { return d.p && d.p.yearReturn; }, f: F.spct, color: true, better: "high" },
      { k: "LensScore", get: function (d) { return d.g ? Number(d.g.score) : null; }, withRow: true, f: function (v, d) { return v == null ? "—" : IL.scorePill(v, d && d.t); }, better: "high", html: true, tip: "0–10 grade against sector peers on value, growth, profitability, financial health and momentum." },
      { k: "Peer rank", withRow: true, get: function (d) { return d.g && d.g.rank ? d.g.rank.position / d.g.rank.of : null; }, f: function (v, d) { return d.g && d.g.rank ? "#" + d.g.rank.position + " of " + d.g.rank.of + " " + h(d.g.rank.sectorName || "") : "—"; }, html: true },
    ] },
    { title: "Grades against sector peers", rows: ["value", "growth", "profitability", "health", "momentum"].map(function (k) {
      return { k: { value: "Value", growth: "Growth", profitability: "Profitability", health: "Financial health", momentum: "Momentum" }[k], get: grade(k), rank: true, better: "high",
        withRow: true, f: function (v, d) { return IL.gchip(v, d && d.t, k); }, html: true };
    }) },
    { title: "Valuation", rows: [
      { k: "P/E (trailing)", get: function (d) { var v = IL.n(d.meta.trailingPE); return v > 0 ? v : null; }, f: F.mult, better: "low", tip: "Price divided by the last 12 months of earnings per share." },
      { k: "Price / sales", get: function (d) { var m = IL.n(d.meta.marketCap); return m && d.f && d.f.revenue ? m / d.f.revenue : null; }, f: F.mult, better: "low", tip: "Market cap divided by the last 12 months of revenue." },
      { k: "Growth the price needs", get: function (d) { return d.v && d.v.implied !== null ? d.v.implied * 100 : null; }, f: F.spct, better: "low", tip: "Yearly revenue growth over five years that today’s price assumes, at the base-case margin and P/E and a 10% return." },
      { k: "Growth delivered", get: function (d) { return d.v && d.v.delivered !== null ? d.v.delivered * 100 : null; }, f: F.spct, better: "high", color: true, tip: "Average yearly revenue growth over the last three years (or the last year when three are not available)." },
      { k: "Verdict", get: function (d) { return d.v && d.v.verdict ? d.v.verdict : null; }, f: function (v) { return v ? '<span class="tag">' + h(v.label) + "</span>" : "—"; }, html: true },
    ] },
    { title: "Growth and profit, last 12 months", rows: [
      { k: "Revenue", get: function (d) { return d.f && d.f.revenue; }, f: F.money },
      { k: "Revenue growth", get: function (d) { return d.f && d.f.growth1y; }, f: F.spct, color: true, better: "high" },
      { k: "Gross margin", get: function (d) { return d.f && d.f.grossMargin; }, f: F.pct, better: "high" },
      { k: "Operating margin", get: function (d) { return d.f && d.f.opMargin; }, f: F.pct, better: "high" },
      { k: "Net margin", get: function (d) { return d.f && d.f.netMargin; }, f: F.pct, better: "high" },
      { k: "Free cash flow margin", get: function (d) { return d.f && d.f.fcfMargin; }, f: F.pct, better: "high" },
      { k: "Share count, 1 year", get: function (d) { return d.f && d.f.shareChange; }, f: F.spct, better: "low", tip: "Change in diluted shares. Falling means buybacks; rising means each share owns less." },
    ] },
    { title: "Risk, past year", rows: [
      { k: "Typical yearly swing", get: function (d) { return d.p && d.p.vol; }, f: F.pct, better: "low" },
      { k: "Worst drop from a high", get: function (d) { return d.p && d.p.drawdown; }, f: F.spct, better: "high" },
      { k: "Beta", get: function (d) { var b = IL.n(d.meta.beta); return b; }, f: function (v) { return F.num(v, 2); } },
    ] },
  ];

  function render() {
    var main = document.getElementById("main");
    main.innerHTML =
      '<div class="cmp-head hero-band card prime" id="cmp-hero"><div class="stack" style="gap:10px">' + IL.eyebrow("Compare", "research") + '<h1 class="display">Compare companies</h1><p class="muted">Up to four companies side by side: grades, what each price assumes, growth, margins and risk.</p></div></div>' +
      '<div class="cmp-pick card">' +
        '<div class="cmp-chips" id="cmp-chips">' + tickers.map(function (t, i) {
          return '<span class="cmp-chip">' + dot(i) + '<a href="/research/' + h(t) + '">' + h(t) + '</a><button type="button" data-rm="' + h(t) + '" aria-label="Remove ' + h(t) + '">×</button></span>';
        }).join("") +
        (tickers.length < MAX ? '<div class="il-search cmp-add" role="search"><label class="il-search-box">' + IL.icon("search") + '<input id="cmp-q" type="search" autocomplete="off" placeholder="' + (tickers.length ? "Add a company" : "Add a company or ticker") + '" aria-label="Add a company to compare" role="combobox" aria-expanded="false" aria-controls="cmp-sugg"></label><div class="il-sugg" id="cmp-sugg" role="listbox" hidden></div></div>' : "") +
        "</div>" +
        '<div class="row wrap cmp-presets"><span class="faint">Try:</span>' + PRESETS.map(function (p, i) { return '<button class="tag" type="button" data-preset="' + i + '">' + h(p.label) + "</button>"; }).join("") + "</div>" +
      "</div>" +
      (tickers.length < 2
        ? '<div class="gate center"><div class="gate-t">Pick at least two companies</div><div class="gate-s">Search above, or try one of the groups. Tip: compare a company with its closest rivals, not with the whole market.</div></div>'
        : '<section class="card"><div class="card-h"><h2 class="card-t">Performance, past year</h2><span class="card-sub" id="cmp-when">Change since a year ago</span></div><div class="cmp-legend" id="cmp-legend" aria-live="off"></div><div class="cmp-chart" id="cmp-chart"></div><p class="note cmp-how">Drag to move through two years. Scroll or pinch to zoom. Double-click or double-tap to reset.</p></section>' +
          '<section class="card flush" id="cmp-table" data-w="share,expand,csv" data-w-title="the comparison"><div class="card-h"><h2 class="card-t">Side by side</h2></div><div class="tbl-wrap"><table class="tbl cmp-tbl" id="cmp-tbl"><tbody><tr><td>' + '<span class="sk" style="height:200px"></span>' + "</td></tr></tbody></table></div></section>" +
          '<div class="grid-2" id="cmp-flags"></div>' +
          '<p class="note">Best value in each row is marked. Grades compare each company with its own sector. Figures from SEC filings and a year of prices; not investment advice.</p>');
    IL.wireSearchPick(IL.$("#cmp-q"), IL.$("#cmp-sugg"), add);
    IL.plate(IL.$("#cmp-hero"), "globe", "right 30%");
    writeUrl();
    if (tickers.length >= 2) Promise.all(tickers.map(load)).then(paint);
  }

  function add(sym) {
    sym = String(sym || "").trim().toUpperCase();
    if (!/^[A-Z0-9.^-]{1,15}$/.test(sym) || tickers.indexOf(sym) >= 0 || tickers.length >= MAX) return;
    tickers.push(sym); render();
    var q = IL.$("#cmp-q"); if (q) q.focus();
  }
  document.addEventListener("click", function (e) {
    var rm = e.target.closest("[data-rm]");
    if (rm) { var t = rm.getAttribute("data-rm"); tickers = tickers.filter(function (x) { return x !== t; }); render(); return; }
    var pr = e.target.closest("[data-preset]");
    if (pr) { tickers = PRESETS[+pr.getAttribute("data-preset")].t.slice(0, MAX); render(); }
  });

  function paint() {
    var list = tickers.map(function (t) { return data[t]; });
    var gate = list.filter(function (d) { return d.quoteRes.gate; })[0];
    var tbl = IL.$("#cmp-tbl"); if (!tbl) return;
    if (gate) { tbl.parentNode.innerHTML = '<div style="padding:16px">' + IL.gate(gate.quoteRes.gate) + "</div>"; return; }
    var histGate = list.filter(function (d) { return d.histRes.gate; })[0];
    var head = "<thead><tr><th></th>" + list.map(function (d, i) {
      return '<th><a class="cmp-th" href="/research/' + h(d.t) + '"><b>' + dot(i) + h(d.t) + '</b><span>' + h(IL.cleanName(d.name)) + "</span></a></th>";
    }).join("") + "</tr></thead>";
    var body = GROUPS.map(function (gr) {
      var rows = gr.rows.map(function (r) {
        var vals = list.map(function (d) { var v = r.get(d); return v === undefined ? null : v; });
        var nums = vals.map(function (v) { return r.rank ? A().gradeRank(v) || null : typeof v === "number" && isFinite(v) ? v : null; });
        var best = -1;
        if (r.better && nums.filter(function (v) { return v !== null; }).length >= 2) {
          var pick = r.better === "high" ? Math.max.apply(null, nums.filter(function (v) { return v !== null; })) : Math.min.apply(null, nums.filter(function (v) { return v !== null; }));
          if (nums.filter(function (v) { return v === pick; }).length === 1) best = nums.indexOf(pick);
        }
        return "<tr><td>" + h(r.k) + (r.tip ? " " + IL.tip(r.tip) : "") + "</td>" + vals.map(function (v, i) {
          var txt = r.withRow ? r.f(v, list[i]) : r.f(v);
          var cls = (i === best ? "best " : "") + (r.color && typeof v === "number" ? F.cls(v) : "");
          return '<td class="' + cls + '">' + (i === best ? '<span class="best-dot" aria-label="Best"></span>' : "") + txt + "</td>";
        }).join("") + "</tr>";
      }).join("");
      return '<tr class="cmp-group"><td colspan="' + (list.length + 1) + '">' + h(gr.title) + "</td></tr>" + rows;
    }).join("");
    tbl.innerHTML = head + "<tbody>" + body + "</tbody>";
    if (histGate) tbl.parentNode.insertAdjacentHTML("afterend", '<p class="lr-gate" style="margin:12px 20px">' + IL.icon("lock", 14) + ' <span>Revenue, margins, price/sales and the growth each price needs use SEC statements, which need a free account. <a href="' + IL.signupHref() + '">Create one</a> · no card.</span></p>');
    IL.$("#cmp-flags").className = list.length === 3 ? "grid-3" : "grid-2";
    IL.$("#cmp-flags").innerHTML = list.map(function (d, i) {
      var good = d.flags.filter(function (x) { return x.tone === "good"; }), bad = d.flags.filter(function (x) { return x.tone === "bad"; });
      return '<section class="card"><div class="card-h"><h3 class="card-t">' + dot(i, "cmp-dot") + h(d.t) + ' <span class="muted" style="font-weight:500">' + h(IL.cleanName(d.name)) + '</span></h3><span class="card-sub">' + (d.f ? '<span class="up">' + good.length + ' working</span> · <span class="down">' + bad.length + " warning" + (bad.length === 1 ? "" : "s") + "</span>" : "Report-card points only") + "</span></div>" +
        (d.f ? "" : '<p class="note">Sales, margin, cash-flow and dilution checks did not run' + (d.histRes && d.histRes.gate ? ': they need a free account.' : ': SEC filings aren’t available for this company.') + "</p>") +
        '<ul class="lr-flags good">' + good.slice(0, 3).map(function (x) { return '<li><span class="lr-ico" aria-hidden="true"></span><div><b>' + h(x.title) + "</b><span>" + h(x.detail) + "</span></div></li>"; }).join("") + "</ul>" +
        '<ul class="lr-flags bad">' + bad.slice(0, 3).map(function (x) { return '<li><span class="lr-ico" aria-hidden="true"></span><div><b>' + h(x.title) + "</b><span>" + h(x.detail) + "</span></div></li>"; }).join("") + "</ul>" +
        '<a class="card-foot" href="/research/' + h(d.t) + '">Open the full report →</a></section>';
    }).join("");
    drawChart(list);
    IL.widgetShare["cmp-table"] = function () { shareCompare(list); };
    IL.widgets(IL.$("main") || document);
  }

  /* Share image: up to four companies side by side on a plate. */
  function shareCompare(list) {
    var url = location.origin + "/compare?t=" + list.map(function (d) { return d.t; }).join(",");
    IL.shareImage({
      title: "Share this comparison", file: list.map(function (d) { return d.t; }).join("-vs-"),
      text: list.map(function (d) { return d.t + (d.g ? " " + Number(d.g.score).toFixed(1) : ""); }).join(" vs ") + " on LensScore. " + url,
      styles: ["engraved", "atlas", "globe", "ledger"],
      render: function (style, plate) { return drawCompare(list, plate); }
    });
  }
  function drawCompare(list, plate) {
    var W = 1200, H = 630, c = document.createElement("canvas"); c.width = W; c.height = H;
    var x = c.getContext("2d"), K = IL.cardKit(x), C = K.C, font = K.font, box = K.box, sans = K.sans, nums = K.nums;
    K.plateFlat(plate, W, H, 0.74);
    K.brand("COMPARE  \u00b7  " + new Date().toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" }).toUpperCase());
    var title = list.map(function (d) { return d.t; }).join("  vs  ");
    box(title, 48, 74, 1104, 50, font(700, K.fit(title, 700, sans, 44, 28, 1104, -1), sans), C.text, "left", -1);
    var n = list.length, gap = 24, cw = (1104 - gap * (n - 1)) / n;
    var keys = ["value", "growth", "profitability", "health", "momentum"], short = { value: "Val", growth: "Gro", profitability: "Pro", health: "Hea", momentum: "Mom" };
    list.forEach(function (d, i) {
      var X = 48 + i * (cw + gap);
      x.fillStyle = SHARE_COLORS[i]; x.fillRect(X, 146, 28, 3);
      box(d.t, X, 158, cw, 34, font(700, 30, sans), C.text);
      box(K.ellipsize(d.name, font(500, 14, sans), cw), X, 194, cw, 18, font(500, 14, sans), C.t2);
      box("LENSSCORE", X, 228, cw, 14, font(600, 11, sans), C.t3, "left", 1.6);
      if (d.g) {
        var r = box(Number(d.g.score).toFixed(1), X, 244, cw, 64, font(600, 60, nums), C.gold);
        x.font = font(500, 16, nums); x.fillStyle = C.t2; x.textAlign = "left"; x.fillText("/10", X + r.w + 6, r.base);
        if (d.g.rank) box("#" + d.g.rank.position + " of " + d.g.rank.of + " \u00b7 " + (d.g.rank.sectorName || ""), X, 312, cw, 16, font(400, 13, sans), C.t2);
      } else box(K.DASH, X, 244, cw, 64, font(600, 60, nums), C.t3);
      var gw = Math.min(46, cw / 5);
      keys.forEach(function (k, j) {
        var f = d.g && (d.g.factors || []).filter(function (z) { return z.key === k; })[0];
        box(short[k], X + j * gw, 342, gw, 12, font(500, 11, sans), C.t3, "left");
        box(f && f.grade ? f.grade : K.DASH, X + j * gw, 358, gw, 26, font(600, 20, nums), f && f.grade ? K.gradeCol(f.grade) : C.t3, "left");
      });
      x.fillStyle = C.rule; x.fillRect(X, 400, cw, 1);
      function stat(label, val, y, col) { box(label, X, y, cw, 14, font(500, 12, sans), C.t3); box(val, X, y + 16, cw, 26, font(600, 22, nums), col || C.text); }
      stat("Growth priced in", d.v && d.v.implied !== null ? F.spct(d.v.implied * 100, 0) + "/yr" : K.DASH, 412, C.gold);
      stat("Delivered", d.v && d.v.delivered !== null ? F.spct(d.v.delivered * 100, 0) + "/yr" : K.DASH, 462);
      var yr = d.p && d.p.yearReturn;
      stat("Past year", yr !== null && yr !== undefined && isFinite(yr) ? F.spct(yr, 0) : K.DASH, 512, yr >= 0 ? C.gain : C.loss);
    });
    K.footer("impliedlens.com/compare?t=" + list.map(function (d) { return d.t; }).join(","));
    return c;
  }

  /* One line per company on the site's own chart engine, each rebased to 0%
     at the first day in view. It opens on the same year every "past year"
     figure on the page uses, so the legend matches the table; drag back
     through two years or zoom, and the lines rebase to wherever the view
     starts. The legend above the plot is also the readout: each company's
     change to the day being read, or to the latest day in view. */
  function dayKey(t) { return new Date((t - 5 * 3600) * 1000).toISOString().slice(0, 10); }
  function fmtDay(t) { return new Date(t * 1000).toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric", timeZone: "America/New_York" }); }
  function drawChart(list) {
    var el = IL.$("#cmp-chart");
    if (!el || !IL.Chart) return;
    if (chart) { chart.destroy(); chart = null; }
    /* Companies can trade on different days (a holiday abroad, a recent
       listing), so the time axis is every day any of them traded. */
    var days = {}, withBars = list.filter(function (d) { return d.series && d.series.bars.length; });
    withBars.forEach(function (d) { d.series.bars.forEach(function (b) { var k = dayKey(b.time); if (!(k in days)) days[k] = b.time; }); });
    var keys = Object.keys(days).sort(), at = {}, times = keys.map(function (k, n) { at[k] = n; return days[k]; });
    if (!times.length) { el.innerHTML = '<div class="empty">Price history is unavailable right now.</div>'; IL.$("#cmp-legend").innerHTML = ""; return; }
    var start = times.length - 1, lines = [];
    list.forEach(function (d, i) {
      if (!d.series || !d.series.bars.length) return;
      var bars = d.series.bars, v = new Array(times.length).fill(NaN);
      bars.forEach(function (b) { v[at[dayKey(b.time)]] = b.close; });
      start = Math.min(start, at[dayKey(bars[IL.windowStart(bars, IL.YEAR_DAYS)].time)]);   // same year as every "past year" figure
      lines.push({ i: i, t: d.t, id: d.t, kind: "line", v: v, color: SERIES[i], width: 2, marker: true });
    });
    var legend = IL.$("#cmp-legend"), when = IL.$("#cmp-when"), view = null, reading = null;
    var pctAxis = function (v) { return (v > 0 ? "+" : v < 0 ? "−" : "") + Math.abs(v).toFixed(Math.abs(v) < 10 && v % 1 ? 1 : 0) + "%"; };
    function show() {
      if (!view) return;
      var to = reading === null ? view.i1 : reading;
      if (when) when.textContent = reading !== null ? "Change from " + fmtDay(times[view.i0]) + " to " + fmtDay(times[reading])
        : view.atHome ? "Change since a year ago" : "Change since " + fmtDay(times[view.i0]);
      legend.innerHTML = lines.map(function (ln) {
        /* A company that did not trade on the day being read shows its last close before it. */
        var v = NaN; for (var k = to; k >= view.i0 && !isFinite(v); k--) v = chart.val(ln.id, k);
        return '<span class="cmp-key">' + dot(ln.i) + h(ln.t) + ' <b class="num ' + (isFinite(v) ? F.cls(v) : "") + '">' + (isFinite(v) ? F.spct(v) : "—") + "</b></span>";
      }).join("");
    }
    chart = IL.Chart(el, {
      label: "Share price change for " + lines.map(function (l) { return l.t; }).join(", ") + ". Arrow keys read each day; plus and minus zoom; zero resets.",
      onView: function (v) { view = v; show(); },
      onCross: function (i) { reading = i; show(); },
      describe: function (i) { return fmtDay(times[i]) + ": " + lines.map(function (ln) { var v = chart.val(ln.id, i); return ln.t + " " + (isFinite(v) ? F.spct(v) : "no trade"); }).join(", "); },
    });
    chart.set({ times: times, series: lines, rebase: true, fmtY: pctAxis, fmtTime: fmtDay, lines: [{ value: 0, color: "--line3", fit: true }] }, { show: start });
  }

  function boot() {
    IL.shell("compare");
    readUrl();
    render();
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot); else boot();
})();
