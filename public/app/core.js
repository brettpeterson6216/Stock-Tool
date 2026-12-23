/* ═══════════════════════════════════════════════════════════════════════════
   ImpliedLens app core — shared by every rebuilt page.

   Small on purpose: an API helper that understands the plan gates, number
   formatting, the top bar with one search, the phone bottom bar, the account
   menu, toasts, tooltips and a dialog. Pages build on window.IL.
   ═══════════════════════════════════════════════════════════════════════════ */
(function () {
  "use strict";

  var IL = window.IL = window.IL || {};

  /* ── DOM helpers ─────────────────────────────────────────────────────── */
  var ESC = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
  IL.h = function (v) { return String(v == null ? "" : v).replace(/[&<>"']/g, function (c) { return ESC[c]; }); };
  IL.$ = function (sel, root) { return (root || document).querySelector(sel); };
  IL.$$ = function (sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); };

  /* ── Formatting ──────────────────────────────────────────────────────── */
  var MINUS = "−";
  function finite(v) { return typeof v === "number" && isFinite(v); }
  function toNum(v) {
    if (v && typeof v === "object" && "raw" in v) v = v.raw;
    if (v === null || v === undefined || v === "") return null;
    var n = Number(v);
    return isFinite(n) ? n : null;
  }
  IL.n = toNum;
  IL.finite = finite;
  function sign(n) { return n > 0 ? "+" : n < 0 ? MINUS : ""; }
  function fixed(n, d) {
    return Math.abs(n).toLocaleString("en-US", { minimumFractionDigits: d, maximumFractionDigits: d });
  }
  IL.fmt = {
    MINUS: MINUS,
    price: function (v) {
      var n = toNum(v); if (n === null) return "—";
      var d = Math.abs(n) >= 1 ? 2 : 4;
      return (n < 0 ? MINUS : "") + "$" + fixed(n, d);
    },
    money: function (v, digits) {
      var n = toNum(v); if (n === null) return "—";
      var a = Math.abs(n), s = n < 0 ? MINUS : "", d = digits == null ? null : digits;
      if (a >= 1e12) return s + "$" + fixed(a / 1e12, d == null ? 2 : d) + "T";
      if (a >= 1e9) return s + "$" + fixed(a / 1e9, d == null ? (a >= 1e11 ? 0 : 1) : d) + "B";
      if (a >= 1e6) return s + "$" + fixed(a / 1e6, d == null ? (a >= 1e8 ? 0 : 1) : d) + "M";
      if (a >= 1e3) return s + "$" + fixed(a / 1e3, d == null ? 1 : d) + "K";
      return s + "$" + fixed(a, d == null ? 2 : d);
    },
    count: function (v) {
      var n = toNum(v); if (n === null) return "—";
      var a = Math.abs(n), s = n < 0 ? MINUS : "";
      if (a >= 1e9) return s + fixed(a / 1e9, 2) + "B";
      if (a >= 1e6) return s + fixed(a / 1e6, 1) + "M";
      if (a >= 1e3) return s + fixed(a / 1e3, 1) + "K";
      return s + fixed(a, 0);
    },
    /* pct takes a percent number (12.5 → "12.5%"). */
    pct: function (v, d) {
      var n = toNum(v); if (n === null) return "—";
      return (n < 0 ? MINUS : "") + fixed(n, d == null ? 1 : d) + "%";
    },
    spct: function (v, d) {
      var n = toNum(v); if (n === null) return "—";
      return sign(n) + fixed(n, d == null ? 1 : d) + "%";
    },
    schg: function (v) {
      var n = toNum(v); if (n === null) return "—";
      return sign(n) + fixed(n, 2);
    },
    mult: function (v) {
      var n = toNum(v); if (n === null || n <= 0) return "—";
      return fixed(n, n >= 100 ? 0 : 1) + "×";
    },
    eps: function (v) {
      var n = toNum(v); if (n === null) return "—";
      return (n < 0 ? MINUS : "") + "$" + fixed(n, 2);
    },
    num: function (v, d) {
      var n = toNum(v); if (n === null) return "—";
      return (n < 0 ? MINUS : "") + fixed(n, d == null ? 2 : d);
    },
    cls: function (v) { var n = toNum(v); return n === null || n === 0 ? "flat" : n > 0 ? "up" : "down"; },
    date: function (v, opts) {
      if (!v) return "—";
      var d = typeof v === "number" ? new Date(v < 1e12 ? v * 1000 : v) : new Date(String(v).length === 10 ? v + "T12:00:00Z" : v);
      if (isNaN(d)) return "—";
      return d.toLocaleDateString("en-US", Object.assign({ month: "short", day: "numeric", year: "numeric", timeZone: "UTC" }, opts || {}));
    },
    shortDate: function (v) { return IL.fmt.date(v, { year: undefined }); },
  };

  /* ── API ─────────────────────────────────────────────────────────────── */
  var csrfToken = null;
  function csrf() {
    if (csrfToken) return Promise.resolve(csrfToken);
    return fetch("/api/csrf", { credentials: "same-origin" })
      .then(function (r) { return r.json(); })
      .then(function (j) { csrfToken = j.token; return csrfToken; });
  }
  IL.csrf = csrf;

  /* Resolves to { ok, status, data, gate } and never throws: every caller
     needs to draw something whatever happened. gate is "login" (needs a free
     account), "pro" (needs Pro), "limit" (daily lookups used) or null. */
  var getCache = new Map();
  IL.api = function (path, opts) {
    opts = opts || {};
    var method = (opts.method || "GET").toUpperCase();
    if (method === "GET" && !opts.fresh && getCache.has(path)) return getCache.get(path);
    var run = (method === "GET" ? Promise.resolve(null) : csrf()).then(function (token) {
      var headers = { Accept: "application/json" };
      if (token) headers["X-CSRF-Token"] = token;
      if (opts.body !== undefined) headers["Content-Type"] = "application/json";
      return fetch(path, {
        method: method, headers: headers, credentials: "same-origin",
        body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
      });
    }).then(function (r) {
      return r.text().then(function (t) {
        var data = null;
        try { data = t ? JSON.parse(t) : null; } catch (_) { data = null; }
        var gate = null;
        if (r.status === 429 && data && data.limitReached) gate = "limit";
        else if (r.status === 401 || (data && data.requiresLogin && !r.ok)) gate = "login";
        else if (r.status === 403 && data && data.requiresPro) gate = "pro";
        return { ok: r.ok, status: r.status, data: data, gate: gate };
      });
    }).catch(function () {
      return { ok: false, status: 0, data: null, gate: null };
    });
    if (method === "GET") {
      getCache.set(path, run);
      run.then(function (res) { if (!res.ok) getCache.delete(path); });
    }
    return run;
  };

  /* ── Who is signed in ────────────────────────────────────────────────── */
  var mePromise = null;
  IL.me = function () {
    if (!mePromise) {
      /* One sign-in check per page: shell.js makes it, the app reads it. */
      mePromise = (window.ILShell ? window.ILShell.me() : IL.api("/api/auth/me").then(function (res) {
        var u = res.ok && res.data && res.data.user ? res.data.user : null;
        if (u) u.plan = u.effectivePlan || u.plan || "free";
        return u;
      })).then(function (u) { IL.user = u; return u; });
    }
    return mePromise;
  };
  IL.isPro = function (u) { u = u || IL.user; return !!u && (u.plan === "pro" || u.plan === "trial"); };
  IL.loginHref = function () { return "/login?next=" + encodeURIComponent(location.pathname + location.search); };
  IL.signupHref = function () { return "/signup?next=" + encodeURIComponent(location.pathname + location.search); };

  /* ── Icons (inline, stroke) ──────────────────────────────────────────── */
  var I = {
    search: '<path d="M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14Z"/><path d="m20 20-3.5-3.5"/>',
    home: '<path d="M4 10.5 12 4l8 6.5V20a1 1 0 0 1-1 1h-5v-6h-4v6H5a1 1 0 0 1-1-1z"/>',
    research: '<path d="M4 19V5"/><path d="M4 19h16"/><path d="m7 15 4-4 3 3 5-6"/>',
    screener: '<path d="M4 6h16"/><path d="M7 12h10"/><path d="M10 18h4"/>',
    star: '<path d="m12 3 2.7 5.6 6.1.9-4.4 4.3 1 6.1L12 17l-5.4 2.9 1-6.1-4.4-4.3 6.1-.9z"/>',
    bell: '<path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10 21h4"/>',
    lock: '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>',
    learn: '<path d="M3 7l9-4 9 4-9 4z"/><path d="M7 9v5c0 1.5 2.5 3 5 3s5-1.5 5-3V9"/>',
    sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
    moon: '<path d="M20 14.5A8 8 0 0 1 9.5 4 8 8 0 1 0 20 14.5Z"/>',
    out: '<path d="M15 4h4a1 1 0 0 1 1 1v14a1 1 0 0 1-1 1h-4"/><path d="M10 17l5-5-5-5"/><path d="M15 12H4"/>',
    user: '<circle cx="12" cy="8" r="4"/><path d="M4 21c1.5-4 4.5-6 8-6s6.5 2 8 6"/>',
    folder: '<path d="M3 6a1 1 0 0 1 1-1h5l2 2h9a1 1 0 0 1 1 1v10a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1z"/>',
    arrow: '<path d="M5 12h14"/><path d="m13 6 6 6-6 6"/>',
    ext: '<path d="M14 4h6v6"/><path d="M20 4 10 14"/><path d="M19 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1h5"/>',
    check: '<path d="m5 12 5 5 9-10"/>',
    info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5"/><path d="M12 8h.01"/>',
    doc: '<path d="M7 3h7l5 5v12a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1z"/><path d="M14 3v5h5"/>',
    expand: '<path d="M4 9V4h5"/><path d="M20 9V4h-5"/><path d="M4 15v5h5"/><path d="M20 15v5h-5"/>',
    share: '<path d="M12 15V3"/><path d="m7 8 5-5 5 5"/><path d="M5 13v6a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-6"/>',
    download: '<path d="M12 4v11"/><path d="m7 10 5 5 5-5"/><path d="M5 20h14"/>',
    spark: '<path d="M12 3v4M12 17v4M3 12h4M17 12h4"/><path d="m6.5 6.5 2 2M15.5 15.5l2 2M6.5 17.5l2-2M15.5 8.5l2-2"/>',
    plus: '<path d="M12 5v14M5 12h14"/>',
    globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3a14 14 0 0 1 0 18a14 14 0 0 1 0-18"/>',
    close: '<path d="M6 6l12 12M18 6 6 18"/>',
    pulse: '<path d="M3 12h4l3-7 4 14 3-7h4"/>',
  };
  IL.icon = function (name, size) {
    var s = size || 16;
    return '<svg width="' + s + '" height="' + s + '" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + (I[name] || "") + "</svg>";
  };

  /* ── Theme ───────────────────────────────────────────────────────────── */
  IL.theme = function () { return document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light"; };
  IL.setTheme = function (t) {
    if (t === "dark") document.documentElement.setAttribute("data-theme", "dark");
    else document.documentElement.removeAttribute("data-theme");
    try { localStorage.setItem("il-theme", t); } catch (_) {}
    if (window.syncBrowserChrome) window.syncBrowserChrome();
    document.dispatchEvent(new CustomEvent("il:theme", { detail: t }));
  };

  /* ── Shell: top bar and phone tab bar come from shell.js, the same file
     every page on the site uses; this adds the app's footer. ─────────── */
  IL.shell = function (active) {
    document.body.classList.add("il-app");
    if (window.ILShell) window.ILShell.mount({ active: active });
    var foot = document.getElementById("il-foot");
    if (foot) {
      foot.className = "il-foot";
      foot.innerHTML =
        "<span>\u00a9 " + new Date().getFullYear() + " ImpliedLens. Research, not investment advice.</span>" +
        '<a href="/methodology">How the score works</a><a href="/data-sources">Data sources</a><a href="/pricing" data-show="upgrade">Pricing</a><a href="/learn">Learn</a>' +
        '<a href="/privacy">Privacy</a><a href="/terms">Terms</a><a href="/support">Support</a>' +
        '<a class="il-foot-credit" href="https://logo.dev" target="_blank" rel="noopener" hidden>Logos provided by Logo.dev</a>';
      /* Logo.dev's free plan asks for this credit wherever its logos appear. */
      IL.logos().then(function (on) { var c = foot.querySelector(".il-foot-credit"); if (c && on) c.hidden = false; });
    }
  };

  /* Index funds and sector ETFs for the day, from /api/market/landing-summary
     (cached five minutes on the server and in this tab). */
  IL.marketSummary = function () {
    try { var c = JSON.parse(sessionStorage.getItem("il-mkt") || "null"); if (c && Date.now() - c.at < 5 * 60 * 1000) return Promise.resolve(c.data); } catch (_) {}
    return IL.api("/api/market/landing-summary?window=1M").then(function (res) {
      if (!res.ok || !res.data) return null;
      try { sessionStorage.setItem("il-mkt", JSON.stringify({ at: Date.now(), data: res.data })); } catch (_) {}
      return res.data;
    });
  };
  /* Company names from filings: drop state suffixes ("/De", "/New/") and
     fix all-caps. */
  /* Company names as people write them. SEC filer names arrive in capitals,
     sometimes only partly ("NEWMONT Corp", "ELI LILLY & Co"), with suffixes
     like /DE/. When a name is written in capitals, its capitalised words are
     set in title case, except real acronyms and brands written in capitals. */
  var NAME_AS = { NVIDIA: "NVIDIA", ONEOK: "ONEOK", JPMORGAN: "JPMorgan", INTL: "International", HSBC: "HSBC", ASML: "ASML", AMETEK: "AMETEK", AECOM: "AECOM", IDEXX: "IDEXX", NASDAQ: "Nasdaq", PAYPAL: "PayPal", EBAY: "eBay", FEDEX: "FedEx", MCDONALDS: "McDonald's", "MCDONALD'S": "McDonald's" };
  var ACRONYM = /^(IBM|AMD|CVS|UPS|AES|PPG|CSX|BNY|HCA|DTE|PNC|KLA|NXP|RTX|CME|AMC|GE|HP|LLC|LP|PLC|NV|SA|AG|US|USA|II|III|REIT|ETF|SPDR|DR|NRG|ADM|CF|EOG|EQT|IQVIA|MSCI|TJX|WEC|AIG|ICE|MGM|PTC|STE|TPR|ON|AT|PG|ATO|CBRE|CDW|LKQ|NOV|DXC|SBA|EPAM|IPG)$/;
  IL.cleanName = function (n) {
    n = String(n || "").replace(/\s*\/[A-Za-z]{2,4}\/?\s*$/, "").replace(/\s+\/[A-Za-z]+\//g, " ").trim();
    if (!/\b[A-Z]{4,}\b/.test(n) && n !== n.toUpperCase()) return n;      // already written normally
    return n.split(/(\s+)/).map(function (w) {
      var core = w.replace(/[.,]+$/, ""), tail = w.slice(core.length);
      if (!/^[A-Z][A-Z'.]+$/.test(core)) return w;                      // mixed case, digits or & (3M, AT&T)
      if (NAME_AS[core]) return NAME_AS[core] + tail;
      if (ACRONYM.test(core)) return w;
      if (/^(INC|CORP|CO|LTD)$/.test(core)) return core.charAt(0) + core.slice(1).toLowerCase() + tail;
      return core.charAt(0) + core.slice(1).toLowerCase() + tail;
    }).join("");
  };


  /* ── One definition of "past year" for every surface (audit F04) ───────
     52 weeks back from the latest daily close, using the last close on or
     before that date: the same rule lib/sec-fundamentals.js returnOver()
     uses for the momentum grade. bars: [{ time (seconds), close }]. */
  IL.YEAR_DAYS = 364;
  IL.windowStart = function (bars, days) {
    if (!bars || !bars.length) return 0;
    var from = bars[bars.length - 1].time - days * 86400, at = -1;
    for (var i = bars.length - 1; i >= 0; i--) if (bars[i].time <= from) { at = i; break; }
    return at < 0 ? 0 : at;
  };
  IL.yearReturn = function (bars) {
    if (!bars || bars.length < 2) return null;
    var last = bars[bars.length - 1], from = last.time - IL.YEAR_DAYS * 86400;
    if (bars[0].time > from + 4 * 86400) return null;      // less than a year of history
    var base = bars[IL.windowStart(bars, IL.YEAR_DAYS)];
    return base && base.close > 0 ? (last.close / base.close - 1) * 100 : null;
  };

  /* ── How many companies we grade: one number, from one response ────────
     Copy that mentions the count marks it with data-graded; the text inside
     is the fallback until the leaderboard answers (audit F16). */
  var gradedP = null;
  IL.graded = function () {
    if (!gradedP) gradedP = IL.api("/api/lens-leaders").then(function (r) { return r && r.data && r.data.universe > 0 ? r.data.universe : null; }).catch(function () { return null; });
    return gradedP;
  };
  IL.fillGraded = function (root) {
    var els = (root || document).querySelectorAll("[data-graded]");
    if (!els.length) return;
    IL.graded().then(function (n) { if (n) Array.prototype.forEach.call(els, function (el) { el.textContent = String(n); }); });
  };

  /* ── Search with suggestions ─────────────────────────────────────────── */
  IL.go = function (sym) {
    sym = String(sym || "").trim().toUpperCase().replace(/[^A-Z0-9.^-]/g, "");
    if (sym) location.href = "/research/" + encodeURIComponent(sym);
  };

  function wireSearch(input, list, onPick) {
    if (!input || !list) return;
    var pick = function (sym) { if (onPick) { input.value = ""; close(); onPick(String(sym || "").trim().toUpperCase()); } else IL.go(sym); };
    /* Suggestions belong to the text they were fetched for: Enter uses them
       only when they match the box, otherwise it asks for the current text
       first (typing "amd" fast and pressing Enter picks AMD, not the first
       hit for "a"). An exact symbol wins unless a row was arrowed to. */
    var items = [], itemsFor = null, sel = -1, moved = false, seq = 0, timer = null;
    function best(q) {
      if (moved && items[sel]) return items[sel].symbol;
      var Q = q.toUpperCase();
      for (var i = 0; i < items.length; i++) if (String(items[i].symbol).toUpperCase() === Q) return items[i].symbol;
      return items[0] ? items[0].symbol : q;
    }
    function close() { list.hidden = true; input.setAttribute("aria-expanded", "false"); sel = -1; }
    function paint() {
      if (!items.length) {
        list.innerHTML = '<div class="il-sugg-empty">No match. Press Enter to open ' + IL.h(input.value.trim().toUpperCase()) + " anyway.</div>";
      } else {
        list.innerHTML = items.map(function (it, i) {
          return '<button type="button" role="option" class="il-sugg-item" id="il-sugg-' + i + '" data-sym="' + IL.h(it.symbol) + '" aria-selected="' + (i === sel) + '">' +
            '<span class="il-sugg-sym">' + IL.h(it.symbol) + '</span><span class="il-sugg-name">' + IL.h(IL.cleanName(it.name || "")) + "</span></button>";
        }).join("");
      }
      list.hidden = false; input.setAttribute("aria-expanded", "true");
      if (sel >= 0) input.setAttribute("aria-activedescendant", "il-sugg-" + sel); else input.removeAttribute("aria-activedescendant");
    }
    function query(then) {
      var q = input.value.trim();
      if (!q) { close(); return; }
      var my = ++seq;
      IL.api("/api/search?q=" + encodeURIComponent(q)).then(function (res) {
        if (my !== seq) return;
        if (!res.ok && then) { then(null); return; }
        items = (res.data && res.data.results ? res.data.results : []).slice(0, 8);
        itemsFor = q; sel = items.length ? 0 : -1; moved = false;
        if (then) then(q); else paint();
      });
    }
    function enter() {
      var q = input.value.trim(); if (!q) return;
      clearTimeout(timer);
      if (itemsFor === q) { pick(best(q)); return; }
      query(function (got) { pick(got ? best(got) : q); });
    }
    input.addEventListener("input", function () { clearTimeout(timer); moved = false; timer = setTimeout(function () { query(); }, 110); });
    input.addEventListener("focus", function () { if (input.value.trim()) query(); });
    input.addEventListener("keydown", function (e) {
      if (e.key === "ArrowDown" && items.length) { e.preventDefault(); sel = (sel + 1) % items.length; moved = true; paint(); }
      else if (e.key === "ArrowUp" && items.length) { e.preventDefault(); sel = (sel - 1 + items.length) % items.length; moved = true; paint(); }
      else if (e.key === "Enter") { e.preventDefault(); if (!e.isComposing) enter(); }
      else if (e.key === "Escape") { close(); input.blur(); }
    });
    list.addEventListener("mousedown", function (e) { e.preventDefault(); });
    list.addEventListener("click", function (e) {
      var b = e.target.closest("[data-sym]"); if (b) pick(b.getAttribute("data-sym"));
    });
    input.addEventListener("blur", function () { setTimeout(close, 120); });
  }
  IL.wireSearch = wireSearch;
  IL.wireSearchPick = function (input, list, onPick) { wireSearch(input, list, onPick); };

  /* ── Toast ───────────────────────────────────────────────────────────── */
  var toastEl = null, toastTimer = null;
  IL.toast = function (msg) {
    if (!toastEl) {
      toastEl = document.createElement("div");
      toastEl.className = "il-toast"; toastEl.setAttribute("role", "status"); toastEl.setAttribute("aria-live", "polite");
      document.body.appendChild(toastEl);
    }
    toastEl.textContent = msg;
    requestAnimationFrame(function () { toastEl.classList.add("show"); });
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { toastEl.classList.remove("show"); }, 2600);
  };

  /* ── Dialog ──────────────────────────────────────────────────────────── */
  IL.dialog = function (html, onMount) {
    var d = document.createElement("dialog");
    d.className = "il-dialog";
    d.innerHTML = '<div class="il-dialog-in">' + html + "</div>";
    /* Every dialog is named by its own heading (audit F09). */
    var hd = d.querySelector("h1, h2, h3");
    if (hd) { if (!hd.id) hd.id = "il-dlg-" + Math.random().toString(36).slice(2, 8); d.setAttribute("aria-labelledby", hd.id); }
    document.body.appendChild(d);
    d.addEventListener("close", function () { d.remove(); });
    d.addEventListener("click", function (e) { if (e.target === d) d.close(); });
    d.addEventListener("click", function (e) { if (e.target.closest("[data-close]")) d.close(); });
    if (onMount) onMount(d);
    d.showModal();
    return d;
  };

  /* ── Tooltips: any element with data-tip ─────────────────────────────── */
  var pop = null;
  function showTip(el) {
    if (!pop) { pop = document.createElement("div"); pop.className = "tip-pop"; pop.setAttribute("role", "tooltip"); pop.id = "il-tip"; document.body.appendChild(pop); }
    pop.textContent = el.getAttribute("data-tip");
    pop.style.display = "block";
    var r = el.getBoundingClientRect(), pw = Math.min(280, window.innerWidth - 24);
    pop.style.maxWidth = pw + "px";
    var pr = pop.getBoundingClientRect();
    var left = Math.max(12, Math.min(window.innerWidth - pr.width - 12, r.left + r.width / 2 - pr.width / 2));
    var top = r.top - pr.height - 8;
    if (top < 8) top = r.bottom + 8;
    pop.style.left = left + window.scrollX + "px";
    pop.style.top = top + window.scrollY + "px";
    el.setAttribute("aria-describedby", "il-tip");
  }
  function hideTip() { if (pop) pop.style.display = "none"; }
  document.addEventListener("mouseover", function (e) { var t = e.target.closest && e.target.closest("[data-tip]"); if (t) showTip(t); });
  document.addEventListener("mouseout", function (e) { var t = e.target.closest && e.target.closest("[data-tip]"); if (t) hideTip(); });
  document.addEventListener("focusin", function (e) { var t = e.target.closest && e.target.closest("[data-tip]"); if (t) showTip(t); });
  document.addEventListener("focusout", hideTip);
  window.addEventListener("scroll", hideTip, { passive: true });
  IL.tip = function (text) { return '<button type="button" class="tip" data-tip="' + IL.h(text) + '" aria-label="What is this?">?</button>'; };

  /* ── Gates: what to show when data needs an account or Pro ───────────── */
  IL.gate = function (kind, what, opts) {
    opts = opts || {};
    var center = opts.center ? " center" : "";
    if (opts.slim) {
      var href = kind === "pro" ? "/pricing" : IL.signupHref();
      return '<div class="gate slim"><span class="gate-ico">' + IL.icon("lock") + '</span><span class="gate-t">' + IL.h(what || "Part of Pro") + '</span><a class="btn sm" href="' + href + '">' + (kind === "pro" ? "See Pro" : "Create a free account") + "</a></div>";
    }
    if (kind === "pro") {
      return '<div class="gate' + center + '"><span class="gate-ico">' + IL.icon("lock") + '</span>' +
        '<div class="gate-t">' + IL.h(what || "This is part of Pro") + "</div>" +
        '<div class="gate-s">' + IL.h(opts.why || "Pro unlocks every tab, unlimited lookups, alerts, 10-year projections and the cash-flow model. $7.99 a month after a 30-day free trial. A card is required to start; nothing is charged for 30 days, and you can cancel any time.") + "</div>" +
        /* Straight to checkout (site bar, data-checkout); the plans page is
           one link away for anyone who wants to compare first. */
        '<div class="row wrap"><a class="btn primary" href="/pricing" data-checkout="monthly">Start the 30-day free trial</a><a class="btn ghost" href="/pricing">Compare plans</a></div></div>';
    }
    if (kind === "limit") {
      var signedIn = !!IL.user;
      return '<div class="gate' + center + '"><span class="gate-ico">' + IL.icon("lock") + '</span>' +
        '<div class="gate-t">You have used today’s free lookups</div>' +
        '<div class="gate-s">' + (signedIn ? "Free accounts can open a few new companies a day. Pro has no limit." : "Create a free account for more lookups each day, or start Pro for no limit.") + "</div>" +
        '<div class="row wrap">' + (signedIn ? "" : '<a class="btn primary" href="' + IL.signupHref() + '">Create a free account</a>') +
        '<a class="btn' + (signedIn ? " primary" : "") + '" href="/pricing">See Pro</a></div></div>';
    }
    return '<div class="gate' + center + '"><span class="gate-ico">' + IL.icon("lock") + '</span>' +
      '<div class="gate-t">' + IL.h(what || "Create a free account to see this") + "</div>" +
      '<div class="gate-s">' + IL.h(opts.why || "A free account unlocks financial statements, earnings history and a watchlist. No card needed.") + "</div>" +
      '<div class="row wrap"><a class="btn primary" href="' + IL.signupHref() + '">Create a free account</a><a class="btn ghost" href="' + IL.loginHref() + '">Log in</a></div></div>';
  };


  /* ── Plates: the engraved art behind the top of a page ───────────────── */
  var PLATE_SRC = { engraved: "/share/engraved-v1.webp", atlas: "/share/atlas-v1.webp", globe: "/share/globe-v1.webp", ledger: "/share/ledger-v1.webp", dial: "/share/dial-v1.webp" };
  IL.plateSrc = function (name) { return PLATE_SRC[name] || PLATE_SRC.engraved; };
  /* Put a plate behind a hero block. The art sits to the right and fades
     out to the left and the bottom, so text and numbers stay on calm ground. */
  IL.plate = function (host, name, pos) {
    if (!host) return;
    host.classList.add("plate");
    host.style.setProperty("--plate", "url(" + IL.plateSrc(name) + ")");
    if (pos) host.style.setProperty("--plate-pos", pos);
  };


  /* ── Share images: one dialog for every exportable widget ───────────────
     IL.shareImage({ title, text, file, styles: ["engraved", …],
                     render: function (style, plateImage) { return canvas; } })
     Shows the image with a background switch (remembered per viewer), a
     suggested post, Copy, Download and Share / Post on X. */
  var STYLE_LABEL = { engraved: "Engraved", atlas: "Atlas", globe: "Globe", ledger: "Ledger", dial: "Dial", plain: "Plain" };
  var plateImgs = {};
  IL.loadPlate = function (style) {
    if (!plateImgs[style]) plateImgs[style] = new Promise(function (res) {
      if (style === "plain" || !PLATE_SRC[style]) return res(null);
      var im = new Image(); im.onload = function () { res(im); }; im.onerror = function () { res(null); }; im.src = PLATE_SRC[style];
    });
    return plateImgs[style];
  };
  IL.shareFonts = function () {
    var fonts = ["700 40px Inter", "600 40px Inter", "500 40px Inter", "400 40px Inter", "500 40px 'IBM Plex Sans'", "600 40px 'IBM Plex Sans'"];
    return document.fonts && document.fonts.load ? Promise.all(fonts.map(function (f) { return document.fonts.load(f).catch(function () {}); })) : Promise.resolve();
  };
  function pickStyle(styles, set) {
    var v = null;
    try { if (set) localStorage.setItem("il-share-style", set); v = localStorage.getItem("il-share-style"); } catch (_) { v = set; }
    return styles.indexOf(v) >= 0 ? v : styles[0];
  }
  IL.shareImage = function (o) {
    var styles = o.styles && o.styles.length ? o.styles : ["engraved"];
    var style = pickStyle(styles), name = (o.file || "impliedlens") + ".png";
    Promise.all([IL.shareFonts(), IL.loadPlate(style)]).then(function (r) {
      var c = o.render(style, r[1]), href = c.toDataURL("image/png"), file = null;
      function toFile(cv) { if (cv.toBlob && window.File) cv.toBlob(function (b) { if (b) file = new File([b], name, { type: "image/png" }); }, "image/png"); }
      toFile(c);
      var canShare = !!(navigator.canShare && window.File);
      var seg = styles.length > 1 ? '<div class="row wrap" role="group" aria-label="Background" style="gap:6px;margin:10px 0 2px">' + styles.map(function (k) {
        return '<button class="btn' + (k === style ? " primary" : " ghost") + '" type="button" data-plate="' + k + '" aria-pressed="' + (k === style) + '">' + (STYLE_LABEL[k] || k) + "</button>";
      }).join("") + "</div>" : "";
      IL.dialog('<h2>' + IL.h(o.title || "Share") + '</h2><img id="sc-img" src="' + href + '" alt="' + IL.h(o.alt || ("Share image preview. " + (o.text || o.title || "ImpliedLens"))) + '" style="width:100%;border-radius:10px;border:1px solid var(--line)">' + seg +
        '<label class="field">Suggested post<textarea class="input" rows="3" style="height:auto;padding:10px 12px" id="sc-text">' + IL.h(o.text || "") + "</textarea></label>" +
        '<div class="row wrap" style="justify-content:flex-end"><button class="btn ghost" type="button" data-close>Close</button><button class="btn" type="button" id="sc-copy">Copy text</button><a class="btn" id="sc-dl" href="' + href + '" download="' + IL.h(name) + '">Download image</a>' +
        (canShare ? '<button class="btn primary" type="button" id="sc-share">Share</button>' : '<a class="btn primary" target="_blank" rel="noopener" href="https://x.com/intent/post?text=' + encodeURIComponent(o.text || "") + '">Post on X</a>') + "</div>",
        function (d) {
          d.style.width = "min(640px, calc(100vw - 32px))";
          d.querySelector("#sc-copy").addEventListener("click", function () { var tx = d.querySelector("#sc-text").value; (navigator.clipboard ? navigator.clipboard.writeText(tx) : Promise.reject()).then(function () { IL.toast("Copied"); }, function () { IL.toast("Copy failed"); }); });
          var sb = d.querySelector("#sc-share");
          if (sb) sb.addEventListener("click", function () {
            var payload = { text: d.querySelector("#sc-text").value };
            if (file && navigator.canShare({ files: [file] })) payload.files = [file];
            navigator.share(payload).catch(function () {});
          });
          Array.prototype.forEach.call(d.querySelectorAll("[data-plate]"), function (b) {
            b.addEventListener("click", function () {
              var k = pickStyle(styles, b.getAttribute("data-plate"));
              Array.prototype.forEach.call(d.querySelectorAll("[data-plate]"), function (x) { var on = x === b; x.className = "btn" + (on ? " primary" : " ghost"); x.setAttribute("aria-pressed", String(on)); });
              IL.loadPlate(k).then(function (im) { var cv = o.render(k, im), u = cv.toDataURL("image/png"); d.querySelector("#sc-img").src = u; d.querySelector("#sc-dl").href = u; toFile(cv); });
            });
          });
        });
    });
  };
  /* Drawing helpers for 1200×630 share images. */
  IL.cardKit = function (x) {
    var hasLS = "letterSpacing" in x;
    var K = {
      C: { bg: "#10110F", text: "#F3F0E7", t2: "#B9B6AB", t3: "#8C897F", gold: "#E5B65A", gain: "#4CC38A", gradeB: "#8FD0A4", amber: "#E5B65A", loss: "#F07B7B", rule: "rgba(243,240,231,0.12)" },
      sans: "Inter, system-ui, sans-serif", nums: "'IBM Plex Sans', Inter, sans-serif", DASH: "—",
      font: function (w, px, fam) { return w + " " + px + "px " + fam; },
      width: function (str, f, track) { x.font = f; if (hasLS) x.letterSpacing = (track || 0) + "px"; var w = x.measureText(str).width; if (hasLS) x.letterSpacing = "0px"; return w; },
      box: function (str, X, Y, w, h, f, color, align, track) {
        x.font = f; x.fillStyle = color; x.textAlign = align || "left"; x.textBaseline = "alphabetic";
        if (hasLS) x.letterSpacing = (track || 0) + "px";
        var m = x.measureText("Hg0"), asc = m.actualBoundingBoxAscent, desc = m.actualBoundingBoxDescent;
        var base = Y + (h - (asc + desc)) / 2 + asc, ax = align === "center" ? X + w / 2 : align === "right" ? X + w : X;
        x.fillText(str, ax, base); var tw = x.measureText(str).width;
        if (hasLS) x.letterSpacing = "0px";
        return { w: tw, base: base };
      },
      fit: function (str, wt, fam, max, min, maxW, track) { var px = max; while (px > min && K.width(str, K.font(wt, px, fam), track) > maxW) px -= 1; return px; },
      ellipsize: function (str, f, maxW) { str = String(str || ""); if (K.width(str, f) <= maxW) return str; while (str.length > 1 && K.width(str + "…", f) > maxW) str = str.slice(0, -1); return str.replace(/\s+$/, "") + "…"; },
      gradeCol: function (g) { g = String(g || "").charAt(0); return g === "A" ? K.C.gain : g === "B" ? K.C.gradeB : g === "C" ? K.C.amber : g ? K.C.loss : K.C.t3; },
      /* The plate with feathered veils: two text columns, a lit middle. */
      plate: function (plate, W, H) {
        x.fillStyle = K.C.bg; x.fillRect(0, 0, W, H);
        if (plate) x.drawImage(plate, 0, 0, W, H);
        var vl = x.createLinearGradient(0, 0, 600, 0);
        vl.addColorStop(0, "rgba(16,17,15,0.86)"); vl.addColorStop(0.62, "rgba(16,17,15,0.72)"); vl.addColorStop(0.86, "rgba(16,17,15,0.28)"); vl.addColorStop(1, "rgba(16,17,15,0)");
        x.fillStyle = vl; x.fillRect(0, 0, 600, H);
        var vr = x.createLinearGradient(740, 0, W, 0);
        vr.addColorStop(0, "rgba(16,17,15,0)"); vr.addColorStop(0.3, "rgba(16,17,15,0.6)"); vr.addColorStop(0.55, "rgba(16,17,15,0.8)"); vr.addColorStop(1, "rgba(16,17,15,0.86)");
        x.fillStyle = vr; x.fillRect(740, 0, W - 740, H);
        var vb = x.createLinearGradient(0, 540, 0, H);
        vb.addColorStop(0, "rgba(16,17,15,0)"); vb.addColorStop(0.45, "rgba(16,17,15,0.8)"); vb.addColorStop(1, "rgba(16,17,15,0.92)");
        x.fillStyle = vb; x.fillRect(0, 540, W, H - 540);
      },
      /* The plate under one even veil, for layouts with text everywhere. */
      plateFlat: function (plate, W, H, a) {
        x.fillStyle = K.C.bg; x.fillRect(0, 0, W, H);
        if (plate) x.drawImage(plate, 0, 0, W, H);
        x.fillStyle = "rgba(16,17,15," + (a || 0.72) + ")"; x.fillRect(0, 0, W, H);
        var vb = x.createLinearGradient(0, 540, 0, H); vb.addColorStop(0, "rgba(16,17,15,0)"); vb.addColorStop(1, "rgba(16,17,15,0.9)");
        x.fillStyle = vb; x.fillRect(0, 540, W, H - 540);
      },
      brand: function (label) {
        var bw = K.box("Implied", 48, 32, 240, 28, K.font(700, 23, K.sans), K.C.text).w;
        K.box("Lens", 48 + bw, 32, 240, 28, K.font(700, 23, K.sans), K.C.gold);
        if (label) K.box(label, 692, 38, 460, 20, K.font(500, 13, K.sans), K.C.t2, "right", 1);
      },
      footer: function (url) {
        x.fillStyle = K.C.rule; x.fillRect(48, 566, 1104, 1);
        K.box(url, 48, 586, 690, 23, K.font(600, 18, K.sans), K.C.text);
        K.box("Educational research · not investment advice", 792, 590, 360, 18, K.font(400, 13, K.sans), K.C.t3, "right");
      }
    };
    return K;
  };

  /* ── Widgets: one frame and one set of tools for every tool on the site ──
     <section data-w="expand,share,csv" data-w-title="…">. The tools sit top
     right and survive the section being repainted. Actions:
       expand  open the widget large in a dialog
       share   IL.widgetShare[id]() if the page registers one
       csv     download the widget's first table as CSV */
  IL.widgetShare = {};
  function tableCsv(el, name) {
    var t = el.querySelector("table"); if (!t) { IL.toast("Nothing to export yet."); return; }
    var rows = Array.prototype.map.call(t.querySelectorAll("tr"), function (tr) {
      return Array.prototype.map.call(tr.querySelectorAll("th,td"), function (c) { var v = c.innerText.replace(/\s+/g, " ").trim(); return /[",\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; }).join(",");
    }).join("\n");
    var a = document.createElement("a");
    a.href = "data:text/csv;charset=utf-8," + encodeURIComponent(rows); a.download = (name || "impliedlens") + ".csv";
    document.body.appendChild(a); a.click(); a.remove();
  }
  function expandWidget(el) {
    var clone = el.cloneNode(true);
    var tools = clone.querySelector(".w-tools"); if (tools) tools.remove();
    var src = el.querySelectorAll("canvas"), dst = clone.querySelectorAll("canvas");
    Array.prototype.forEach.call(dst, function (c, i) { try { c.getContext("2d").drawImage(src[i], 0, 0); } catch (_) {} });
    clone.removeAttribute("id"); clone.classList.add("w-big");
    IL.dialog('<div class="w-dlg-h"><h2>' + IL.h(el.getAttribute("data-w-title") || "") + '</h2><button class="btn ghost" type="button" data-close>Close</button></div>', function (d) {
      d.classList.add("w-dlg"); d.querySelector(".il-dialog-in").appendChild(clone);
    });
  }
  function toolsHtml(el) {
    var kinds = String(el.getAttribute("data-w") || "").split(",").map(function (k) { return k.trim(); }).filter(Boolean);
    var title = el.getAttribute("data-w-title") || "this";
    var label = { expand: "Open " + title + " larger", share: "Share " + title + " as an image", csv: "Download " + title + " as CSV" };
    var icon = { expand: "expand", share: "share", csv: "download" };
    return kinds.filter(function (k) { return icon[k] && (k !== "share" || IL.widgetShare[el.id]); }).map(function (k) {
      return '<button class="w-btn" type="button" data-w-act="' + k + '" aria-label="' + IL.h(label[k]) + '" title="' + IL.h(label[k]) + '">' + IL.icon(icon[k], 15) + "</button>";
    }).join("");
  }
  function ensureTools(el) {
    if (el.querySelector(":scope > .w-tools")) return;
    var html = toolsHtml(el); if (!html) return;
    var box = document.createElement("div"); box.className = "w-tools"; box.innerHTML = html;
    el.appendChild(box);
  }
  IL.widgets = function (root) {
    root = root || document;
    IL.fillGraded(root);
    Array.prototype.forEach.call(root.querySelectorAll("[data-w]"), function (el) {
      el.classList.add("w");
      ensureTools(el);
      if (el.__wObs) return;
      el.__wObs = new MutationObserver(function () { ensureTools(el); });
      el.__wObs.observe(el, { childList: true });
      el.addEventListener("click", function (e) {
        var b = e.target.closest("[data-w-act]"); if (!b || !el.contains(b)) return;
        var k = b.getAttribute("data-w-act");
        if (k === "expand") expandWidget(el);
        else if (k === "csv") tableCsv(el, (el.getAttribute("data-w-title") || "table").toLowerCase().replace(/[^a-z0-9]+/g, "-"));
        else if (k === "share" && IL.widgetShare[el.id]) IL.widgetShare[el.id]();
      });
    });
  };

  /* ── Brand pieces ────────────────────────────────────────────────────── */
  var SECTOR_HUE = { tech: 212, technology: 212, health: 158, "health care": 158, healthcare: 158, financ: 42, bank: 42, consumer: 18, retail: 18, communication: 278, media: 278, energy: 28, util: 192, industr: 0, "real est": 330, reit: 330, staple: 95, material: 120 };
  IL.monoHue = function (t, sector) {
    t = String(t || "?").toUpperCase();
    var s = String(sector || "").toLowerCase();
    for (var k in SECTOR_HUE) { if (s.indexOf(k) >= 0) return SECTOR_HUE[k]; }
    var hsh = 0; for (var i = 0; i < t.length; i++) hsh = (hsh * 31 + t.charCodeAt(i)) % 360;
    return hsh;
  };
  /* Company mark: the real logo when we have one, otherwise one letter in a
     neutral circle (not the ticker again, which sits right beside it).
     Logos come from /api/logo, our own cached copy, so visitors never load
     a third party. Nothing is requested until the server says logos are on. */
  var logosOn = null;
  /* Marks only show when logos are on: an empty circle with letters in it is
     filler. The last answer is remembered so the slot is right from paint. */
  try { if (localStorage.getItem("il-logos") === "1") document.documentElement.classList.add("il-logos"); } catch (_) {}
  IL.logos = function () {
    if (!logosOn) logosOn = fetch("/api/logo-status", { credentials: "same-origin" }).then(function (r) { return r.ok ? r.json() : null; }).then(function (j) { return !!(j && j.enabled); }).catch(function () { return false; })
      .then(function (on) {
        document.documentElement.classList.toggle("il-logos", on);
        try { localStorage.setItem("il-logos", on ? "1" : "0"); } catch (_) {}
        return on;
      });
    return logosOn;
  };
  IL.logos();
  function fillLogos(root) {
    IL.logos().then(function (on) {
      if (!on) return;
      Array.prototype.forEach.call((root || document).querySelectorAll(".mono[data-t]:not([data-logo])"), function (m) {
        m.setAttribute("data-logo", "1");
        var img = new Image();
        img.className = "mono-img"; img.alt = ""; img.decoding = "async"; img.loading = "lazy";
        img.onload = function () { if (img.naturalWidth > 1) m.classList.add("has-logo"); else img.remove(); };
        img.onerror = function () { img.remove(); };
        img.src = "/api/logo/" + encodeURIComponent(m.getAttribute("data-t"));
        m.appendChild(img);
      });
    });
  }
  IL.fillLogos = fillLogos;
  if (window.MutationObserver) {
    var pend = false;
    new MutationObserver(function () {
      if (pend) return; pend = true;
      (window.requestAnimationFrame || setTimeout)(function () { pend = false; if (document.querySelector(".mono[data-t]:not([data-logo])")) fillLogos(document); });
    }).observe(document.documentElement, { childList: true, subtree: true });
  }
  IL.mono = function (t, sector, size) {
    t = String(t || "?").toUpperCase();
    var letter = t.replace(/[^A-Z0-9]/g, "").charAt(0) || "?";
    return '<span class="mono' + (size ? " " + size : "") + '" data-t="' + IL.h(t) + '" aria-hidden="true"><span class="mono-l">' + IL.h(letter) + "</span></span>";
  };
  IL.eyebrow = function (text) { return '<span class="eyebrow">' + IL.h(text) + "</span>"; };
  /* A grade is a letter, set like type, not a coloured badge. Its tone steps
     down from A to F in lightness only (see .gchip in lens.css). */
  /* ── How a grade is worked out ─────────────────────────────────────────
     Any grade or LensScore on any page can open its working: tap it.
     IL.gchip(grade, ticker, factor) and IL.scorePill(score, ticker) draw
     tappable versions; one listener opens the panel for anything with
     data-explain. A page that already holds the full grades for a company
     (the stock page) puts them in IL.explainData[ticker] so the panel shows
     exactly its numbers; anywhere else the panel asks /api/lens-explain,
     which grades from the same stored data as the screener and watchlist. */
  var LX_FACTORS = [["value", "Value"], ["growth", "Growth"], ["profitability", "Profitability"], ["health", "Financial health"], ["momentum", "Momentum"]];
  var LX_SCALE = [[90, "A+"], [80, "A"], [73, "A\u2212"], [67, "B+"], [60, "B"], [53, "B\u2212"], [47, "C+"], [40, "C"], [33, "C\u2212"], [27, "D+"], [20, "D"], [13, "D\u2212"], [0, "F"]];
  IL.explainData = IL.explainData || {};
  var lxCache = {};
  function lxGrade(g) { return g ? String(g).replace("-", "\u2212") : "\u2014"; }
  function lxNum(v, fmt) {
    if (v === null || v === undefined || !isFinite(Number(v))) return "\u2014";
    var n = Number(v), a = Math.abs(n), neg = n < 0 ? "\u2212" : "";
    if (fmt === "%") return neg + (a >= 100 ? a.toFixed(0) : a.toFixed(1)) + "%";
    if (fmt === "pp") return (n >= 0 ? "+" : "\u2212") + a.toFixed(1) + " pts";
    if (fmt === "x") return neg + (a >= 100 ? a.toFixed(0) : a.toFixed(1)) + "\u00d7";
    return n.toFixed(2);
  }
  function lxPeers(g) {
    var n = g.peerCount, grp = g.groupName || g.sectorName || "its sector";
    return (n ? n + " " : "") + (g.basis === "all" ? "companies we grade" : String(grp).toLowerCase() + " companies");
  }
  IL.gchip = function (g, t, key) {
    var letter = IL.h(String(g || "").charAt(0)), text = g ? IL.h(lxGrade(g)) : "\u2014";
    if (!t || !key || !g) return '<span class="gchip" data-g="' + letter + '">' + text + "</span>";
    var name = (LX_FACTORS.filter(function (f) { return f[0] === key; })[0] || [key, key])[1];
    return '<button type="button" class="gchip lx-btn" data-g="' + letter + '" data-explain="' + IL.h(t) + '" data-ek="' + IL.h(key) + '" aria-label="' + IL.h(name + " grade " + lxGrade(g) + ": how it is worked out") + '">' + text + "</button>";
  };
  IL.scorePill = function (score, t) {
    if (score === null || score === undefined || !isFinite(Number(score))) return '<span class="faint">\u2014</span>';
    var s = Number(score).toFixed(1);
    if (!t) return '<span class="pill score ' + IL.scoreTone(score) + '">' + s + "</span>";
    return '<button type="button" class="pill score lx-btn ' + IL.scoreTone(score) + '" data-explain="' + IL.h(t) + '" data-ek="score" aria-label="' + IL.h("LensScore " + s + ": how it is worked out") + '">' + s + "</button>";
  };

  function lxScoreView(g) {
    var w = g.weights || {}, fs = g.factors || [], used = fs.filter(function (f) { return f.percentile !== null && f.percentile !== undefined; });
    var wSum = used.reduce(function (s, f) { return s + (w[f.key] || 0); }, 0) || 1;
    var rows = LX_FACTORS.map(function (pair) {
      var f = fs.filter(function (x) { return x.key === pair[0]; })[0], wt = w[pair[0]] || 0;
      if (!f || f.percentile === null || f.percentile === undefined) return '<div class="lx-row off"><span class="lx-n">' + pair[1] + '</span><span class="faint">Not enough reported data, so it is left out.</span></div>';
      var share = wt / wSum, contrib = f.percentile * share;
      return '<button type="button" class="lx-row lx-go" data-to="' + pair[0] + '"><span class="lx-n">' + pair[1] + "</span>" +
        '<span class="lx-g">' + IL.h(lxGrade(f.grade)) + "</span>" +
        '<span class="lx-bar"><i style="width:' + Math.max(2, Math.min(100, f.percentile)) + '%"></i></span>' +
        '<span class="num lx-p">' + Math.round(f.percentile) + "</span>" +
        '<span class="num faint lx-w">\u00d7 ' + Math.round(share * 100) + "%</span>" +
        '<span class="num lx-c">' + contrib.toFixed(1) + "</span></button>";
    }).join("");
    var blend = g.composite !== null && g.composite !== undefined ? Number(g.composite) : used.reduce(function (s, f) { return s + f.percentile * (w[f.key] || 0) / wSum; }, 0);
    var rp = g.rankPercentile, uni = g.universeCount;
    var capped = g.cap !== null && g.cap !== undefined && g.uncapped !== null && g.uncapped !== undefined && Number(g.uncapped) > Number(g.cap);
    var capLine = capped
      ? '<p class="lx-cap"><b>Held at ' + Number(g.cap).toFixed(1) + ".</b> " + IL.h((g.caps || []).join(" ")) + " Without it the score would be " + Number(g.uncapped).toFixed(1) + ".</p>"
      : '<p class="faint lx-small">No limit applied. A score is held down when one grade is failing, so a weak area cannot hide behind four strong ones.</p>';
    return '<div class="lx-hero"><span class="lx-big num">' + IL.h(Number(g.score).toFixed(1)) + '</span><span class="lx-of">out of 10</span>' +
        '<span class="lx-lab">' + IL.h(g.label || "") + (g.rank && g.rank.position ? " \u00b7 #" + g.rank.position + " of " + g.rank.of + " " + IL.h(String(g.rank.sectorName || "").toLowerCase()) : "") + "</span></div>" +
      '<ol class="lx-steps">' +
        "<li><h3>Grade five things against " + IL.h(lxPeers(g)) + '</h3><p class="faint lx-small">Each number is the share of those companies it beats, from 0 to 100. Tap one to see its measures.</p>' +
          '<div class="lx-tbl"><div class="lx-row lx-head"><span class="lx-n"></span><span class="lx-g">Grade</span><span class="lx-bar"></span><span class="lx-p">Beats</span><span class="lx-w">Weight</span><span class="lx-c">Counts</span></div>' + rows + "</div></li>" +
        "<li><h3>Blend them by weight</h3><p>" + used.map(function (f) { return Math.round(f.percentile) + " \u00d7 " + Math.round((w[f.key] || 0) / wSum * 100) + "%"; }).join(" + ") + ' = <b class="num">' + blend.toFixed(1) + '</b> out of 100</p><p class="faint lx-small">' + (used.length === LX_FACTORS.length ? "Profitability counts most (25%) and financial health least (15%). The other three count 20% each." : "Not every grade could be set, so the others\u2019 weights are scaled up to add to 100%. Normally profitability counts 25%, financial health 15% and the rest 20% each.") + "</p></li>" +
        "<li><h3>Rank the blend against every company we grade</h3><p>" + (rp !== null && rp !== undefined && (!uni || uni >= 30)
          ? 'A blend of ' + blend.toFixed(1) + ' beats <b class="num">' + Math.round(rp) + "%</b>" + (uni ? " of the " + uni + " companies we grade" : " of the companies we grade") + ", which is " + (Number(rp) / 10).toFixed(1) + " out of 10."
          : "Where the blend ranks across every graded company sets the 0\u201310 score.") + '</p><p class="faint lx-small">So the score is a rank, not a forecast: 8 means better than about 80% of the companies we cover today. It is never shown as a flat 0 or 10.</p></li>' +
        "<li><h3>Check the limits</h3>" + capLine + "</li>" +
      "</ol>";
  }

  function lxFactorView(g, key) {
    var f = (g.factors || []).filter(function (x) { return x.key === key; })[0];
    if (!f) return '<p class="muted">No grade for this yet.</p>';
    var ms = f.metrics || [], used = ms.filter(function (m) { return m.percentile !== null && m.percentile !== undefined; });
    var wSum = used.reduce(function (s, m) { return s + (m.weight || 1); }, 0);
    var rows = ms.map(function (m) {
      var on = m.percentile !== null && m.percentile !== undefined;
      return '<div class="lx-m' + (on ? "" : " off") + '"><div class="lx-m-h"><b>' + IL.h(m.label) + "</b>" + (m.weight && m.weight !== 1 ? '<span class="lx-tag">counts ' + m.weight + "\u00d7</span>" : "") + '<span class="faint lx-small">' + (m.better === "lower" ? "Lower is better" : "Higher is better") + "</span></div>" +
        '<div class="lx-m-v"><span><span class="faint lx-small">' + IL.h(g.ticker || "This company") + '</span><b class="num">' + lxNum(m.value, m.fmt) + '</b></span><span><span class="faint lx-small">Peer median</span><b class="num">' + lxNum(m.peerMedian, m.fmt) + "</b></span>" +
          (on ? '<span class="lx-rank"><span class="lx-bar"><i style="width:' + Math.max(2, Math.min(100, m.percentile)) + '%"></i></span><span class="num lx-small">Beats ' + Math.round(m.percentile) + "%</span></span>" : '<span class="faint lx-small">Not counted: ' + (m.value === null || m.value === undefined ? "no reported figure" : "too few peers report it") + "</span>") + "</div>" +
        (m.why ? '<p class="faint lx-small lx-why">' + IL.h(m.why) + "</p>" : "") + "</div>";
    }).join("");
    var avg = wSum ? used.reduce(function (s, m) { return s + m.percentile * (m.weight || 1); }, 0) / wSum : null;
    var pct = f.percentile !== null && f.percentile !== undefined ? Math.round(f.percentile) : (avg === null ? null : Math.round(avg));
    var band = null; for (var i = 0; i < LX_SCALE.length; i++) { if (pct !== null && pct >= LX_SCALE[i][0]) { band = i; break; } }
    var scale = '<div class="lx-scale" aria-hidden="true">' + LX_SCALE.slice().reverse().map(function (s, j) {
      var idx = LX_SCALE.length - 1 - j; return '<span class="' + (idx === band ? "on" : "") + '"><b>' + s[1] + "</b><i>" + s[0] + "</i></span>";
    }).join("") + "</div>";
    var formula = used.length ? used.map(function (m) { return Math.round(m.percentile) + (m.weight && m.weight !== 1 ? " \u00d7 " + m.weight : ""); }).join(" + ") : "";
    return '<div class="lx-hero"><span class="lx-big">' + IL.h(lxGrade(f.grade)) + '</span><span class="lx-lab"><b>' + IL.h(f.label) + "</b> \u00b7 " + IL.h(f.question || "") + "</span>" +
        (pct !== null ? '<span class="faint">Beats ' + pct + "% of " + IL.h(lxPeers(g)) + "</span>" : "") + "</div>" +
      (f.learn ? '<p class="lx-learn">' + IL.h(f.learn) + "</p>" : "") +
      '<h3 class="lx-sub">The measures</h3><div class="lx-ms">' + rows + "</div>" +
      '<h3 class="lx-sub">How the grade is set</h3>' +
      (used.length ? "<p>Each measure is ranked against the same peers. The ranks are averaged" + (used.some(function (m) { return m.weight && m.weight !== 1; }) ? ", with the measures marked \u201ccounts 1.5\u00d7\u201d weighted more and PEG less" : "") + ": " +
        (wSum && used.some(function (m) { return m.weight && m.weight !== 1; }) ? "(" + formula + ") \u00f7 " + (+wSum.toFixed(2)) : "(" + formula + ") \u00f7 " + used.length) + ' = <b class="num">' + pct + "</b>, which is a" + (/^[AF]/.test(f.grade || "") ? "n " : " ") + "<b>" + IL.h(lxGrade(f.grade)) + "</b>.</p>" : '<p class="muted">Not enough reported data to grade this.</p>') +
      scale;
  }

  IL.explain = function (t, key, data) {
    t = String(t || "").toUpperCase(); key = key || "score";
    var d = IL.dialog('<div class="lx"><div class="lx-top"><h2><span class="num">' + IL.h(t) + '</span> <span class="lx-name"></span></h2><button type="button" class="btn sm ghost" data-close aria-label="Close">' + IL.icon("close", 16) + "</button></div>" +
      '<div class="lx-tabs" role="tablist"></div><div class="lx-body" id="lx-body"><div class="sk" style="height:220px;border-radius:12px"></div></div>' +
      '<p class="faint lx-small lx-foot">From SEC filings and market prices, graded against companies in the same industry. <a href="/methodology">The full method</a> \u00b7 <a href="/learn/lens-score">Lesson: read a report card</a></p></div>');
    d.classList.add("lx-dialog");
    function paint(g) {
      var body = d.querySelector("#lx-body"), tabs = d.querySelector(".lx-tabs");
      if (!g || g.status !== "graded") { body.innerHTML = '<p class="muted">' + IL.h((g && (g.reason || g.error)) || "This company is not graded yet.") + "</p>"; return; }
      d.querySelector(".lx-name").textContent = IL.cleanName(g.name || "");
      var items = [["score", "LensScore", Number(g.score).toFixed(1)]].concat(LX_FACTORS.map(function (f) {
        var x = (g.factors || []).filter(function (y) { return y.key === f[0]; })[0]; return [f[0], f[0] === "health" ? "Health" : f[1], x ? lxGrade(x.grade) : "\u2014"];
      }));
      function show(k) {
        key = k;
        tabs.innerHTML = items.map(function (it) { return '<button type="button" role="tab" aria-selected="' + (it[0] === k) + '" data-to="' + it[0] + '"><span>' + it[1] + '</span><b class="num">' + IL.h(it[2]) + "</b></button>"; }).join("");
        body.innerHTML = k === "score" ? lxScoreView(g) : lxFactorView(g, k);
        body.scrollTop = 0;
        var sel = tabs.querySelector('[aria-selected="true"]'); if (sel && sel.scrollIntoView) sel.scrollIntoView({ block: "nearest", inline: "center" });
      }
      d.addEventListener("click", function (e) { var b = e.target.closest("[data-to]"); if (b && d.contains(b)) show(b.getAttribute("data-to")); });
      show(key);
    }
    var have = data || IL.explainData[t];
    if (have && have.factors && have.factors[0] && have.factors[0].metrics) paint(Object.assign({ ticker: t }, have));
    else if (lxCache[t]) paint(lxCache[t]);
    else IL.api("/api/lens-explain/" + encodeURIComponent(t)).then(function (r) {
      var g = r.ok && r.data && r.data.grades; if (g) lxCache[t] = g;
      paint(g || { error: (r.data && r.data.error) || "The grade details are unavailable right now." });
    });
    return d;
  };
  document.addEventListener("click", function (e) {
    var el = e.target.closest && e.target.closest("[data-explain]");
    if (!el) return;
    e.preventDefault(); e.stopPropagation();
    IL.explain(el.getAttribute("data-explain"), el.getAttribute("data-ek") || "score");
  }, true);
  /* The brand ribbon behind a hero block (il-ribbon.js loads on demand). */
  IL.ribbon = function (host, path, seed) {
    if (!host || host.querySelector(".il-ribbon")) return;
    var r = document.createElement("div");
    r.className = "il-ribbon"; r.setAttribute("data-path", path || "sweep"); r.setAttribute("data-seed", String(seed || 3));
    host.insertBefore(r, host.firstChild);
    function go() { if (window.ILRibbon) window.ILRibbon.mount(r); }
    if (window.ILRibbon) go();
    else if (!document.getElementById("il-ribbon-js")) {
      var sc = document.createElement("script"); sc.id = "il-ribbon-js"; sc.src = "/il-ribbon.js"; sc.defer = true;
      sc.onload = function () { IL.$$(".il-ribbon").forEach(function (x) { if (!x.__ilr && window.ILRibbon) window.ILRibbon.mount(x); }); };
      document.head.appendChild(sc);
    }
  };

  /* ── Score tone ──────────────────────────────────────────────────────── */
  IL.scoreTone = function (s) { s = Number(s); return !isFinite(s) ? "" : s >= 7 ? "good" : s >= 4 ? "mid" : "bad"; };
  IL.gradeTone = function (g) {
    g = String(g || "").charAt(0);
    return g === "A" ? "var(--gain)" : g === "B" ? "var(--grade-b)" : g === "C" ? "var(--amber)" : g ? "var(--loss)" : "var(--text3)";
  };
  IL.gradeFill = function (g) {
    var map = { "A+": 98, "A": 92, "A-": 86, "A−": 86, "B+": 78, "B": 70, "B-": 63, "B−": 63, "C+": 55, "C": 47, "C-": 40, "C−": 40, "D+": 32, "D": 24, "D-": 18, "D−": 18, "F": 10 };
    return map[String(g || "").trim()] || 0;
  };
})();
