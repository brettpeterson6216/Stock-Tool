/* ═══════════════════════════════════════════════════════════════════════════
   The site shell: one top bar, one phone tab bar, one account menu, one
   sign-in check, for every page on the site.

   The bar is drawn once, here, and reaches the page two ways:

     1. On the server. lib/asset-stamp.js calls ILShellMarkup.render(tab) and
        writes the finished bar into every page as declarative shadow DOM
        (<il-top><template shadowrootmode="open">…). It is part of the HTML,
        so it paints in the first frame of every page — no blank bar, no tab
        that appears and then disappears while a script catches up.
     2. In the browser, this file adds the behaviour: search suggestions, the
        account menu, the theme button, the signed-in name. If a page arrives
        without the server markup, it draws the same markup itself.

   It lives in a shadow root, so no page stylesheet can restyle it: every
   page's bar is the same pixels. The only thing that changes from page to
   page is which tab is marked as the current one.

   What depends on sign-in or theme is decided by the page's own CSS
   (shell.css) through ::part(), keyed on classes theme-bootstrap.js puts on
   <html> before the first paint:
     visitor     → "Log in" and "Sign up free"
     free plan   → "Upgrade"
     Pro / trial → nothing to sell; the Pricing tab is hidden
   Page content follows the same rule through data-show (see shell.css).
   ═══════════════════════════════════════════════════════════════════════════ */
(function () {
  "use strict";

  /* Watchlist is the companies you follow; Saved is the work you kept
     (valuations, comparisons, notes). Two places, two names, side by side. */
  var NAV = [
    { key: "home", label: "Home", href: "/" },
    { key: "research", label: "Research", href: "/research" },
    { key: "compare", label: "Compare", href: "/compare", title: "Put up to four stocks side by side" },
    { key: "screener", label: "Screener", href: "/screener" },
    { key: "watchlist", label: "Watchlist", href: "/watchlist", title: "The companies you follow, with notes, targets and alerts" },
    { key: "saved", label: "Saved", href: "/saved", title: "Valuations, comparisons and notes you saved" },
    { key: "learn", label: "Learn", href: "/learn" },
    { key: "pricing", label: "Pricing", href: "/pricing" },
  ];
  /* Phone tab bar: five places, drawn as simple outlines. */
  var TAB_ICON = {
    home: '<path d="M4 10.5 12 4l8 6.5V20a1 1 0 0 1-1 1h-5v-6h-4v6H5a1 1 0 0 1-1-1z"/>',
    research: '<path d="M4 19V5"/><path d="M4 19h16"/><path d="m7 15 4-4 3 3 5-6"/>',
    screener: '<path d="M4 6h16"/><path d="M7 12h10"/><path d="M10 18h4"/>',
    watchlist: '<path d="m12 3 2.7 5.6 6.1.9-4.4 4.3 1 6.1L12 17l-5.4 2.9 1-6.1-4.4-4.3 6.1-.9z"/>',
    saved: '<path d="M6.5 3.5h11a1 1 0 0 1 1 1V21l-6.5-4.2L5.5 21V4.5a1 1 0 0 1 1-1z"/>',
    learn: '<path d="M3 7l9-4 9 4-9 4z"/><path d="M7 9v5c0 1.5 2.5 3 5 3s5-1.5 5-3V9"/>',
  };
  var SEARCH_ICON = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" aria-hidden="true"><path d="M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14Z"/><path d="m20 20-3.5-3.5"/></svg>';
  var SUN = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>';
  var MOON = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" aria-hidden="true"><path d="M20 14.5A8 8 0 0 1 9.5 4 8 8 0 1 0 20 14.5Z"/></svg>';

  var CSS = String.raw`:host{all:initial;display:block;box-sizing:border-box;
  font-family:Inter,system-ui,-apple-system,"Segoe UI",sans-serif;font-size:14px;line-height:1.5;color:var(--sh-text);
  -webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale;text-rendering:optimizeLegibility}
*,*::before,*::after{box-sizing:border-box}
a{color:inherit;text-decoration:none}
button{font:inherit;color:inherit}
svg{display:block}
[hidden]{display:none !important}
:focus-visible{outline:2px solid var(--sh-gold);outline-offset:2px;border-radius:8px}

/* Top bar */
.bar{padding-top:env(safe-area-inset-top,0px);background:color-mix(in srgb,var(--sh-ground) 90%,transparent);
  -webkit-backdrop-filter:saturate(1.3) blur(10px);backdrop-filter:saturate(1.3) blur(10px);border-bottom:1px solid var(--sh-line)}
.in{height:60px;display:flex;align-items:center;gap:24px;padding:0 max(32px,env(safe-area-inset-right,0px)) 0 max(32px,env(safe-area-inset-left,0px))}
.brand{display:flex;align-items:center;gap:10px;flex:none;color:var(--sh-text);font-weight:700;font-size:17px;letter-spacing:-.01em}
.brand img{display:block;width:28px;height:28px}
.accent{font-family:"Instrument Serif",Georgia,serif;font-style:italic;font-weight:400;color:var(--sh-gold-text);font-size:1.12em;padding-left:1px}
.nav{display:flex;gap:2px;flex:none}
.nav a{padding:7px 11px;border-radius:8px;color:var(--sh-text2);font-weight:500;white-space:nowrap}
@media (max-width:1320px){.in{gap:16px}.nav a{padding:7px 8px}.kbd{display:none}}
@media (max-width:1120px){.word{display:none}.nav a{padding:7px 7px;font-size:13.5px}}
.nav a:hover{color:var(--sh-text);background:var(--sh-raised)}
.nav a[aria-current="page"]{color:var(--sh-gold-text);background:var(--sh-gold-soft)}

.search{position:relative;flex:1 1 260px;max-width:420px;min-width:0}
.box{display:flex;align-items:center;gap:8px;height:38px;margin:0;padding:0 10px 0 12px;border:1px solid var(--sh-line2);border-radius:10px;background:var(--sh-surface);color:var(--sh-text3);cursor:text}
.box:focus-within{border-color:var(--sh-ring,var(--sh-gold));box-shadow:inset 0 0 0 1px var(--sh-ring,var(--sh-gold));color:var(--sh-text2)}
.box input:focus,.box input:focus-visible{outline:none}
.box svg{flex:none}
input{flex:1;min-width:0;height:auto;margin:0;padding:0;border:0;background:transparent;color:var(--sh-text);font:inherit;font-size:14px;outline:none;box-shadow:none;-webkit-appearance:none;appearance:none}
input::placeholder{color:var(--sh-text3);opacity:1}
input::-webkit-search-cancel-button{display:none}
/* Phones: 16px text in the search field, or iOS zooms the page when it gets
   focus; no double-tap zoom on the bar's links and buttons. */
@media (pointer:coarse){input{font-size:16px}}
a,button,label{touch-action:manipulation}
.kbd{font-weight:600;font-size:11px;line-height:1.4;color:var(--sh-text3);border:1px solid var(--sh-line2);border-radius:5px;padding:0 6px}

.acct{margin-left:auto;display:flex;align-items:center;gap:10px;flex:none;position:relative}
.btn{display:inline-flex;align-items:center;height:34px;padding:0 14px;border-radius:9px;font-size:13.5px;font-weight:600;white-space:nowrap;border:1px solid transparent}
.ghost{color:var(--sh-text);border-color:var(--sh-line2)}
.ghost:hover{background:var(--sh-raised)}
.gold{background:var(--sh-gold);color:var(--sh-gold-ink)}
.gold:hover{filter:brightness(1.06)}
.plan{font-size:11px;font-weight:700;letter-spacing:.06em;color:var(--sh-gold-text);border:1px solid color-mix(in srgb,var(--sh-gold) 45%,transparent);border-radius:999px;padding:2px 9px}
.theme{height:36px;padding:0 2px;margin:0;border:0;background:transparent;display:grid;place-items:center;cursor:pointer;border-radius:999px}
.sw{position:relative;display:block;width:50px;height:28px;border-radius:999px;background:var(--sh-raised);box-shadow:inset 0 0 0 1px var(--sh-line2)}
.sw-i{position:absolute;top:5px;width:18px;height:18px;display:grid;place-items:center;color:var(--sh-text3)}
.sw-i svg{width:14px;height:14px}
.sw-sun{left:5px}.sw-moon{right:5px}
.sw-knob{position:absolute;top:3px;left:3px;width:22px;height:22px;border-radius:999px;background:var(--sh-gold);box-shadow:0 1px 2px rgba(0,0,0,.25);transition:transform .2s ease}
.theme:hover .sw{box-shadow:inset 0 0 0 1px var(--sh-text3)}
@media (prefers-reduced-motion:reduce){.sw-knob{transition:none}}
.avatar{width:34px;height:34px;padding:0;margin:0;border-radius:999px;border:1px solid var(--sh-line2);background:var(--sh-raised);color:var(--sh-text);font-weight:600;font-size:13px;cursor:pointer;display:grid;place-items:center}
.avatar:empty::before{content:var(--il-initial,"")}

/* Search suggestions */
.sugg{position:absolute;left:0;right:0;top:calc(100% + 6px);z-index:2;background:var(--sh-surface);border:1px solid var(--sh-line2);border-radius:12px;box-shadow:var(--sh-shadow);padding:6px;max-height:min(420px,70vh);overflow:auto}
.item{display:flex;align-items:center;gap:12px;width:100%;padding:9px 10px;margin:0;border-radius:8px;border:0;background:transparent;text-align:left;cursor:pointer;font-size:14px}
.item[aria-selected="true"],.item:hover{background:var(--sh-raised)}
.sym{font-weight:700;min-width:58px}
.name{color:var(--sh-text2);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.empty{padding:12px;color:var(--sh-text2);font-size:13px}

/* Account menu */
.menu{position:absolute;right:0;top:calc(100% + 8px);min-width:230px;z-index:3;background:var(--sh-surface);border:1px solid var(--sh-line2);border-radius:12px;box-shadow:var(--sh-shadow);padding:6px}
.menu a,.menu button{display:flex;align-items:center;gap:10px;width:100%;padding:9px 10px;margin:0;border-radius:8px;border:0;background:transparent;font-size:13.5px;text-align:left;cursor:pointer}
.menu a:hover,.menu button:hover{background:var(--sh-raised)}
.menu hr{border:0;border-top:1px solid var(--sh-line);margin:6px 4px}
.head{padding:8px 10px 10px;font-size:12.5px;color:var(--sh-text2)}
.head strong{display:block;color:var(--sh-text);font-size:13.5px;font-weight:600}

/* Phone tab bar */
.tabs{display:grid;grid-template-columns:repeat(6,1fr);height:calc(62px + env(safe-area-inset-bottom,0px));padding-bottom:env(safe-area-inset-bottom,0px);
  background:color-mix(in srgb,var(--sh-surface) 94%,transparent);-webkit-backdrop-filter:blur(12px);backdrop-filter:blur(12px);border-top:1px solid var(--sh-line)}
.tabs a{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:3px;color:var(--sh-text3);font-size:11px;font-weight:600}
.tabs a[aria-current="page"]{color:var(--sh-gold-text)}

@media (max-width:1023px){   /* tablets and phones: tab bar at the bottom, search gets the room */
  .in{gap:12px;padding:0 max(16px,env(safe-area-inset-right,0px)) 0 max(16px,env(safe-area-inset-left,0px))}
  .nav,.word,.kbd,.plan{display:none}
  /* Returning visitors need Log in on phones too: a plain text button beside Sign up. */
  .acct .ghost{border-color:transparent;padding:0 8px}
  @media (max-width:480px){.acct [part="free"]{display:none}.acct{gap:6px}.long{display:none}.acct .btn{padding:0 10px}.acct .ghost{padding:0 6px}}   /* phones: Pro plans are in the account menu; search keeps its room */
  .search{max-width:none}
}`;

  /* Display names: SEC filer names carry suffixes like /DE/ and come in
     capitals. Same rules as IL.cleanName. */
  function cleanName(n) {
    n = String(n || "").replace(/\s*\/[A-Za-z]{2,4}\/?\s*$/, "").replace(/\s+\/[A-Za-z]+\//g, " ").trim();
    if (n && n === n.toUpperCase()) n = n.toLowerCase().replace(/\b([a-z])/g, function (m) { return m.toUpperCase(); });
    return n;
  }
  function esc(s) { return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; }); }

  /* Which tab a URL belongs to. Pages that are not a tab mark none. */
  function activeFor(path) {
    path = String(path || "/");
    if (path === "/" || path === "/index.html") return "home";
    if (/^\/compare(\/|$|\?)/.test(path)) return "compare";
    if (/^\/(research|lens-score|stock)(\/|$|\?)/.test(path)) return "research";
    if (/^\/saved/.test(path)) return "saved";
    if (/^\/screener/.test(path)) return "screener";
    if (/^\/watchlist/.test(path)) return "watchlist";
    if (/^\/learn/.test(path)) return "learn";
    if (/^\/pricing/.test(path)) return "pricing";
    return "";
  }

  /* ── The markup. Pure strings, so the server can draw it too. ───────────
     Every account state is in the markup; the page's CSS shows the right
     one (::part) from the first frame. */
  function topHTML(active) {
    return '<div class="bar" role="banner"><div class="in">' +
      '<a class="brand" href="/" aria-label="ImpliedLens home"><img src="/logo-mark-68.png" width="28" height="28" alt=""><span class="word">Implied<span class="accent">Lens</span></span></a>' +
      '<nav class="nav" aria-label="Main">' + NAV.map(function (n) {
        return '<a href="' + n.href + '" data-k="' + n.key + '"' + (n.title ? ' title="' + n.title + '"' : "") + (n.key === active ? ' aria-current="page"' : "") + (n.key === "pricing" ? ' part="upgrade"' : "") + ">" + n.label + "</a>";
      }).join("") + "</nav>" +
      '<div class="search" role="search">' +
        '<label class="box">' + SEARCH_ICON +
          '<input id="il-q" type="search" autocomplete="off" spellcheck="false" placeholder="Search a company or ticker" aria-label="Search a company or ticker" role="combobox" aria-expanded="false" aria-controls="sugg" aria-autocomplete="list">' +
          '<span class="kbd" aria-hidden="true">/</span>' +
        "</label>" +
        '<div class="sugg" id="sugg" role="listbox" aria-label="Matching companies" hidden></div>' +
      "</div>" +
      '<div class="acct" id="acct">' +
        '<span class="plan" id="plan" part="pro">PRO</span>' +
        '<a class="btn gold" part="free" href="/pricing">Upgrade</a>' +
        /* A real switch: sun on the left, moon on the right, the gold knob
           sits over the current theme. The page's CSS moves the knob from
           the first frame (::part(knob)); the script keeps aria-checked. */
        '<button class="theme" id="theme" part="theme" type="button" role="switch" aria-checked="false" aria-label="Dark mode" title="Light / dark">' +
          '<span class="sw"><span class="sw-i sw-sun">' + SUN + '</span><span class="sw-i sw-moon">' + MOON + '</span><span class="sw-knob" part="knob"></span></span>' +
        "</button>" +
        '<a class="btn ghost" part="guest" id="login" href="/login">Log in</a>' +
        '<a class="btn gold" part="guest" id="signup" href="/signup">Sign up<span class="long">&nbsp;free</span></a>' +
        '<button class="avatar" part="member" id="avatar" type="button" aria-haspopup="menu" aria-expanded="false" aria-controls="menu" aria-label="Account menu"></button>' +
        '<div class="menu" id="menu" role="menu" hidden>' +
          '<div class="head" id="mhead"></div>' +
          '<a role="menuitem" href="/account">Account settings</a>' +
          '<button role="menuitem" type="button" id="billing">See Pro plans</button>' +
          "<hr>" +
          '<button role="menuitem" type="button" id="logout">Log out</button>' +
        "</div>" +
      "</div>" +
    "</div></div>";
  }
  function tabsHTML(active) {
    return '<nav class="tabs" aria-label="Main">' + NAV.filter(function (n) { return TAB_ICON[n.key]; }).map(function (n) {
      return '<a href="' + n.href + '"' + (n.key === active ? ' aria-current="page"' : "") + '><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + TAB_ICON[n.key] + "</svg><span>" + n.label + "</span></a>";
    }).join("") + "</nav>";
  }
  /* The finished elements, as declarative shadow DOM, for the server. */
  function render(active) {
    var style = "<style>" + CSS + "</style>";
    return {
      top: '<il-top id="il-top"><template shadowrootmode="open">' + style + topHTML(active) + "</template></il-top>",
      tabs: '<il-tabbar id="il-bottom"><template shadowrootmode="open">' + style + tabsHTML(active) + "</template></il-tabbar>",
    };
  }

  var markup = { NAV: NAV, CSS: CSS, activeFor: activeFor, topHTML: topHTML, tabsHTML: tabsHTML, render: render };
  if (typeof document === "undefined") { if (typeof module !== "undefined") module.exports = markup; return; }
  if (window.ILShell) return;

  function $(sel, root) { return (root || document).querySelector(sel); }

  /* ── Who is signed in ──────────────────────────────────────────────────
     One request per page, shared with the app (IL.me reuses it). The answer
     is remembered so theme-bootstrap.js can mark the next page before it
     paints. */
  var HINT = "il-shell-auth";
  var mePromise = null;
  function me() {
    if (!mePromise) {
      mePromise = fetch("/api/auth/me", { credentials: "same-origin", headers: { Accept: "application/json" } })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (j) {
          var u = j && j.user ? j.user : null;
          if (u) u.plan = u.effectivePlan || u.plan || "free";
          return u;
        })
        .catch(function () { return null; });
    }
    return mePromise;
  }
  function tier(u) { return !u ? "guest" : (u.plan === "pro" || u.plan === "trial") ? "pro" : "free"; }
  function setTier(t) {
    var root = document.documentElement;
    root.classList.remove("il-guest", "il-free", "il-pro", "il-auth-pending");
    root.classList.add("il-" + t);
    try { localStorage.setItem(HINT, t); } catch (_) {}
  }
  /* theme-bootstrap.js normally does this before paint; repeated for pages
     that do not load it. */
  (function hint() {
    var c = document.documentElement.classList;
    if (c.contains("il-guest") || c.contains("il-free") || c.contains("il-pro") || c.contains("il-auth-pending")) return;
    var t = null;
    try { t = localStorage.getItem(HINT); } catch (_) {}
    c.add(t === "guest" || t === "free" || t === "pro" ? "il-" + t : "il-auth-pending");
  })();

  /* ── Search ────────────────────────────────────────────────────────── */
  function goTicker(sym) {
    sym = String(sym || "").trim().toUpperCase();
    if (sym) location.href = "/research/" + encodeURIComponent(sym);
  }
  /* Suggestions belong to the text they were fetched for. Enter only uses
     them when they match what is in the box now; otherwise it asks for the
     current text first, so "amd" typed fast and entered opens AMD, not the
     first result for "a". An exact symbol wins unless a row was picked with
     the arrow keys. */
  function best(items, q, sel, moved) {
    if (moved && items[sel]) return items[sel].symbol;
    var Q = q.toUpperCase();
    for (var i = 0; i < items.length; i++) if (String(items[i].symbol).toUpperCase() === Q) return items[i].symbol;
    return items[0] ? items[0].symbol : q;
  }
  function wireSearch(input, list) {
    var items = [], itemsFor = null, sel = -1, moved = false, seq = 0, timer = null;
    function close() { list.hidden = true; input.setAttribute("aria-expanded", "false"); input.removeAttribute("aria-activedescendant"); sel = -1; }
    function paint() {
      list.innerHTML = items.length
        ? items.map(function (it, i) {
            return '<button type="button" role="option" class="item" id="sugg-' + i + '" data-sym="' + esc(it.symbol) + '" aria-selected="' + (i === sel) + '">' +
              '<span class="sym">' + esc(it.symbol) + '</span><span class="name">' + esc(cleanName(it.name)) + "</span></button>";
          }).join("")
        : '<div class="empty">No match. Press Enter to open ' + esc(input.value.trim().toUpperCase()) + " anyway.</div>";
      list.hidden = false; input.setAttribute("aria-expanded", "true");
      if (sel >= 0) input.setAttribute("aria-activedescendant", "sugg-" + sel); else input.removeAttribute("aria-activedescendant");
    }
    function query(then) {
      var q = input.value.trim(); if (!q) { close(); return; }
      var my = ++seq;
      fetch("/api/search?q=" + encodeURIComponent(q), { credentials: "same-origin", headers: { Accept: "application/json" } })
        .then(function (r) { return r.ok ? r.json() : null; }).catch(function () { return null; })
        .then(function (j) {
          if (my !== seq) return;
          if (!j && then) { then(null); return; }
          items = (j && j.results ? j.results : []).slice(0, 8); itemsFor = q; sel = items.length ? 0 : -1; moved = false;
          if (then) then(q); else paint();
        });
    }
    function enter() {
      var q = input.value.trim(); if (!q) return;
      clearTimeout(timer);
      if (itemsFor === q) { goTicker(best(items, q, sel, moved)); return; }
      query(function (got) { goTicker(got ? best(items, got, sel, moved) : q); });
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
    list.addEventListener("click", function (e) { var b = e.target.closest("[data-sym]"); if (b) goTicker(b.getAttribute("data-sym")); });
    input.addEventListener("blur", function () { setTimeout(close, 120); });
  }

  /* ── Theme ─────────────────────────────────────────────────────────── */
  function theme() { return document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light"; }
  function setTheme(t) {
    if (t === theme()) return;
    /* The old app recolours its charts in its own toggle; use it there. */
    if (document.documentElement.classList.contains("il-shell-legacy") && typeof window.toggleTheme === "function") { window.toggleTheme(); return; }
    if (t === "dark") document.documentElement.setAttribute("data-theme", "dark");
    else document.documentElement.removeAttribute("data-theme");
    try { localStorage.setItem("il-theme", t); } catch (_) {}
    if (window.syncBrowserChrome) window.syncBrowserChrome();
    document.dispatchEvent(new CustomEvent("il:theme", { detail: t }));
  }

  /* ── Mounting ──────────────────────────────────────────────────────── */
  function shadowFor(host, part, html) {
    var root = host.shadowRoot;
    if (!root) {
      root = host.attachShadow({ mode: "open" });
      root.innerHTML = "<style>" + CSS + "</style>" + html;
    }
    host.setAttribute("data-part", part);
    return root;
  }
  function markActive(root, active) {
    Array.prototype.forEach.call(root.querySelectorAll("a[aria-current]"), function (a) { a.removeAttribute("aria-current"); });
    if (!active) return;
    var nav = root.querySelectorAll(".nav a, .tabs a");
    Array.prototype.forEach.call(nav, function (a) {
      var k = a.getAttribute("data-k") || activeFor(a.getAttribute("href"));
      if (k === active) a.setAttribute("aria-current", "page");
    });
  }

  function post(path, body) {
    return fetch("/api/csrf", { credentials: "same-origin" }).then(function (r) { return r.json(); }).catch(function () { return {}; })
      .then(function (c) {
        return fetch(path, { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json", Accept: "application/json", "X-CSRF-Token": c && c.token ? c.token : "" }, body: JSON.stringify(body || {}) });
      })
      .then(function (r) { return r.json().catch(function () { return null; }); })
      .catch(function () { return null; });
  }
  function track(event, props) {
    try { fetch("/api/track", { method: "POST", credentials: "same-origin", keepalive: true, headers: { "Content-Type": "application/json" }, body: JSON.stringify({ event: event, properties: props || {} }) }).catch(function () {}); } catch (_) {}
  }

  /* ── Messages: a toast and a small sheet, in their own shadow root ─────
     They appear on every page, old and new, so like the bar they cannot be
     reached by page stylesheets. */
  var OVERLAY_CSS = ":host{all:initial;font-family:Inter,system-ui,sans-serif;color:var(--sh-text,#EDEEF0)}*{box-sizing:border-box}" +
    ".toast{position:fixed;left:50%;bottom:calc(88px + env(safe-area-inset-bottom,0px));transform:translateX(-50%);z-index:2000;max-width:min(520px,calc(100vw - 32px));padding:12px 16px;border-radius:12px;background:var(--sh-surface,#15171A);border:1px solid var(--sh-line2,#33383E);box-shadow:var(--sh-shadow);font-size:14px;line-height:1.45}" +
    ".scrim{position:fixed;inset:0;z-index:2001;background:rgba(0,0,0,.5);display:grid;place-items:center;padding:16px}" +
    ".sheet{width:min(440px,100%);padding:24px;border-radius:16px;background:var(--sh-surface,#15171A);border:1px solid var(--sh-line2,#33383E);box-shadow:var(--sh-shadow)}" +
    "h2{margin:0 0 8px;font-size:20px;font-weight:700;letter-spacing:-.01em}p{margin:0 0 18px;font-size:14.5px;line-height:1.55;color:var(--sh-text2,#A3A9B1)}" +
    ".row{display:flex;gap:10px;justify-content:flex-end;flex-wrap:wrap}" +
    "button{font:inherit;font-size:14px;font-weight:600;height:40px;padding:0 16px;border-radius:10px;cursor:pointer;border:1px solid var(--sh-line2,#33383E);background:transparent;color:inherit}" +
    "button.gold{background:var(--sh-gold,#E5B65A);border-color:transparent;color:var(--sh-gold-ink,#17130A)}" +
    "button:focus-visible{outline:2px solid var(--sh-gold,#E5B65A);outline-offset:2px}";
  var overlayRoot = null;
  function overlay() {
    if (overlayRoot) return overlayRoot;
    var host = document.createElement("il-overlay");
    host.style.cssText = "position:static!important;display:block!important";
    /* Same colours as the bar: copy its custom properties onto this host. */
    var top = document.getElementById("il-top");
    if (top) ["--sh-surface", "--sh-line2", "--sh-text", "--sh-text2", "--sh-gold", "--sh-gold-ink", "--sh-shadow"].forEach(function (k) { var v = getComputedStyle(top).getPropertyValue(k); if (v) host.style.setProperty(k, v); });
    document.body.appendChild(host);
    overlayRoot = host.attachShadow({ mode: "open" });
    overlayRoot.innerHTML = "<style>" + OVERLAY_CSS + "</style>";
    return overlayRoot;
  }
  var toastTimer = null;
  function toast(msg, ms) {
    var root = overlay(), el = root.querySelector(".toast");
    if (!el) { el = document.createElement("div"); el.className = "toast"; el.setAttribute("role", "status"); root.appendChild(el); }
    el.textContent = msg; el.hidden = false;
    clearTimeout(toastTimer); toastTimer = setTimeout(function () { el.hidden = true; }, ms || 5200);
  }
  function sheet(title, text, actions) {
    var root = overlay(), back = document.createElement("div");
    back.className = "scrim";
    back.innerHTML = '<div class="sheet" role="dialog" aria-modal="true" aria-labelledby="sh-t"><h2 id="sh-t"></h2><p></p><div class="row"></div></div>';
    back.querySelector("h2").textContent = title; back.querySelector("p").textContent = text;
    var row = back.querySelector(".row");
    function close() { back.remove(); document.removeEventListener("keydown", onKey); }
    function onKey(e) { if (e.key === "Escape") close(); }
    actions.forEach(function (a) {
      var b = document.createElement("button"); b.type = "button"; b.textContent = a.label; if (a.gold) b.className = "gold";
      b.addEventListener("click", function () { if (a.run) a.run(b, close); else close(); });
      row.appendChild(b);
    });
    back.addEventListener("click", function (e) { if (e.target === back) close(); });
    document.addEventListener("keydown", onKey);
    root.appendChild(back);
    var first = row.querySelector("button.gold") || row.querySelector("button"); if (first) first.focus();
    return close;
  }

  /* ── Starting a Pro trial, from any page ───────────────────────────────
     Any element with data-checkout="monthly|annual" starts Stripe checkout:
       visitor     → sign up first, then come straight back and continue
       free        → secure checkout opens
       email not yet verified → we say so, offer to resend, and continue on
                     their own once the link in the email is opened
       already Pro → nothing to buy
     The old app's upgrade dialog is no longer on the way to paying. */
  var PENDING = "il-pending-checkout";
  /* One checkout at a time. Arriving from sign-up starts checkout on its
     own, and Stripe takes a few seconds to answer; without this the page
     looked idle, people pressed the button again, and a second checkout
     raced the first. */
  var checkoutBusy = false;
  function busyButtons(on) {
    Array.prototype.forEach.call(document.querySelectorAll("[data-checkout]"), function (el) {
      if (on) { if (!el.hasAttribute("data-label")) el.setAttribute("data-label", el.textContent); el.setAttribute("aria-busy", "true"); el.textContent = "Opening secure checkout\u2026"; }
      else if (el.hasAttribute("data-label")) { el.textContent = el.getAttribute("data-label"); el.removeAttribute("data-label"); el.removeAttribute("aria-busy"); }
    });
  }
  function startCheckout(plan, btn) {
    plan = plan === "annual" ? "annual" : "monthly";
    if (checkoutBusy) { toast("Opening secure checkout\u2026", 4000); return Promise.resolve(); }
    return me().then(function (u) {
      if (!u) {
        track("checkout_requires_signup", { plan: plan, path: location.pathname });
        location.href = "/signup?source=checkout&next=" + encodeURIComponent("/pricing?checkout=" + plan);
        return;
      }
      if (tier(u) === "pro") { toast(u.plan === "trial" ? "You are already on a Pro trial." : "You are already on Pro."); return; }
      checkoutBusy = true;
      busyButtons(true);
      toast("Opening secure checkout\u2026", 15000);
      function restore() { checkoutBusy = false; busyButtons(false); }
      return post("/api/stripe/create-checkout", { annual: plan === "annual" }).then(function (j) {
        if (j && j.url && /^https:\/\//.test(j.url)) { try { localStorage.removeItem(PENDING); } catch (_) {} location.href = j.url; return; }
        restore();
        if (j && j.requiresEmailVerification) {
          try { localStorage.setItem(PENDING, plan); } catch (_) {}
          track("checkout_blocked_unverified", { plan: plan });
          sheet("Verify your email to start the trial",
            "We sent a link to " + (u.email || "your inbox") + ". Open it in this browser and checkout picks up where you left off. Nothing is charged during the trial.",
            [{ label: "Resend the email", run: function (b) { b.disabled = true; post("/api/auth/resend-verification").then(function (r) { b.textContent = r && !r.error ? "Sent \u2713" : "Could not send"; }); } },
             { label: "OK", gold: true }]);
          return;
        }
        if (j && j.hasSubscription) { post("/api/stripe/portal").then(function (r) { if (r && r.url) location.href = r.url; else toast("You already have a subscription. Manage it from your account menu."); }); return; }
        toast((j && j.error) || "Checkout could not open. Please try again in a moment.");
      });
    });
  }
  document.addEventListener("click", function (e) {
    var b = e.target.closest && e.target.closest("[data-checkout]");
    if (!b) return;
    e.preventDefault();
    startCheckout(b.getAttribute("data-checkout"), b);
  });
  /* Arriving back: from sign-up (?checkout=monthly), from the verification
     email (?verif=ok), or from Stripe (?upgraded=1 / ?checkout=cancelled). */
  function arrivals() {
    var q = new URLSearchParams(location.search), clean = false, pending = null;
    try { pending = localStorage.getItem(PENDING); } catch (_) {}
    var c = q.get("checkout"), v = q.get("verif");
    if (q.get("upgraded") === "1") { clean = true; toast("Welcome to Pro. Your trial has started and every feature is unlocked."); track("checkout_redirect", { source: "stripe_success" }); try { localStorage.removeItem(PENDING); localStorage.setItem(HINT, "pro"); } catch (_) {} }
    if (c === "cancelled") { clean = true; toast("Checkout cancelled. Nothing was charged and your plan has not changed."); track("checkout_cancelled", { source: "stripe_checkout" }); }
    if (c === "monthly" || c === "annual") { clean = true; startCheckout(c); }
    if (v) {
      clean = true;
      if (v === "ok" || v === "already") {
        toast(v === "ok" ? "Email verified." : "Your email was already verified.");
        if (pending) startCheckout(pending);
      } else if (v === "expired") toast("That verification link has expired. Ask for a new one from your account menu or the trial button.");
      else toast("That verification link did not work. Ask for a new one from the trial button.");
    }
    if (clean) {
      ["upgraded", "checkout", "verif"].forEach(function (k) { q.delete(k); });
      var rest = q.toString();
      history.replaceState(null, "", location.pathname + (rest ? "?" + rest : "") + location.hash);
    }
  }

  function wireAccount(top) {
    var menu = top.getElementById("menu"), av = top.getElementById("avatar"), themeBtn = top.getElementById("theme");
    var here = encodeURIComponent(location.pathname + location.search);
    top.getElementById("login").href = "/login?next=" + here;
    top.getElementById("signup").href = "/signup?next=" + here;
    function label() { themeBtn.setAttribute("aria-checked", String(theme() === "dark")); }
    label();
    themeBtn.addEventListener("click", function () { setTheme(theme() === "dark" ? "light" : "dark"); });
    new MutationObserver(label).observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });

    function setMenu(open) { menu.hidden = !open; av.setAttribute("aria-expanded", String(open)); }
    av.addEventListener("click", function () { setMenu(menu.hidden); });
    /* Clicks inside the shadow root reach the page retargeted to the host,
       so "outside" is decided from the event's composed path. */
    document.addEventListener("click", function (e) {
      if (menu.hidden) return;
      var path = e.composedPath ? e.composedPath() : [];
      if (path.indexOf(menu) < 0 && path.indexOf(av) < 0) setMenu(false);
    });
    document.addEventListener("keydown", function (e) { if (e.key === "Escape" && !menu.hidden) { setMenu(false); av.focus(); } });
    top.getElementById("logout").addEventListener("click", function () {
      try { localStorage.setItem(HINT, "guest"); localStorage.removeItem("il-shell-initial"); } catch (_) {}
      post("/api/auth/logout").then(function () { location.href = "/"; });
    });
    var currentTier = "guest";
    top.getElementById("billing").addEventListener("click", function () {
      if (currentTier !== "pro") { location.href = "/pricing"; return; }
      post("/api/stripe/portal").then(function (j) { location.href = j && j.url ? j.url : "mailto:support@impliedlens.com?subject=ImpliedLens%20billing"; });
    });
    return function fill(u) {
      currentTier = tier(u);
      if (!u) return;
      var name = String(u.username || u.email || "Your account");
      var initial = name.trim().charAt(0).toUpperCase();
      av.textContent = initial;
      try { localStorage.setItem("il-shell-initial", initial); } catch (_) {}
      top.getElementById("mhead").innerHTML = "<strong>" + esc(name) + "</strong>" + (u.plan === "pro" ? "Pro member" : u.plan === "trial" ? "Pro trial" : "Free plan");
      top.getElementById("plan").textContent = u.plan === "trial" ? "PRO TRIAL" : "PRO";
      top.getElementById("billing").textContent = currentTier === "pro" ? "Subscription and billing" : "See Pro plans";
    };
  }

  var mounted = false, topRoot = null;
  function mount(opts) {
    if (mounted) return me();
    mounted = true;
    opts = opts || {};
    var active = opts.active != null ? opts.active : activeFor(location.pathname);
    var fill = null;
    var top = document.getElementById("il-top");
    if (top) {
      topRoot = shadowFor(top, "top", topHTML(active));
      markActive(topRoot, active);
      wireSearch(topRoot.getElementById("il-q"), topRoot.getElementById("sugg"));
      fill = wireAccount(topRoot);
    }
    var bottom = document.getElementById("il-bottom");
    if (bottom) markActive(shadowFor(bottom, "tabs", tabsHTML(active)), active);
    document.documentElement.classList.add("il-shell-on");
    document.addEventListener("keydown", function (e) {
      if (e.key !== "/" || e.metaKey || e.ctrlKey || e.altKey) return;
      var t = e.composedPath ? e.composedPath()[0] : e.target;
      if (t && (t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.tagName === "SELECT" || t.isContentEditable)) return;
      var q = topRoot && topRoot.getElementById("il-q"); if (!q) return;
      e.preventDefault(); q.focus(); q.select();
    });
    return me().then(function (u) {
      setTier(tier(u));
      if (fill) fill(u);
      try { arrivals(); } catch (_) {}
      return u;
    });
  }

  window.ILShell = { mount: mount, me: me, tier: tier, activeFor: activeFor, setTheme: setTheme, theme: theme, markup: markup, startCheckout: startCheckout, toast: toast };

  /* Older pages carry data-auto on the script tag and mount themselves;
     the app pages mount through IL.shell() with their own active tab. */
  var self = document.currentScript;
  if (self && self.hasAttribute("data-auto")) {
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", function () { mount(); });
    else mount();
  }
})();
