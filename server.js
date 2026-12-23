// ============================================================
//  ImpliedLens — entry point
//
//  Responsibilities here:
//    • load config (must be first — sets up dotenv)
//    • create express app + middleware stack
//    • mount route modules
//    • initialise database and start listening
//
//  All business logic lives in:
//    lib/config.js        — env vars / constants
//    lib/db.js            — Turso client, TursoStore, initDb
//    lib/plan.js          — getEffectivePlan, requirePro, checkAnalysisLimit
//    lib/email.js         — sendEmail helper
//    routes/auth.js       — signup, login, logout, saves, password reset, admin
//    routes/billing.js    — Stripe checkout, webhook, billing portal
//    routes/market-data.js — quote, screener, news, movers, analyst-signals
//    routes/financials.js — financials, earnings, metrics, SEC, estimates,
//                           analyst, institutional, FINRA OTC activity, me/limit
// ============================================================

const cfg = require("./lib/config"); // dotenv loaded here first
// Cache, rate-limit and stale-on-error for every Finnhub call (lib/finnhub-gate.js).
require("./lib/finnhub-gate").install();
// Which outside data sources may be called at all (lib/data-policy.js):
// Finnhub off unless licensed, Yahoo only until the Marketstack key is set.
require("./lib/data-policy").install();
const { PORT, SESSION_SECRET } = cfg;

// Validate env vars at startup.
// In production: missing FINNHUB_KEY or SESSION_SECRET is fatal.
// In development: emit a warning and continue with fallbacks.
(function checkEnv() {
  const isProd = process.env.NODE_ENV === "production";
  const missing = [];
  if (!process.env.SESSION_SECRET) missing.push("SESSION_SECRET");
  if (isProd && !process.env.STRIPE_SECRET_KEY)     missing.push("STRIPE_SECRET_KEY");
  if (isProd && !process.env.STRIPE_WEBHOOK_SECRET) missing.push("STRIPE_WEBHOOK_SECRET");

  // Email delivery is non-fatal but must be loud: a broken config means new
  // users can never verify their accounts.
  if (isProd) {
    const fromEmail = process.env.FROM_EMAIL || "";
    if (!process.env.RESEND_API_KEY) {
      console.warn("[config] WARNING: RESEND_API_KEY not set \u2014 verification and password-reset emails will NOT be sent. New users cannot verify their accounts.");
    }
    if (!fromEmail || /resend\.dev/i.test(fromEmail)) {
      console.warn("[config] WARNING: FROM_EMAIL is unset or the Resend sandbox (onboarding@resend.dev). Resend only delivers sandbox mail to your own account address, so new users get nothing. Verify a domain in Resend and set FROM_EMAIL, e.g. noreply@impliedlens.com.");
    }
  }

  if (missing.length === 0) return;

  if (isProd) {
    console.error("[config] FATAL: required env vars not set: " + missing.join(", ") + ". Refusing to start.");
    process.exit(1);
  } else {
    missing.forEach(k => console.warn("[config] WARNING: " + k + " not set -- using insecure dev fallback."));
  }
}());

const path    = require("path");
const { sendPage, stampHtml, readStamped } = require("./lib/asset-stamp");
const fs      = require("fs");
const crypto  = require("crypto");
const express = require("express");
const session = require("express-session");
const helmet  = require("helmet");
const rateLimit = require("express-rate-limit");
const compression = require("compression");

const { db, TursoStore, initDb } = require("./lib/db");
const { guestIdMiddleware }  = require("./lib/plan");
const buildInfo = require("./lib/build-info");

// ---- Route modules ----
const authRouter        = require("./routes/auth");
const billingRouter     = require("./routes/billing");
const marketDataRouter  = require("./routes/market-data");
const financialsRouter  = require("./routes/financials");
const lensScoreRouter   = require("./routes/lens-score");
const stockLandingRouter = require("./routes/stock-landing");
const workspaceRouter     = require("./routes/workspace");
const alertsRouter        = require("./routes/alerts");
const analysisRouter      = require("./routes/analysis");
const searchRouter        = require("./routes/search");
const logoRouter          = require("./routes/logo");
const tickerIndex         = require("./lib/ticker-index");
const providerHealth      = require("./lib/provider-health");
const { getPublicProviderRegistry } = require("./lib/provider-registry");
const { productionReadiness } = require("./lib/readiness");
const { buildSitemapXml } = require("./lib/acquisition-tickers");

// ============================================================
//  App setup
// ============================================================
const app = express();
app.set("trust proxy", 1);
app.use((_req, res, next) => {
  res.setHeader("X-ImpliedLens-Build", buildInfo.shortCommit);
  next();
});

// Content-Security-Policy
// Executable JavaScript is external, so script-src does not allow inline code.
// The legacy UI still has inline event attributes; script-src-attr remains
// narrowly enabled until those handlers move to delegated listeners.
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc:     ["'self'"],
      scriptSrc:      ["'self'",
                       "https://cdnjs.cloudflare.com",
                       "https://cdn.jsdelivr.net"],
      // Helmet defaults this directive to 'none', which would block the legacy
      // onclick= / onchange= handlers that remain in the current UI.
      scriptSrcAttr:  ["'unsafe-inline'"],
      // Fonts are self-hosted from /vendor/fonts (see il-fonts.css), so the
      // Google font hosts are no longer reachable from any page and are not
      // allowlisted. Keeping them here would be surface with no consumer.
      styleSrc:       ["'self'", "'unsafe-inline'",
                       "https://cdn.jsdelivr.net"],
      fontSrc:        ["'self'", "https://cdn.jsdelivr.net"],
      imgSrc:         ["'self'", "data:", "https:"],
      // All API calls route through our own origin. cdn.jsdelivr.net is required
      // for the globe's world-atlas JSON fetch. cdnjs.cloudflare.com is required
      // for hammer.js (used by Chart.js touch support).
      connectSrc:     ["'self'", "https://cdn.jsdelivr.net",
                       "https://cdnjs.cloudflare.com"],
      objectSrc:      ["'none'"],
      frameAncestors: ["'none'"],
      formAction:     ["'self'"],
      baseUri:        ["'self'"],
    },
  },
}));
app.use(compression());

// HTML is deployment-sensitive and should always be revalidated. Fingerprinted
// static assets keep their longer cache policy below.
app.use((req, res, next) => {
  if (req.method === "GET" && !req.path.startsWith("/api/") && (req.path === "/" || req.path.endsWith(".html") || !path.extname(req.path))) {
    res.setHeader("Cache-Control", "no-cache, must-revalidate");
  }
  next();
});

// Static public assets (logo, robots.txt, sitemap.xml, …)
//
// /favicon.ico used to answer with logo.svg under an image/svg+xml type. That
// is the one icon URL search engines and bookmark managers request by
// convention, and several of them will not take an SVG from it - which is how
// a site ends up with a blank page icon in results and in a bookmarks bar
// while the tab itself looks fine. It now serves a real multi-resolution ICO
// (16/32/48) built from the brand source by scripts/build-brand.js.
app.get("/favicon.ico", (_req, res) => {
  res.type("image/x-icon");
  res.setHeader("Cache-Control", "public, max-age=86400");
  res.sendFile(path.join(__dirname, "public", "favicon.ico"));
});

/* IndexNow ownership check: the engines fetch /<key>.txt and expect the key. */
const indexNow = require("./lib/indexnow");
app.get(`/${indexNow.KEY}.txt`, (_req, res) => {
  res.type("text/plain").setHeader("Cache-Control", "public, max-age=86400");
  res.send(indexNow.KEY);
});

app.get("/sitemap.xml", (_req, res) => {
  res.type("application/xml");
  res.setHeader("Cache-Control", "public, max-age=3600");
  res.send(buildSitemapXml(cfg.APP_URL));
});

const publicAssets = express.static(path.join(__dirname, "public"), {
  maxAge: "7d",
  etag: true,
  /* express.static redirects a bare directory request to the trailing-slash
     form by default. public/learn/ is a directory, so /learn answered 301 to
     /learn/ and never reached the named route below that serves learn.html.

     Google logged that as "Page with redirect" and declined to index it, and
     the three signals disagreed in a way that has no fixed point: the sitemap
     publishes /learn, the page's own canonical says /learn, and /learn sent
     the crawler to /learn/. Following that canonical leads back to a redirect.

     Nothing here should be served by directory listing anyway — bundles,
     vendor and learn are all reached by file name — so a bare directory
     request falls through to the routes, which is where /learn belongs. */
  redirect: false,
  setHeaders(res, filePath) {
    if (filePath.endsWith(".html"))       res.setHeader("Cache-Control", "no-cache, must-revalidate");
    if (filePath.endsWith(".svg"))        res.setHeader("Content-Type", "image/svg+xml");
    if (filePath.endsWith("robots.txt"))  res.setHeader("Content-Type", "text/plain");
    if (filePath.endsWith("sitemap.xml")) res.setHeader("Content-Type", "application/xml");
  },
});
app.use((req, res, next) => {
  // Named pages must reach sendPage so their asset URLs carry this deployment's
  // stamp. The verification document is static and has no executable assets.
  if (/\.html$/i.test(req.path) && req.path !== "/google632a25f7c62ca0ab.html") return next();
  return publicAssets(req, res, next);
});

// Raw-body capture for Stripe webhook signature verification
app.use(express.json({ limit: "64kb", verify: (req, _res, buf) => { req.rawBody = buf; } }));
app.use(express.urlencoded({ extended: false, limit: "64kb" }));

// Durable guest-ID cookie — must come before session middleware
app.use(guestIdMiddleware);

app.use(session({
  store: new TursoStore(),
  name: "il.sid",
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 1000 * 60 * 60 * 24 * 7,
  },
}));

/* Where visitors come from: first-touch source cookie and one "visit" event
   per browser per day, recorded here so ad blockers can't hide it
   (lib/acquisition.js). */
app.use(require("./lib/acquisition").middleware({ ownHost: "impliedlens.com" }));

/* Short link for posts and videos: impliedlens.com/founding?ref=x */
app.get("/founding", (req, res) => {
  const q = new URLSearchParams(req.query || {}).toString();
  res.redirect(302, "/pricing" + (q ? "?" + q : "") + "#founding");
});

// ============================================================
//  Route mounting
// ============================================================
const marketDataLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 180,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many market-data requests. Please try again shortly." },
});
app.use([
  "/api/quote",
  "/api/news",
  "/api/market",
  "/api/screener",
  "/api/financials",
  "/api/earnings",
  "/api/calls",
  "/api/metrics",
  "/api/sec",
  "/api/estimates",
  "/api/analyst",
  "/api/institutional",
  "/api/darkpool",
  "/api/lens-score",
  "/api/lens-history",
  "/api/lens-method",
  "/api/lens-leaders",
  "/api/lens-grades",
  "/api/lens-explain",
  "/api/search",
], marketDataLimiter);
/* Logos get their own allowance: a screener page shows dozens at once, and
   they should not use up the budget for prices and grades. */
app.use("/api/logo", rateLimit({ windowMs: 60 * 1000, max: 600, standardHeaders: true, legacyHeaders: false }));

app.use("/api",         authRouter);        // /api/auth/*, /api/saves, /api/admin/*
app.use("/api",         billingRouter);     // /api/stripe/*, /api/offer
app.use("/api",         require("./routes/admin")); // /api/admin/login, /api/admin/funnel
app.use("/api",         marketDataRouter);  // /api/quote/*, /api/screener, /api/news/*, /api/market/*
app.use("/api",         financialsRouter);  // /api/financials/*, /api/earnings/*, /api/metrics/*,
                                            // /api/sec/*, /api/estimates/*, /api/analyst/*,
                                            // /api/institutional/*, /api/darkpool/*, /api/me/limit
app.use("/api",         lensScoreRouter);    // /api/lens-score/*
app.use("/api",         workspaceRouter);    // /api/workspace/*
app.use("/api",         alertsRouter);       // /api/alerts
app.use("/api",         analysisRouter);     // /api/analysis/:ticker
app.use("/api",         searchRouter);       // /api/search
app.use("/api",         logoRouter);         // /api/logo/:ticker
app.use("/api",         require("./routes/onboarding")); // /api/onboarding/*
app.use("/api",         require("./routes/tour"));       // /api/tour (the home page tour)

// ============================================================
//  Static HTML pages
// ============================================================
const { liteHtml } = require("./lib/home-lite");
let liteHomeCache;

/* The rebuilt stock page. /research is the search landing; /research/NVDA is
   the Overview and /research/NVDA/financials etc. the other tabs. */
const RESEARCH_TABS = new Set(["overview", "financials", "projection", "earnings", "ownership", "filings"]);
const researchPage = path.join(__dirname, "public", "app", "research.html");
/* A shared /research/NVDA link is what people post, so the HTML that comes
   back without running any script names the stock: title, description,
   canonical and social tags (audit F06). The app takes over from there. */
const RESEARCH_TAB_LABEL = { financials: "Financials", projection: "Projection Lab", earnings: "Earnings", ownership: "Ownership", filings: "SEC filings" };
function escAttr(v) { return String(v).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])); }
function sendResearchForTicker(res, ticker, tab) {
  const name = tickerIndex.nameFor(ticker) || "";
  const who = name ? `${ticker} (${name})` : ticker;
  const tabLabel = tab && RESEARCH_TAB_LABEL[tab] ? ` ${RESEARCH_TAB_LABEL[tab]}` : "";
  const title = `${who}${tabLabel} · LensScore report card and research · ImpliedLens`;
  const desc = `${who}: a five-grade LensScore report card against sector peers, financials from SEC filings, what the price implies and earnings, in plain English.`;
  const base = (cfg.APP_URL || "https://impliedlens.com").replace(/\/$/, "");
  const url = `${base}/research/${encodeURIComponent(ticker)}${tab && tab !== "overview" ? "/" + tab : ""}`;
  /* The stock's own card when we grade it (routes/og-image.js); the date in
     the URL lets X and others pick up a fresh one each day. */
  const graded = require("./lib/universe-grades").get(ticker);
  const day = new Date().toISOString().slice(0, 10).replace(/-/g, "");
  const image = graded ? `${base}/og/research/${encodeURIComponent(ticker)}.png?d=${day}` : `${base}/social-card.png`;
  /* One indexed URL per company. For the companies we publish, the written
     page at /stock/T is what search engines and AI assistants can read
     without running a script, so the app points to it as canonical. Every
     other ticker's app page stays out of the index (its /stock page is not
     indexed either); shared links still unfurl with the tags below. */
  const curated = require("./lib/acquisition-tickers").ACQUISITION_TICKER_SET.has(ticker);
  const canonical = curated ? `${base}/stock/${encodeURIComponent(ticker)}` : url;
  const html = readStamped(researchPage)
    .replace(/<title>[^<]*<\/title>/, `<title>${escAttr(title)}</title>`)
    .replace(/<meta name="description" content="[^"]*">/, `<meta name="description" content="${escAttr(desc)}">`)
    .replace("</head>", [
      `<link rel="canonical" href="${escAttr(canonical)}">`,
      ...(curated ? [] : [`<meta name="robots" content="noindex,follow">`]),
      `<meta property="og:type" content="website">`,
      `<meta property="og:site_name" content="ImpliedLens">`,
      `<meta property="og:title" content="${escAttr(`${who} · LensScore report card`)}">`,
      `<meta property="og:description" content="${escAttr(desc)}">`,
      `<meta property="og:url" content="${escAttr(url)}">`,
      `<meta property="og:image" content="${escAttr(image)}">`,
      `<meta property="og:image:alt" content="${escAttr(`${ticker} LensScore report card`)}">`,
      `<meta property="og:image:width" content="1200">`,
      `<meta property="og:image:height" content="630">`,
      `<meta name="twitter:card" content="summary_large_image">`,
      `<meta name="twitter:site" content="@ImpliedLens">`,
      `<meta name="twitter:title" content="${escAttr(`${who} · LensScore report card`)}">`,
      `<meta name="twitter:description" content="${escAttr(desc)}">`,
      `<meta name="twitter:image" content="${escAttr(image)}">`,
      "</head>",
    ].join("\n"));
  res.setHeader("Cache-Control", "no-cache, must-revalidate");
  return res.type("html").send(html);
}
app.use(require("./routes/og-image"));
app.get(["/research", "/research/:ticker", "/research/:ticker/:tab"], (req, res) => {
  const t = req.params.ticker;
  if (t) {
    const clean = String(t).trim().toUpperCase();
    if (!/^[A-Z0-9.^-]{1,15}$/.test(clean)) return sendPage(res, path.join(__dirname, "public", "app", "not-found.html"), 404);
    const tab = req.params.tab ? String(req.params.tab).toLowerCase() : null;
    /* The Valuation tab became the Projection Lab; old links keep working. */
    if (tab === "valuation") return res.redirect(301, `/research/${encodeURIComponent(clean)}/projection${req.url.includes("?") ? req.url.slice(req.url.indexOf("?")) : ""}`);
    if (tab && !RESEARCH_TABS.has(tab)) return res.redirect(302, `/research/${encodeURIComponent(clean)}`);
    if (clean !== t || tab === "overview") {
      return res.redirect(301, `/research/${encodeURIComponent(clean)}${tab && tab !== "overview" ? "/" + tab : ""}`);
    }
  }
  if (t) return sendResearchForTicker(res, String(t).trim().toUpperCase(), req.params.tab ? String(req.params.tab).toLowerCase() : null);
  return sendPage(res, researchPage);
});

app.get("/compare", (_req, res) => sendPage(res, path.join(__dirname, "public", "app", "compare.html")));
/* The Projection Lab: pick a company, or go straight to one. */
app.get("/projection", (_req, res) => sendPage(res, researchPage));
app.get("/projection/:ticker", (req, res) => {
  const clean = String(req.params.ticker || "").trim().toUpperCase();
  if (!/^[A-Z0-9.^-]{1,15}$/.test(clean)) return res.redirect(302, "/projection");
  return res.redirect(301, `/research/${encodeURIComponent(clean)}/projection`);
});
/* One-click unsubscribe from the weekly grade email. GET from the link in
   the email; POST from mail providers' one-click button (RFC 8058). */
const weeklyDigest = require("./lib/weekly-digest");
async function weeklyUnsubscribe(req, res) {
  const u = Number(req.query.u), t = String(req.query.t || "");
  const ok = Number.isInteger(u) && u > 0 && weeklyDigest.verifyUnsubscribe(u, t);
  if (ok) { try { await weeklyDigest.setOptOut(u, true); } catch (_) { return res.status(503).type("text").send("Please try again in a minute."); } }
  if (req.method === "POST") return res.status(ok ? 200 : 400).json({ ok });
  res.setHeader("Cache-Control", "no-store");
  return res.status(ok ? 200 : 400).type("html").send(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Unsubscribed · ImpliedLens</title>
<body style="margin:0;background:#0E0F11;color:#EDEEF0;font:16px/1.5 Arial,Helvetica,sans-serif;display:grid;place-items:center;min-height:100vh"><main style="max-width:440px;padding:24px;text-align:center">
<h1 style="font-size:22px">${ok ? "You’re unsubscribed" : "That link did not work"}</h1>
<p style="color:#A3A9B1">${ok ? "You won’t get the weekly grade email any more. You can turn it back on from your Watchlist page." : "The link may be incomplete. You can turn the weekly email off from your Watchlist page."}</p>
<p><a href="/watchlist" style="color:#E5B65A;font-weight:bold">Go to your watchlist</a></p></main></body>`);
}
app.get("/unsubscribe/weekly", weeklyUnsubscribe);
app.post("/unsubscribe/weekly", weeklyUnsubscribe);

app.get("/screener", (_req, res) => sendPage(res, path.join(__dirname, "public", "app", "screener.html")));
app.get("/watchlist", (_req, res) => sendPage(res, path.join(__dirname, "public", "app", "watchlist.html")));
/* The new-member walkthrough. Members only: anyone else is sent to sign up
   and comes straight back here. */
app.get("/welcome", (req, res) => {
  if (!req.session || !req.session.userId) return res.redirect(302, "/signup?next=%2Fwelcome&source=welcome");
  res.setHeader("Cache-Control", "no-store");
  return sendPage(res, path.join(__dirname, "public", "app", "welcome.html"));
});
/* Saved work has its own place: valuations, comparisons and notes you kept.
   The watchlist is the companies you follow. Same script, two pages. */
app.get("/saved", (_req, res) => sendPage(res, path.join(__dirname, "public", "app", "saved.html")));
app.get("/account", (_req, res) => sendPage(res, path.join(__dirname, "public", "app", "account.html")));
app.get(["/methodology", "/method"], (_req, res) => sendPage(res, path.join(__dirname, "public", "app", "methodology.html")));

/* The original single-page app (/?view=tool&section=…, /?view=home, ?pricing=1,
   ?market=1) has been retired. Every link into it now opens the page that
   replaced it, so old bookmarks, emails and posts keep working. */
const LEGACY_SECTION_TAB = {
  analyze: "", reports: "", "lens-score": "", advmetrics: "", function: "",
  financials: "financials", earnings: "earnings", calls: "earnings",
  secfilings: "filings", institutional: "ownership",
  projection: "projection", valuation: "projection", dcf: "projection#pj-dcf",
};
const LEGACY_PAGE = {
  screener: "/screener", compare: "/compare", education: "/learn", adveducation: "/learn",
  wealth: "/compound-calculator", reports: "/saved", workspace: "/saved", market: "/",
};
const LEGACY_KEYS = ["view", "section", "symbol", "ticker", "pricing", "market", "workspace_tab", "resume_analysis", "lesson", "account", "review"];
function legacyRedirect(query) {
  if (!LEGACY_KEYS.some(k => Object.prototype.hasOwnProperty.call(query, k))) return null;
  if (query.pricing) return "/pricing";
  if (query.account) return "/account";
  if (query.review) return "/account#feedback";
  const section = String(query.section || "").toLowerCase().replace(/[^a-z-]/g, "");
  const sym = String(query.symbol || query.ticker || "").trim().toUpperCase();
  if (sym && !/^[A-Z0-9.^,-]{1,60}$/.test(sym)) return "/research";
  if (section === "compare") {
    const list = sym.split(",").filter(t => /^[A-Z0-9.^-]{1,15}$/.test(t)).slice(0, 4);
    return "/compare" + (list.length ? "?t=" + list.join(",") : "");
  }
  if (section === "workspace") {
    const tab = String(query.workspace_tab || "");
    return tab === "watchlist" ? "/watchlist" : tab === "positions" ? "/saved#positions" : "/saved#theses";
  }
  if (section === "education") {
    const lesson = String(query.lesson || "").toLowerCase();
    return /^[a-z0-9-]{1,40}$/.test(lesson) && fs.existsSync(path.join(__dirname, "public", "learn", lesson + ".html")) ? "/learn/" + lesson : "/learn";
  }
  if (sym && Object.prototype.hasOwnProperty.call(LEGACY_SECTION_TAB, section || "analyze")) {
    const one = sym.split(",")[0];
    const tab = LEGACY_SECTION_TAB[section || "analyze"];
    return `/research/${encodeURIComponent(one)}${tab ? "/" + tab : ""}`;
  }
  if (section === "projection" || section === "valuation" || section === "dcf") return "/projection";
  if (section === "analyze" || section === "lens-score" || section === "advmetrics" || section === "function") return "/research";
  if (LEGACY_PAGE[section]) return LEGACY_PAGE[section];
  if (sym) return `/research/${encodeURIComponent(sym.split(",")[0])}`;
  return "/";
}

app.get("/", (req, res) => {
  const q = req.query || {};
  const moved = legacyRedirect(q);
  if (moved) return res.redirect(301, moved);
  /* Members get their dashboard; everyone else the landing page. */
  res.setHeader("Vary", "Cookie");
  if (req.session && req.session.userId) return sendPage(res, path.join(__dirname, "public", "app", "home.html"));
  /* Visitors get the "Focus the lens" tour (public/app/tour.*, routes/tour.js).
     The previous landing page stays at /classic for a while, unlisted. */
  return sendPage(res, path.join(__dirname, "public", "app", "tour.html"));
});
app.get("/classic", (req, res) => {
  res.setHeader("X-Robots-Tag", "noindex");
  if (liteHomeCache === undefined) liteHomeCache = liteHtml(readStamped(path.join(__dirname, "index.html")));
  res.setHeader("Cache-Control", "no-cache, must-revalidate");
  if (liteHomeCache) return res.type("html").send(liteHomeCache);
  return sendPage(res, path.join(__dirname, "index.html"));
});

app.get(["/login",  "/login.html"],  (req, res) => sendPage(res, path.join(__dirname, "public", "login.html")));
app.get(["/signup", "/signup.html"], (req, res) => sendPage(res, path.join(__dirname, "public", "signup.html")));
app.get(["/reset-password", "/reset-password.html"], (req, res) =>
  sendPage(res, path.join(__dirname, "public", "reset-password.html"))
);

app.get(["/about", "/about.html"], (_req, res) => sendPage(res, path.join(__dirname, "public", "about.html")));

app.get(["/blog",  "/blog.html"],  (_req, res) => sendPage(res, path.join(__dirname, "public", "blog.html")));
/* Comparison pages, generated by scripts/build-blog.js from scripts/compare-pages.js. */
app.get("/vs/:slug", (req, res, next) => {
  const slug = String(req.params.slug || "").toLowerCase();
  if (!/^[a-z0-9-]{2,60}$/.test(slug)) return next();
  const file = path.join(__dirname, "public", "vs", slug + ".html");
  if (!fs.existsSync(file)) return next();
  return sendPage(res, file);
});
app.get("/blog/:slug", (req, res, next) => {
  const slug = String(req.params.slug || "").toLowerCase();
  if (!/^[a-z0-9-]{3,80}$/.test(slug)) return next();
  const file = path.join(__dirname, "public", "blog", slug + ".html");
  if (!fs.existsSync(file)) return next();
  return sendPage(res, file);
});
/* The lessons were reachable only at /?view=tool&section=education -- a query
   string inside the app, not a URL. Nothing could link to one, no search engine
   could index one, and reading any of it meant loading the whole application
   first. They are pages now, generated by scripts/build-learn.js from
   public/lessons-data.js, which the in-app panel reads from as well. */
app.get(["/learn", "/learn.html"], (_req, res) => sendPage(res, path.join(__dirname, "public", "learn.html")));
app.get(["/start-investing", "/start-investing.html"], (_req, res) => sendPage(res, path.join(__dirname, "public", "start-investing.html")));
app.get("/learn/:slug", (req, res, next) => {
  // Only the slugs we generated, so a stray path cannot walk the filesystem.
  const slug = String(req.params.slug || "").replace(/\.html$/, "");
  if (!/^[a-z0-9-]{1,40}$/.test(slug)) return next();
  const file = path.join(__dirname, "public", "learn", slug + ".html");
  if (!fs.existsSync(file)) return next();
  return sendPage(res, file);
});

/* The Pricing tab pointed at /?pricing=1, which is the landing page with a
   modal on top of it: no page, no URL to share, nothing for a search engine,
   and site-nav.js could never mark the tab active because it only matches
   /pricing. It is a page now. */
app.get(["/pricing", "/pricing.html"], (_req, res) => sendPage(res, path.join(__dirname, "public", "pricing.html")));
app.get(["/research-process", "/research-process.html"], (_req, res) => sendPage(res, path.join(__dirname, "public", "research-process.html")));
app.get(["/compound-calculator", "/compound-calculator.html"], (_req, res) => sendPage(res, path.join(__dirname, "public", "compound-calculator.html")));

// Production LensScore surface. It reuses the same independently tested
// browser engine as the private lab, but is served from a stable public route
// and consumes only the canonical live research endpoint.
const lensScoreRoot = path.join(__dirname, "labs", "lens-score");
app.use("/lens-score/assets", express.static(lensScoreRoot, {
  etag: true,
  maxAge: process.env.NODE_ENV === "production" ? "1h" : 0,
  index: false,
}));
app.get(["/lens-score", "/lens-score/"], async (_req, res) => {
  try {
    const source = await fs.promises.readFile(path.join(lensScoreRoot, "index.html"), "utf8");
    const html = source
      .replace('<meta name="robots" content="noindex,nofollow,noarchive">', '<meta name="robots" content="index,follow">')
      .replaceAll("/__lab/lens-score/assets/", "/lens-score/assets/")
      .replace("Reported data · production candidate", "Reported data · live research")
      .replace('<link rel="icon" href="/logo.svg" type="image/svg+xml">', '<link rel="canonical" href="https://impliedlens.com/lens-score"><link rel="icon" href="/logo.svg" type="image/svg+xml">');
    // This page builds its HTML rather than sending a file, so it needs the
    // asset stamp applied by hand or its stylesheets keep a week-old cache
    // through every deploy like the rest of the site used to.
    res.setHeader("Cache-Control", "no-cache, must-revalidate");
    res.type("html").send(stampHtml(html, "research"));
  } catch (error) {
    console.error("[lens-score-page]", error.message);
    res.status(500).send("LensScore is temporarily unavailable.");
  }
});

// Development-only product lab. This route is intentionally absent in
// production so prototypes cannot be discovered or indexed on the live site.
if (process.env.NODE_ENV !== "production") {
  const lensScoreLabRoot = path.join(__dirname, "labs", "lens-score");
  app.use("/__lab/lens-score/assets", express.static(lensScoreLabRoot, {
    etag: false,
    maxAge: 0,
    index: false,
    setHeaders(res) {
      res.setHeader("Cache-Control", "no-store");
      res.setHeader("X-Robots-Tag", "noindex, nofollow, noarchive");
    },
  }));
  app.get(["/__lab/lens-score", "/__lab/lens-score/"], (_req, res) => {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("X-Robots-Tag", "noindex, nofollow, noarchive");
    sendPage(res, path.join(lensScoreLabRoot, "index.html"));
  });
}

// ============================================================
//  CSRF token endpoint — returns (or creates) per-session token
// ============================================================
const { getOrCreateToken } = require("./lib/csrf");
const { track }            = require("./lib/analytics");
app.get("/api/csrf", (req, res) => {
  // Ensure a session exists before issuing a token
  if (!req.session) return res.status(500).json({ error: "Session unavailable." });
  const token = getOrCreateToken(req);
  res.json({ token });
});

// ============================================================
//  Conversion / analytics tracking endpoint
// ============================================================
const trackLimiter = rateLimit({
  windowMs: 60 * 1000,      // 1 minute
  max: 60,                   // 60 events per minute per IP
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Rate limit exceeded." },
});

app.post("/api/track", trackLimiter, async (req, res) => {
  const { event, properties } = req.body;
  if (!event || typeof event !== "string") {
    return res.status(400).json({ error: "event required" });
  }
  // Allowlist of events the client is permitted to send
  const CLIENT_EVENTS = new Set([
    "page_view", "analyze_started", "analyze_completed",
    "pro_gate_viewed", "upgrade_modal_opened", "daily_limit_reached",
    "checkout_redirect", "plan_badge_clicked", "pricing_viewed",
    "landing_page_view", "landing_cta_clicked",
    "guest_signup_prompt_viewed", "guest_signup_started",
    "signup_page_viewed", "login_page_viewed", "analysis_resumed_after_auth",
    "checkout_requires_login", "signup_started_from_upgrade",
    "login_started_from_upgrade", "checkout_resumed_after_auth",
    "checkout_blocked_unverified",
    "feedback_opened", "feedback_rated", "feedback_email_opened", "feedback_shared",
    "research_shared", "call_research_loaded", "call_transcript_opened", "call_scorecard_saved",
    "wealth_plan_run", "wealth_plan_shared",
    "activation_checklist_viewed", "thesis_saved", "watchlist_saved", "position_saved",
    "portfolio_questionnaire_started", "portfolio_profile_saved", "portfolio_guide_viewed",
    "review_reminder_requested", "billing_portal_opened", "checkout_cancelled",
    "account_gate_viewed", "academy_lesson_viewed", "academy_lesson_completed", "academy_quiz_completed",
  ]);
  if (!CLIENT_EVENTS.has(event)) {
    return res.status(400).json({ error: "Unknown event." });
  }
  const props = {};
  if (properties && typeof properties === "object" && !Array.isArray(properties)) {
    for (const [key, value] of Object.entries(properties).slice(0, 12)) {
      if (key === "user_id" || key.length > 50) continue;
      if (typeof value === "string") props[key] = value.slice(0, 250);
      else if (typeof value === "number" || typeof value === "boolean" || value === null) props[key] = value;
    }
  }
  if (!req.session.userId && req.guestId) {
    props.guest_actor = crypto.createHash("sha256").update(req.guestId).digest("hex").slice(0, 24);
  }
  track(event, props, req.sessionID, req.session.userId || null).catch(() => {});
  res.json({ ok: true });
});

// ============================================================
//  Email verification — top-level route (handler in routes/auth.js)
// ============================================================
// The verify-email handler lives in routes/auth.js (mounted at /api),
// so the canonical URL is /api/verify-email?token=...
// Provide a top-level alias so verification links work without /api prefix.
app.get("/verify-email", (req, res) => {
  const qs = req.url.includes("?") ? req.url.slice(req.url.indexOf("?")) : "";
  res.redirect(301, "/api/verify-email" + qs);
});

// ============================================================
//  Trust & legal pages
// ============================================================
app.get(["/privacy", "/privacy.html"],         (_req, res) => sendPage(res, path.join(__dirname, "public", "privacy.html")));
app.get(["/terms",   "/terms.html"],            (_req, res) => sendPage(res, path.join(__dirname, "public", "terms.html")));
app.get(["/support", "/support.html"],          (_req, res) => sendPage(res, path.join(__dirname, "public", "support.html")));
app.get(["/data-sources", "/data-sources.html"],(_req, res) => sendPage(res, path.join(__dirname, "public", "data-sources.html")));

// Every other static page has an extension-less route; this one was missed, so
// /admin-analytics fell through to the catch-all 404 handler.
/* Owner-only funnel (routes/admin.js). Not indexed; the data behind it needs
   the admin secret. */
app.get(["/admin/funnel", "/admin"], (_req, res) => {
  res.set("X-Robots-Tag", "noindex, nofollow");
  sendPage(res, path.join(__dirname, "public", "app", "funnel.html"));
});
app.get(["/admin-analytics", "/admin-analytics.html"], (_req, res) =>
  sendPage(res, path.join(__dirname, "public", "admin-analytics.html"))
);

// Ticker landing pages — server-rendered SEO pages for /stock/:ticker
app.use("/", stockLandingRouter);

app.get("/healthz", async (_req, res) => {
  res.setHeader("Cache-Control", "no-store");
  try {
    await db.execute("SELECT 1");
    res.json({ ok: true, database: "ok", providers: providerHealth.snapshot(), ...buildInfo });
  } catch (_) {
    res.status(503).json({ ok: false, database: "unavailable", ...buildInfo });
  }
});

// Deployment readiness is intentionally stricter than liveness. It never
// returns secret values; it only reports whether each launch-critical system is
// configured and reachable.
app.get("/readyz", async (_req, res) => {
  res.setHeader("Cache-Control", "no-store");
  let databaseReady = true;
  try {
    await db.execute("SELECT 1");
  } catch (_) {
    databaseReady = false;
  }
  const readiness = productionReadiness(process.env, databaseReady);

  /* Does the live Stripe price actually match what the site advertises?
     Reported, never enforced here. routes/billing.js only blocks checkout on a
     mismatch when STRIPE_CATALOG_ENFORCE is set, so this line is how you learn
     the answer before turning that on — one request, no Stripe dashboard, and
     no possibility of this check itself taking the site out of "ready".
     Booleans only: the verifier is built to be safe to surface. */
  let stripeCatalog = null;
  if (typeof billingRouter.verifyCatalog === "function") {
    try {
      const result = await Promise.race([
        billingRouter.verifyCatalog(),
        new Promise(resolve => setTimeout(() => resolve(null), 4000)),
      ]);
      stripeCatalog = result
        ? { matchesConfiguredPrices: result.ready === true, checkedAt: result.checkedAt, prices: result.prices }
        : { matchesConfiguredPrices: null, reason: "verification timed out or is unavailable" };
    } catch {
      stripeCatalog = { matchesConfiguredPrices: null, reason: "verification threw" };
    }
  }

  res.status(readiness.ready ? 200 : 503).json({
    ...readiness,
    stripeCatalog,
    stripeCatalogEnforced: /^(1|true|yes)$/i.test(String(process.env.STRIPE_CATALOG_ENFORCE || "")),
    finnhubGate: require("./lib/finnhub-gate").snapshot(),
    dataPolicy: require("./lib/data-policy").snapshot(),
    prices: await require("./lib/prices").snapshot().catch(() => null),
    secUniverse: require("./lib/sec-universe").status(),
    famousInvestors: require("./lib/sec-13f").status(),
    ...buildInfo,
  });
});

app.get("/api/providers/health", (_req, res) => {
  res.setHeader("Cache-Control", "no-store");
  res.json(providerHealth.snapshot());
});

/* The provider catalog, as the site is allowed to describe it publicly.
   lib/provider-registry.js is the single record of who supplies what and how
   fresh it is, so Data Sources, the homepage badges and the policy pages can
   read from one place and the claims on the site cannot drift from the
   providers actually in use. getPublicProviderRegistry() returns only the
   disclosable fields - verified by reading it before wiring this up, because
   "public-safe" is a claim to check, not one to take on trust. */
app.get("/api/providers/catalog", (_req, res) => {
  res.setHeader("Cache-Control", "public, max-age=300");
  res.json(getPublicProviderRegistry());
});

app.get("/api/version", (_req, res) => {
  res.setHeader("Cache-Control", "no-store");
  res.json(buildInfo);
});

app.use("/api", (_req, res) => res.status(404).json({ error: "API route not found." }));

// SPA catch-all — must be last
/* Unknown addresses get a real not-found page with the correct status,
   not the homepage under a 404 (audit F17). */
app.get("*", (_req, res) => {
  res.setHeader("Cache-Control", "no-cache");
  sendPage(res, path.join(__dirname, "public", "app", "not-found.html"), 404);
});

// ============================================================
//  Start
// ============================================================
// When run directly (node server.js): initialise DB and start listening.
// When required as a module (tests): export the app so the test can
// call initDb() itself and app.listen() on a free port.
// ── Automatic weekly review digest ─────────────────────────────────────────
// At most one email per user per ISO week, only when a thesis review is due
// within 7 days. Reuses lifecycle_email_log for idempotent claims.
async function runReviewDigests() {
  try {
    const { sendEmail } = require("./lib/email");
    const monday = (() => { const d = new Date(); const day = (d.getUTCDay() + 6) % 7; d.setUTCDate(d.getUTCDate() - day); return d.toISOString().slice(0, 10); })();
    // Statement form matters here. The libSQL HTTP client (production/Turso)
    // only defaults `args` for the *string* form; an object statement without
    // `args` reaches Object.entries(undefined) and throws a TypeError. The
    // local file: client tolerates it, so this only ever failed in production.
    const users = await db.execute(`
      SELECT u.id, u.email FROM users u WHERE u.email IS NOT NULL AND EXISTS (
        SELECT 1 FROM investment_theses t
        WHERE t.user_id = u.id AND t.review_date IS NOT NULL AND t.review_date != ''
          AND t.review_date <= date('now', '+7 days') AND t.review_date >= date('now', '-30 days')
      ) LIMIT 200`);
    for (const u of ((users && users.rows) || [])) {
      try {
      const claim = await db.execute({
        sql: "INSERT OR IGNORE INTO lifecycle_email_log (user_id,email_type,reference_key) VALUES (?,'review_digest_auto',?)",
        args: [u.id, monday],
      });
      if (!Number(claim.rowsAffected || 0)) continue;
      const due = await db.execute({
        sql: "SELECT ticker,status,review_date FROM investment_theses WHERE user_id=? AND review_date IS NOT NULL AND review_date <= date('now','+7 days') AND review_date >= date('now','-30 days') ORDER BY review_date ASC LIMIT 20",
        args: [u.id],
      });
      if (!due || !due.rows || !due.rows.length) continue;
      const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
      const items = due.rows.map(r => `<li style="margin-bottom:6px"><strong>${esc(r.ticker)}</strong> — ${esc(r.status || "thesis")} — review ${esc(r.review_date)}</li>`).join("");
      const result = await sendEmail({
        to: u.email,
        subject: `ImpliedLens: ${due.rows.length} thesis review${due.rows.length === 1 ? "" : "s"} due this week`,
        html: `<div style="font-family:Arial,sans-serif;max-width:560px"><h2 style="color:#9A6A18">Your reviews are due</h2><p>You set these review dates when you saved each thesis. Check the evidence before changing a position — not the price.</p><ul>${items}</ul><p><a href="${process.env.APP_URL || "https://impliedlens.com"}/saved#theses" style="color:#9A6A18;font-weight:bold">Open your theses →</a></p><p style="color:#999;font-size:12px">Not investment advice. You receive this because a saved thesis has a review date this week.</p></div>`,
      });
      if (!result?.sent && !result?.simulated) {
        await db.execute({ sql: "DELETE FROM lifecycle_email_log WHERE user_id=? AND email_type='review_digest_auto' AND reference_key=?", args: [u.id, monday] }).catch(() => {});
      }
      } catch (perUserErr) {
        console.error("[review-digest] user", u && u.id, "failed:", (perUserErr && (perUserErr.stack || perUserErr.message)) || perUserErr);
      }
    }
  } catch (e) { console.error("[review-digest] error:", (e && (e.stack || e.message)) || e); }
}

// Render's free plan sleeps a service after 15 minutes without inbound
// traffic. While awake, visit our own public URL every 10 minutes: the
// request leaves and re-enters through Render's router, so it counts as
// traffic. Render sets RENDER_EXTERNAL_URL; nothing runs locally or in
// tests. A scheduled GitHub Action (.github/workflows/keep-awake.yml) wakes
// the service if it ever does sleep. Remove both on a paid instance.
function startKeepAwake() {
  const base = String(process.env.RENDER_EXTERNAL_URL || "").replace(/\/+$/, "");
  if (!base || process.env.NODE_ENV === "test" || process.env.KEEP_AWAKE === "0") return;
  const ping = () => fetch(`${base}/api/version`, { signal: AbortSignal.timeout(20000) })
    .catch(error => console.warn("[keep-awake]", String(error?.message || error).slice(0, 120)));
  setInterval(ping, 10 * 60 * 1000).unref?.();
}

if (require.main === module) {
  initDb().then(() => {
    app.listen(PORT, () => {
      console.log(`ImpliedLens running on port ${PORT}`);
      if (process.env.NODE_ENV !== "test" && typeof lensScoreRouter.startWarmup === "function") lensScoreRouter.startWarmup();
      if (process.env.NODE_ENV !== "test") require("./lib/peer-universe").load().catch(() => {});
      if (process.env.NODE_ENV !== "test") require("./lib/lens-history").start();
      if (process.env.NODE_ENV !== "test") require("./lib/alerts").start();
      if (process.env.NODE_ENV !== "test") require("./lib/sec-13f").start();
      startKeepAwake();
    });
    // Company-name search answers from memory. The seed list in
    // lib/ticker-index.js serves the first few seconds; this pulls the full
    // SEC registrant list behind it and refreshes daily. It can fail freely —
    // a stale index is a working search.
    tickerIndex.startBackgroundRefresh().then(ok => {
      console.log(ok ? `Ticker index: ${tickerIndex.size()} symbols from SEC.`
                     : `Ticker index: seed only (${tickerIndex.size()} symbols).`);
    });
    /* The landing-page warm-up used to start here. It is off, and the reason
       is worth keeping next to the code rather than in a commit message.

       buildResearchBundle -> loadCompanyFacts caches the ENTIRE SEC
       companyfacts JSON per CIK for 30 minutes, and those documents run to
       tens of megabytes parsed. The research cache caps at 300 ENTRIES, not
       bytes, so nothing evicts them. Walking 103 tickers in 35 minutes -- all
       of it inside that 30-minute TTL -- therefore held roughly a hundred of
       those blobs in memory at once and took the process out.

       Before the warm-up that cache only ever filled from real research
       traffic: a few tickers at a time, well inside the memory budget. The
       sweep is what changed, and the sweep is what is gone.

       Landing facts are hydrated on request instead, behind a cap, and only
       for pages we publish. See lib/stock-landing-facts.js. */
    // Weekly grade email: checks hourly, sends only on Saturday morning ET,
    // once per member per week.
    setTimeout(() => weeklyDigest.runWeeklyDigest(), 3 * 60 * 1000);
    setInterval(() => weeklyDigest.runWeeklyDigest(), 60 * 60 * 1000);
    // IndexNow: new and changed public pages, a few minutes after boot and daily.
    if (indexNow.enabled(cfg.APP_URL)) {
      setTimeout(() => indexNow.run({ db, baseUrl: cfg.APP_URL }), 4 * 60 * 1000);
      setInterval(() => indexNow.run({ db, baseUrl: cfg.APP_URL }), 24 * 60 * 60 * 1000).unref?.();
    }
    setTimeout(runReviewDigests, 90 * 1000);               // shortly after boot
    setInterval(runReviewDigests, 6 * 60 * 60 * 1000);     // then every 6 hours
  }).catch(err => { console.error("DB init failed:", err); process.exit(1); });
}

module.exports = app;
// Exposed so the digest can be exercised in tests. It is a background timer in
// production, which is precisely why nothing caught the statement-shape bug
// that made it throw on every cycle.
module.exports.runReviewDigests = runReviewDigests;
