// ============================================================
//  Smoke tests — ImpliedLens server
//
//  Uses node:test (built-in, Node ≥ 18) and node:assert.
//  Starts the Express server against an in-memory SQLite DB
//  so no external services are required.
//
//  Run with:  node --test test/smoke.test.js
// ============================================================
"use strict";

const { test, before, after } = require("node:test");
const assert  = require("node:assert/strict");
const fs      = require("node:fs");
const http    = require("node:http");
const os      = require("node:os");
const path    = require("node:path");

const testDbPath = path.join(os.tmpdir(), `il-smoke-test-${process.pid}.db`).replace(/\\/g, "/");
try { fs.unlinkSync(testDbPath); } catch (_) {}
const legacyCss = fs.readFileSync(path.join(__dirname, "..", "public", "legacy-app.css"), "utf8");

// ── Configure test environment before requiring app modules ──
process.env.NODE_ENV        = "test";
process.env.TURSO_URL       = `file:${testDbPath}`;
process.env.TURSO_AUTH_TOKEN = "";
process.env.SESSION_SECRET  = "smoke-test-secret-do-not-use-in-prod";
process.env.FINNHUB_KEY     = "test-key";
process.env.ADMIN_SECRET    = "test-admin-secret-abc123";
process.env.PORT            = "0"; // OS picks free port

let server, baseUrl;
const nativeFetch = global.fetch;
const externalFetches = [];

// Keep smoke tests deterministic and fast: local app requests stay real,
// while external market providers are represented as unavailable.
global.fetch = (url, options) => {
  const target = String(url);
  if (target.startsWith("http://127.0.0.1:")) return nativeFetch(url, options);
  externalFetches.push(target);
  return Promise.resolve(new Response(JSON.stringify({ error: "upstream unavailable in smoke test" }), {
    status: 503,
    headers: { "Content-Type": "application/json" },
  }));
};

// ── Helpers ───────────────────────────────────────────────────
async function req(path, opts = {}) {
  return fetch(baseUrl + path, {
    redirect: "manual",
    ...opts,
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
}

function cookieFromResponse(response) {
  // Extract individual Set-Cookie headers safely.
  // Node 18+ fetch (undici) supports getSetCookie(); fall back to comma-join split.
  let rawCookies;
  if (typeof response.headers.getSetCookie === "function") {
    rawCookies = response.headers.getSetCookie();
  } else {
    const joined = response.headers.get("set-cookie") || "";
    // rudimentary split that avoids splitting on commas inside cookie values
    rawCookies = joined ? [joined] : [];
  }
  // Keep only name=value from each Set-Cookie (strip Path, HttpOnly, etc.)
  const cookie = rawCookies
    .map(c => c.split(";")[0].trim())
    .filter(Boolean)
    .join("; ");
  return cookie;
}

async function loginSession(identifier, password = "Password123") {
  const loginRes = await req("/api/auth/login", {
    method: "POST",
    body: { identifier, password },
  });
  const cookie = cookieFromResponse(loginRes);
  // Fetch CSRF token for this session
  const csrfRes = await req("/api/csrf", { headers: { cookie } });
  const { token } = await csrfRes.json();
  return { cookie, csrfToken: token };
}

// Sign up, log in and return { cookie, csrfToken }
async function makeSession(username, email, password = "Password123") {
  await req("/api/auth/signup", {
    method: "POST",
    body: { username, email, password },
  });
  return loginSession(email, password);
}

// ── Lifecycle ─────────────────────────────────────────────────
before(async () => {
  const { initDb } = require("../lib/db");
  const app        = require("../server"); // returns express app when required from tests
  await initDb();

  await new Promise((resolve, reject) => {
    server = app.listen(0, "127.0.0.1", () => {
      const port = server.address().port;
      baseUrl = `http://127.0.0.1:${port}`;
      resolve();
    });
    server.once("error", reject);
  });
});

after(async () => {
  if (server) await new Promise(resolve => server.close(resolve));
  try { require("../lib/db").db.close(); } catch (_) {}
  global.fetch = nativeFetch;
  // Clean up test DB
  try { require("node:fs").unlinkSync(testDbPath); } catch (_) {}
});

// ═══════════════════════════════════════════════════════════════
//  1. CSRF protection
// ═══════════════════════════════════════════════════════════════
test("GET / serves the Focus the lens tour to visitors, and nothing of the retired app", async () => {
  const res = await req("/");
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.match(html, /ImpliedLens/);
  assert.match(html, />\d+<\/span> company analyses a day/, "the free plan states its templated daily limit");
  assert.doesNotMatch(html, /\{\{[A-Z_]+\}\}/, "every product token is filled in");
  assert.match(html, /viewport-fit=cover/);
  assert.match(html, /<link rel="canonical" href="https:\/\/impliedlens\.com\/">/);
  assert.match(html, /<il-top id="il-top"><template shadowrootmode="open">/);
  assert.match(html, /data-k="home" aria-current="page">Home<\/a>/);
  assert.match(html, /src="\/app\/tour\.js\?v=/);
  assert.match(html, /Analyze stocks through the<span>lens of a professional<\/span>/);
  assert.doesNotMatch(html, /price (?:already )?assum|betting on/i, "the tour leads on the product, not on what the price assumes");
  assert.match(res.headers.get("cache-control"), /no-cache/);
  assert.doesNotMatch(html, /app-legacy\.js|id="view-tool"|id="il-home-member"|AI Portfolio Guide|home-member\.js/);
  assert.match(html, /<html lang="en" data-guest-page/, "only visitors get this page, so a stale signed-in hint is ignored");
  // The previous landing page is kept, unlisted.
  const classic = await req("/classic");
  assert.equal(classic.status, 200);
  assert.match(classic.headers.get("x-robots-tag") || "", /noindex/);
});

test("the tour's data: a dated snapshot that live sources replace part by part", async () => {
  const res = await req("/api/tour");
  assert.equal(res.status, 200);
  const d = await res.json();
  assert.equal(d.company.ticker, "AMZN");
  assert.ok(d.bars.rows.length >= 63, "the chart draws the last 63 sessions");
  assert.ok(d.bars.rows.every(r => r.length === 11 && r.slice(1).every(Number.isFinite)));
  assert.equal(d.projection.cases.length, 3);
  assert.equal(d.score.grades.length, 5);
  assert.equal(d.lessons.length, 20);
  assert.ok(d.lessons.every(l => l.url.startsWith("/learn/")));
  assert.equal(d.financials.rows.length, 6);
  assert.equal(d.plans.free.dailyAnalyses, 10);
  assert.ok(Array.isArray(d.live));
  const { projection, sma, rsi } = require("../routes/tour")._test;
  // EPS grows with revenue and margin; price = EPS x exit P/E.
  const p = projection(100, 20, 10, 10, "2026-12-22", {});
  assert.equal(p.endYear, 2031);
  assert.equal(p.cases[1].price2031, Math.round(5 * Math.pow(1.1, 5) * 20));
  assert.ok(p.cases[0].price2031 < p.cases[1].price2031 && p.cases[1].price2031 < p.cases[2].price2031);
  assert.equal(projection(100, -5, 10, 10, "2026-12-22", {}), null, "no projection from a negative P/E");
  assert.deepEqual(sma([1, 2, 3, 4], 2), [null, 1.5, 2.5, 3.5]);
  const up = rsi(Array.from({ length: 30 }, (_, i) => i));
  assert.equal(up.at(-1), 100);
});

test("Public brand and acquisition pages are available", async () => {
  for (const [path, marker] of [["/research-process", "Research the business"], ["/compound-calculator", "Compound Interest Scenario Calculator"]]) {
    const res = await req(path);
    assert.equal(res.status, 200);
    assert.match(await res.text(), new RegExp(marker));
  }
});

test("Direct HTML pages are never served with long-lived browser caching", async () => {
  for (const pagePath of ["/login.html", "/signup.html", "/admin-analytics.html"]) {
    const res = await req(pagePath);
    assert.equal(res.status, 200);
    assert.match(res.headers.get("cache-control"), /no-cache/);
  }
});

test("Sitemap exposes the expanded curated ticker acquisition set", async () => {
  const res = await req("/sitemap.xml");
  assert.equal(res.status, 200);
  assert.match(res.headers.get("content-type"), /application\/xml/);
  const xml = await res.text();
  const stockUrls = xml.match(/<loc>[^<]+\/stock\//g) || [];
  assert.ok(stockUrls.length >= 100, "sitemap should include at least 100 curated ticker pages");
  assert.match(xml, /\/stock\/AAPL<\/loc>/);
  assert.match(xml, /\/stock\/TSM<\/loc>/);
  assert.doesNotMatch(xml, /\/stock\/XLU<\/loc>/, "ETFs have no company filings to show; they are not offered for indexing");
  assert.doesNotMatch(xml, /\/research\//, "one URL per company: the written /stock page");
});

test("Ticker landing pages explain free allowances and protect uncurated pages from indexing", async () => {
  /* A published company is indexed once it is graded: its page then carries
     the LensScore and reported figures (lib/company-summary.js). */
  const ungraded = await (await req("/stock/MSFT")).text();
  assert.match(ungraded, /<meta name="robots" content="noindex,follow">/, "a published company with nothing graded yet stays out until it has substance");
  require("../lib/peer-universe").put("AAPL", { name: "Apple Inc.", sector: "Tech", industry: "Electronic Computers", sic: 3571, price: 250,
    metric: { revenueGrowthTTMYoy: 6.4, netProfitMarginTTM: 24.3, grossMarginTTM: 46.2, operatingMarginTTM: 31.5, roeTTM: 150, peTTM: 33.1, psTTM: 8.9, marketCapitalization: 3.7e6 } });
  const curated = await req("/stock/AAPL");
  assert.equal(curated.status, 200);
  const curatedHtml = await curated.text();
  assert.match(curatedHtml, /<meta name="robots" content="index,follow">/);
  assert.match(curatedHtml, /Free to try, no account needed/);
  assert.match(curatedHtml, /Create a free account<\/a> for 10 analyses a day/);
  // Landing analytics run from an external file: the CSP blocks inline scripts.
  assert.match(curatedHtml, /<script defer src="\/stock-landing\.js(\?v=[^"]+)?"><\/script>/);
  assert.match(curatedHtml, /<script type="application\/json" id="il-landing-context">\{"ticker":"AAPL"/);
  assert.doesNotMatch(curatedHtml.replace(/<script type="application\/(ld\+)?json"[\s\S]*?<\/script>/g, ""), /<script>(?!<\/script>)/, "an inline script would be blocked by the CSP");
  assert.match(require("node:fs").readFileSync(require("node:path").join(__dirname, "..", "public", "stock-landing.js"), "utf8"), /landing_page_view/);
  assert.match(curatedHtml, /Questions to answer before investing in AAPL/);
  assert.match(curatedHtml, /Reported in the company's SEC filings/);
  assert.match(curatedHtml, /Set by the share price/);
  assert.match(curatedHtml, /revenue grew 6\.4% on the twelve before, and it kept 24\.3% of it as net profit/);
  assert.doesNotMatch(curatedHtml, /Analyst targets|analyst targets/, "the site shows no analyst targets");
  assert.match(curatedHtml, /<meta property="og:image"\s+content="[^"]+\/social-card\.png\?v=[^"]+">/);
  assert.match(curatedHtml, /<meta name="twitter:card"\s+content="summary_large_image">/);
  assert.match(curatedHtml, /<meta name="twitter:image"\s+content="[^"]+\/social-card\.png\?v=[^"]+">/);

  /* A REAL security that we simply do not publish a curated page for. ZM is
     in the ticker index and not in the acquisition set, which is the case this
     assertion is about: it renders, and it is kept out of the index.

     This used to use "NOTREAL", which is not a security at all. That passed
     only because every symbol rendered a page -- the behaviour fixed below. */
  const uncurated = await req("/stock/ZM");
  assert.equal(uncurated.status, 200);
  assert.match(await uncurated.text(), /<meta name="robots" content="noindex,follow">/);
});

test("A symbol that is not a security gets a 404, not a page about itself", async () => {
  /* /stock/ZZZZ answered 200 with "<h1>ZZZZ Stock Analysis</h1>" and a table
     of dashes. Every typo and every crawler probe produced a page that looked
     like a real one, which is the "blank analysis screen" the SEO plan says
     must be a 404 instead. */
  for (const symbol of ["ZZZZ", "NOTREAL", "QQQQQQQQQQ", "ZZ.Z"]) {
    const res = await req(`/stock/${symbol}`);
    assert.equal(res.status, 404, `${symbol} should not have a page`);
    const html = await res.text();
    assert.doesNotMatch(html, new RegExp(`<h1[^>]*>[^<]*${symbol}[^<]*Stock Analysis`),
      "the 404 still presents itself as an analysis page");
    assert.match(html, /<meta name="robots" content="noindex,follow">/);
    // Still a real page, not a plain-text dead end: header, links, a way on.
    assert.match(html, /id="main-nav"/);
    assert.match(html, /\/stock\/AAPL/);
  }
});

test("Ticker landing pages reject malformed symbols instead of creating junk pages", async () => {
  for (const pagePath of ["/stock/AAPL!", "/stock/%3Ftoken%3Devil", "/stock/THIS-TICKER-IS-FAR-TOO-LONG"]) {
    const res = await req(pagePath);
    assert.equal(res.status, 404);
  }
});

test("Auth pages preserve a local return path and expose attribution hooks", async () => {
  for (const [pagePath, scriptPath, marker] of [["/signup", "/signup.js", "signup_page_viewed"], ["/login", "/login.js", "login_page_viewed"]]) {
    const res = await req(`${pagePath}?next=https%3A%2F%2Fevil.example%2Fsteal&source=smoke&ticker=AAPL`);
    assert.equal(res.status, 200);
    const html = await res.text();
    assert.match(html, new RegExp(`<script src="${scriptPath.replace(".", "\\.")}\\?v=[\\w.-]+"><\\/script>`));
    const scriptRes = await req(scriptPath);
    assert.equal(scriptRes.status, 200);
    const script = await scriptRes.text();
    assert.match(script, /function safeNext/);
    assert.match(script, new RegExp(marker));
    assert.match(script, /body: JSON\.stringify\(\{ [^}]*analytics/);
  }
});

test("Auth pages use executable external scripts under the production CSP", async () => {
  for (const [pagePath, scriptPath] of [["/login", "/login.js"], ["/signup", "/signup.js"], ["/reset-password", "/reset-password.js"]]) {
    const page = await req(pagePath);
    assert.equal(page.status, 200);
    assert.match(page.headers.get("content-security-policy"), /script-src 'self'/);
    const html = await page.text();
    assert.match(html, new RegExp(`<script src="${scriptPath.replace(".", "\\.")}\\?v=[\\w.-]+"><\\/script>`));
    const script = await req(scriptPath);
    assert.equal(script.status, 200);
    assert.match(script.headers.get("content-type"), /javascript/);
  }
});

test("Auth pages use route-specific canonicals while remaining excluded from search", async () => {
  for (const pagePath of ["/login", "/signup", "/reset-password"]) {
    const res = await req(pagePath);
    assert.equal(res.status, 200);
    const html = await res.text();
    assert.match(html, /<meta name="robots" content="noindex, nofollow">/);
    assert.match(html, new RegExp(`<link rel="canonical" href="https://impliedlens\\.com${pagePath}">`));
  }
});

test("Public pages expose canonical, favicon, and social metadata", async () => {
  for (const pagePath of ["/about", "/blog", "/data-sources", "/privacy", "/terms", "/research-process", "/compound-calculator"]) {
    const res = await req(pagePath);
    assert.equal(res.status, 200);
    const html = await res.text();
    assert.match(html, new RegExp(`<link rel="canonical" href="https://impliedlens\\.com${pagePath}">`));
    // Icon URLs carry the deploy stamp now (see lib/asset-stamp.js): a
    // browser that cached the old mark would otherwise keep it for a week,
    // and a bookmark or a pinned tab for far longer.
    assert.match(html, /<link rel="icon" type="image\/svg\+xml" href="\/logo\.svg(\?v=[^"]+)?">/);
    assert.match(html, /<link rel="icon" href="\/favicon\.ico(\?v=[^"]+)?" sizes="48x48">/);
    assert.match(html, /<meta property="og:title"/);
    assert.match(html, /<meta property="og:description"/);
    assert.match(html, /<meta property="og:image" content="https:\/\/impliedlens\.com\/social-card\.png\?v=[^"]+">/);
    assert.match(html, /<meta property="og:image:width" content="1200">/);
    assert.match(html, /<meta name="twitter:card" content="summary_large_image">/);
    assert.match(html, /<meta name="twitter:image" content="https:\/\/impliedlens\.com\/social-card\.png\?v=[^"]+">/);
  }
});

test("GET /social-card.png serves a large PNG social preview", async () => {
  const res = await req("/social-card.png");
  assert.equal(res.status, 200);
  assert.match(res.headers.get("content-type"), /image\/png/);
  assert.ok(Number(res.headers.get("content-length")) > 100000);
});

test("GET /gold-ripple-background.jpg serves the shared gold backdrop", async () => {
  const res = await req("/gold-ripple-background.jpg");
  assert.equal(res.status, 200);
  assert.match(res.headers.get("content-type"), /image\/jpeg/);
  assert.ok(Number(res.headers.get("content-length")) > 100000);
});

test("GET /favicon.ico serves a real ICO, not an SVG wearing its name", async () => {
  // Search engines and bookmark managers request this URL by convention and
  // several of them will not accept an SVG from it.
  const res = await req("/favicon.ico");
  assert.equal(res.status, 200);
  assert.match(res.headers.get("content-type"), /image\/(x-icon|vnd\.microsoft\.icon)/);
  const buf = Buffer.from(await res.arrayBuffer());
  assert.deepEqual([...buf.subarray(0, 4)], [0, 0, 1, 0], "not an ICO header");
  assert.ok(buf[4] >= 3, "the ICO should carry 16, 32 and 48px images");
});

test("Apple Home Screen icon and web app manifest are available", async () => {
  const home = await req("/");
  const html = await home.text();
  assert.match(html, /<link rel="apple-touch-icon" sizes="180x180" href="\/apple-touch-icon\.png(\?v=[^"]+)?">/);
  assert.match(html, /<link rel="manifest" href="\/site\.webmanifest(\?v=[^"]+)?">/);

  for (const asset of ["/apple-touch-icon.png", "/app-icon-192.png", "/app-icon-512.png"]) {
    const res = await req(asset);
    assert.equal(res.status, 200);
    assert.match(res.headers.get("content-type"), /image\/png/);
    assert.ok(Number(res.headers.get("content-length")) > 10000);
  }

  const manifest = await req("/site.webmanifest");
  assert.equal(manifest.status, 200);
  assert.match(manifest.headers.get("content-type"), /manifest\+json|application\/json/);
  const data = await manifest.json();
  assert.equal(data.short_name, "ImpliedLens");
  // The manifest paints the splash screen and the OS chrome around an
  // installed app, so it takes the brand ground rather than the old light
  // one - a dark logo on a #f9f8f5 splash was the wrong way round.
  assert.equal(data.theme_color, "#100f0e");
  assert.equal(data.background_color, "#100f0e");
});

test("GET /healthz reports database and build health", async () => {
  const res = await req("/healthz");
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.ok, true);
  assert.equal(body.database, "ok");
  assert.ok(body.version);
  assert.ok(body.commit);
  assert.equal(res.headers.get("cache-control"), "no-store");
});

test("GET / compresses the homepage when the client accepts gzip", async () => {
  const res = await req("/", { headers: { "Accept-Encoding": "gzip" } });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("content-encoding"), "gzip");
});

test("GET /api/version exposes the running build", async () => {
  const res = await req("/api/version");
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.ok(body.version);
  assert.ok(body.startedAt);
  assert.equal(res.headers.get("cache-control"), "no-store");
});

test("POST /api/auth/logout without CSRF token returns 403", async () => {
  const { cookie } = await makeSession("csrf_user1", "csrf1@test.com");
  const res = await req("/api/auth/logout", {
    method: "POST",
    headers: { cookie },
    // no X-CSRF-Token header
  });
  assert.equal(res.status, 403, "should reject logout without CSRF");
});

test("POST /api/auth/logout with wrong CSRF token returns 403", async () => {
  const { cookie } = await makeSession("csrf_user2", "csrf2@test.com");
  const res = await req("/api/auth/logout", {
    method: "POST",
    headers: { cookie, "X-CSRF-Token": "wrong-token" },
  });
  assert.equal(res.status, 403, "should reject logout with wrong CSRF token");
});

test("POST /api/auth/logout with correct CSRF token succeeds", async () => {
  const { cookie, csrfToken } = await makeSession("csrf_user3", "csrf3@test.com");
  const res = await req("/api/auth/logout", {
    method: "POST",
    headers: { cookie, "X-CSRF-Token": csrfToken },
  });
  assert.equal(res.status, 200, "should accept logout with correct CSRF token");
});

test("Usernames are normalized and enforced case-insensitively", async () => {
  const first = await req("/api/auth/signup", {
    method: "POST",
    body: { username: "CaseUser", email: "case_user1@test.com", password: "Password123" },
  });
  assert.equal(first.status, 201);
  assert.equal((await first.json()).user.username, "caseuser");

  const duplicate = await req("/api/auth/signup", {
    method: "POST",
    body: { username: "CASEUSER", email: "case_user2@test.com", password: "Password123" },
  });
  assert.equal(duplicate.status, 409);

  const login = await req("/api/auth/login", {
    method: "POST",
    body: { identifier: "CaSeUsEr", password: "Password123" },
  });
  assert.equal(login.status, 200);
});

test("Changing a password rotates the current session and invalidates other sessions", async () => {
  await req("/api/auth/signup", {
    method: "POST",
    body: { username: "password_sessions", email: "password_sessions@test.com", password: "Password123" },
  });
  const first = await loginSession("password_sessions@test.com");
  const second = await loginSession("password_sessions@test.com");

  const changed = await req("/api/auth/change-password", {
    method: "POST",
    headers: { cookie: first.cookie, "X-CSRF-Token": first.csrfToken },
    body: { currentPassword: "Password123", newPassword: "NewPassword456" },
  });
  assert.equal(changed.status, 200);
  const changedBody = await changed.json();
  assert.equal(changedBody.ok, true);
  assert.equal(changedBody.csrfToken.length, 64);

  const rotatedCookie = cookieFromResponse(changed);
  const current = await req("/api/auth/me", { headers: { cookie: rotatedCookie } });
  assert.equal((await current.json()).user.email, "password_sessions@test.com");

  const other = await req("/api/auth/me", { headers: { cookie: second.cookie } });
  assert.equal((await other.json()).user, null);
  assert.equal((await req("/api/auth/login", { method: "POST", body: { identifier: "password_sessions@test.com", password: "Password123" } })).status, 401);
  assert.equal((await req("/api/auth/login", { method: "POST", body: { identifier: "password_sessions@test.com", password: "NewPassword456" } })).status, 200);
});

test("Account changes enforce username and password length limits", async () => {
  const { cookie, csrfToken } = await makeSession("account_limits", "account_limits@test.com");
  const username = await req("/api/auth/change-username", {
    method: "POST",
    headers: { cookie, "X-CSRF-Token": csrfToken },
    body: { username: "a".repeat(33) },
  });
  assert.equal(username.status, 400);

  const password = await req("/api/auth/change-password", {
    method: "POST",
    headers: { cookie, "X-CSRF-Token": csrfToken },
    body: { currentPassword: "Password123", newPassword: "a".repeat(201) },
  });
  assert.equal(password.status, 400);
});

// ═══════════════════════════════════════════════════════════════
//  2. Cloud saves — free registered users
// ═══════════════════════════════════════════════════════════════
test("Free user can POST to /api/saves (cloud saves are free)", async () => {
  const { cookie, csrfToken } = await makeSession("free_saver", "free_saver@test.com");
  const res = await req("/api/saves", {
    method: "POST",
    headers: { cookie, "X-CSRF-Token": csrfToken },
    body: { ticker: "AAPL", type: "price", label: "Test save", data: { note: "test" } },
  });
  assert.equal(res.status, 200, "free user should be able to save analysis");
  const body = await res.json();
  assert.ok(body.ok, "response should have ok:true");
  assert.ok(typeof body.id === "number", "response should return numeric id");
});

test("canonical visual system is served and included on primary product surfaces", async () => {
  const asset = await req("/beauty-system.css");
  assert.equal(asset.status, 200);
  assert.match(asset.headers.get("content-type"), /text\/css/);
  assert.match(await asset.text(), /Implied Lens — canonical visual layer/);
  for (const pagePath of ["/classic", "/about", "/login", "/signup", "/reset-password", "/stock/AAPL"]) {
    const page = await req(pagePath);
    assert.equal(page.status, 200);
    const markup = await page.text();
    /* The signed-out landing page links its own trimmed cut of the bundle
       (lib/landing-css.js); every other page links the bundle itself. */
    const bundleUrl = markup.match(/href="(\/bundles\/(?:site-[a-f0-9]+|landing-lite)\.css\?v=[\w.-]+)"/)?.[1];
    assert.ok(bundleUrl, `${pagePath} must serve the compiled visual system`);
    const bundle = await req(bundleUrl);
    assert.equal(bundle.status, 200);
    const styles = await bundle.text();
    assert.ok(styles.includes("@layer premium,heritage"));
    assert.ok(styles.includes("--rp-bg"));
    if (pagePath === "/stock/AAPL") {
      /* The acquisition pages used to hand-write their own bar, and this line
         asserted that separate copy stayed separate. It had drifted to nine
         tabs with retired names - including "LensScore", renamed in d82ef52 -
         a bare character where the search icon goes, and no account menu at
         all, on the ~103 pages Google sends new visitors to. They render the
         shared header now, from lib/site-header.js. */
      assert.match(markup, /<nav id="main-nav"/);
      assert.doesNotMatch(markup, /LensScore</, "the acquisition bar is back on the retired product name");
      assert.match(markup, /id="nav-acct-wrap"/, "the acquisition bar has no account menu");
      assert.match(markup, /id="nav-lensscore-link"/, "the acquisition bar is not the shared header");
    }
  }
});

test("GET /readyz reports launch capabilities without exposing configuration values", async () => {
  const res = await req("/readyz");
  const body = await res.json();
  assert.equal(res.status, body.ready ? 200 : 503);
  assert.equal(body.checks.database, true);
  assert.equal(body.checks.marketData, true);
  assert.equal(typeof body.checks.billing, "boolean");
  assert.equal(res.headers.get("cache-control"), "no-store");
  assert.doesNotMatch(JSON.stringify(body), /smoke-test-secret|test-key|test-admin-secret/);
});

test("homepage executable scripts are external and CSP blocks inline script blocks", async () => {
  const res = await req("/");
  const html = await res.text();
  const executableInline = [...html.matchAll(/<script(?![^>]*type=["']application\/ld\+json["'])[^>]*>([\s\S]*?)<\/script>/gi)]
    .filter(match => !/\bsrc=/.test(match[0]) && match[1].trim());
  assert.equal(executableInline.length, 0);
  // A signed-out visitor on "/" gets the tour (public/app/tour.*), on the site shell.
  assert.match(html, /src="\/app\/shell\.js/);
  assert.match(html, /src="\/app\/tour\.js/);

  const csp = res.headers.get("content-security-policy") || "";
  const scriptSource = csp.split(";").find(part => part.trim().startsWith("script-src ")) || "";
  assert.doesNotMatch(scriptSource, /'unsafe-inline'/);
  assert.match(csp, /script-src-attr 'unsafe-inline'/);
});

test("Valuation Lab saves retain their valuation type", async () => {
  const { cookie, csrfToken } = await makeSession("valuation_saver", "valuation_saver@test.com");
  const headers = { cookie, "X-CSRF-Token": csrfToken };
  const created = await req("/api/saves", {
    method: "POST",
    headers,
    body: { ticker: "AAPL", type: "valuation", label: "AAPL Valuation", data: { model: { ticker: "AAPL" } } },
  });
  assert.equal(created.status, 200);
  const list = await req("/api/saves", { headers: { cookie } });
  assert.equal(list.status, 200);
  const saves = await list.json();
  assert.equal(saves[0].type, "valuation");
});

test("LensScore scenarios retain their type in the shared research library", async () => {
  const { cookie, csrfToken } = await makeSession("lensscore_saver", "lensscore_saver@test.com");
  const headers = { cookie, "X-CSRF-Token": csrfToken };
  const created = await req("/api/saves", {
    method: "POST",
    headers,
    body: { ticker: "NVDA", type: "lensscore", label: "NVDA LensScore", data: { score: 8.7, entryPrice: 114 } },
  });
  assert.equal(created.status, 200);
  const list = await req("/api/saves", { headers: { cookie } });
  assert.equal(list.status, 200);
  const saves = await list.json();
  assert.equal(saves[0].type, "lensscore");
});

test("Saved analyses reject invalid tickers and malformed payloads", async () => {
  const { cookie, csrfToken } = await makeSession("save_validation", "save_validation@test.com");
  const headers = { cookie, "X-CSRF-Token": csrfToken };
  assert.equal((await req("/api/saves", { method: "POST", headers, body: { ticker: "?bad", type: "price", data: {} } })).status, 400);
  assert.equal((await req("/api/saves", { method: "POST", headers, body: { ticker: "AAPL", type: "price", data: [] } })).status, 400);
});

test("Guest (no session) cannot POST to /api/saves", async () => {
  const res = await req("/api/saves", {
    method: "POST",
    body: { ticker: "AAPL", type: "price", label: "Guest save", data: {} },
    // no cookie, no CSRF
  });
  // CSRF check fires first (403), or auth check (401) — either means blocked
  assert.ok([401, 403].includes(res.status), `expected 401 or 403, got ${res.status}`);
});

test("Free user can GET saved analyses", async () => {
  const { cookie } = await makeSession("free_reader", "free_reader@test.com");
  const res = await req("/api/saves", { headers: { cookie } });
  assert.equal(res.status, 200, "free user can read their saves");
  const body = await res.json();
  assert.ok(Array.isArray(body), "saves response should be an array");
});

test("Guest cannot read the synced investment workspace", async () => {
  const res = await req("/api/workspace/theses");
  assert.equal(res.status, 401);
});

test("Authenticated user can create, update, read, and delete a thesis", async () => {
  const { cookie, csrfToken } = await makeSession("workspace_thesis", "workspace_thesis@test.com");
  const headers = { cookie, "X-CSRF-Token": csrfToken };
  const created = await req("/api/workspace/theses/AMD", {
    method: "PUT", headers,
    body: { status: "watching", thesis: "Data-center share expands.", catalysts: ["MI-series adoption"], risks: ["Execution"], sell_conditions: ["Share loss"], target_price: 220, bear_price: 110, conviction: 4 },
  });
  assert.equal(created.status, 200);
  assert.equal((await created.json()).conviction, 4);

  const list = await req("/api/workspace/theses", { headers: { cookie } });
  const rows = await list.json();
  assert.equal(rows.length, 1);
  assert.deepEqual(rows[0].catalysts, ["MI-series adoption"]);

  const removed = await req("/api/workspace/theses/AMD", { method: "DELETE", headers });
  assert.equal(removed.status, 200);
});

test("Thesis review dates must be real calendar dates", async () => {
  const { cookie, csrfToken } = await makeSession("workspace_dates", "workspace_dates@test.com");
  const headers = { cookie, "X-CSRF-Token": csrfToken };
  for (const reviewDate of ["not-a-date", "2026-02-30"]) {
    const res = await req("/api/workspace/theses/AAPL", {
      method: "PUT",
      headers,
      body: { thesis: "Validate the date", review_date: reviewDate, conviction: 3 },
    });
    assert.equal(res.status, 400);
  }
});

test("Authenticated user can maintain portfolio positions and watchlist items", async () => {
  const { cookie, csrfToken } = await makeSession("workspace_assets", "workspace_assets@test.com");
  const headers = { cookie, "X-CSRF-Token": csrfToken };
  const position = await req("/api/workspace/positions/MSFT", { method: "PUT", headers, body: { shares: 2.5, cost_basis: 400, sector: "Technology", notes: "Core" } });
  assert.equal(position.status, 200);
  assert.equal((await position.json()).shares, 2.5);
  const watch = await req("/api/workspace/watchlist/NVDA", { method: "PUT", headers, body: { target_price: 190, note: "Wait for valuation" } });
  assert.equal(watch.status, 200);

  const summary = await req("/api/workspace/summary", { headers: { cookie } });
  const body = await summary.json();
  assert.equal(body.positions, 1);
  assert.equal(body.watchlist, 1);
  assert.equal(body.invested, 1000);

  assert.equal((await req("/api/workspace/positions/MSFT", { method: "DELETE", headers })).status, 200);
  assert.equal((await req("/api/workspace/watchlist/NVDA", { method: "DELETE", headers })).status, 200);
});

test("Workspace mutations require CSRF protection", async () => {
  const { cookie } = await makeSession("workspace_csrf", "workspace_csrf@test.com");
  const res = await req("/api/workspace/watchlist/AAPL", { method: "PUT", headers: { cookie }, body: { note: "No token" } });
  assert.equal(res.status, 403);
});

test("Portfolio guide is member-only, validated, saved, and totals 100 percent", async () => {
  assert.equal((await req("/api/workspace/portfolio-profile")).status, 401);
  const { cookie, csrfToken } = await makeSession("portfolio_guide", "portfolio_guide@test.com");
  const headers = { cookie, "X-CSRF-Token": csrfToken };
  const invalid = await req("/api/workspace/portfolio-profile", { method: "PUT", headers, body: { goal: "growth" } });
  assert.equal(invalid.status, 400);

  const saved = await req("/api/workspace/portfolio-profile", {
    method: "PUT",
    headers,
    body: {
      goal: "growth",
      horizon_years: 18,
      risk_tolerance: "aggressive",
      liquidity_need: "low",
      experience: "experienced",
      income_stability: "very_stable",
      preference: "active",
    },
  });
  assert.equal(saved.status, 200);
  const profile = await saved.json();
  assert.equal(profile.model.archetype, "Growth");
  assert.equal(profile.model.educationalOnly, true);
  assert.equal(profile.model.allocations.reduce((sum, row) => sum + row.percent, 0), 100);
  assert.ok(profile.model.allocations.some(row => row.asset === "Research sleeve"));

  const fetched = await req("/api/workspace/portfolio-profile", { headers: { cookie } });
  assert.equal(fetched.status, 200);
  assert.equal((await fetched.json()).goal, "growth");
  const summary = await req("/api/workspace/summary", { headers: { cookie } });
  assert.equal((await summary.json()).activation.portfolioProfile, true);
});

test("Review digest requires a scheduled review and is concurrency-safe per day", async () => {
  const { cookie, csrfToken } = await makeSession("review_digest", "review_digest@test.com");
  const headers = { cookie, "X-CSRF-Token": csrfToken };
  const empty = await req("/api/workspace/review-reminder", { method: "POST", headers, body: {} });
  assert.equal(empty.status, 400);

  const today = new Date().toISOString().slice(0, 10);
  assert.equal((await req("/api/workspace/theses/AAPL", {
    method: "PUT",
    headers,
    body: { thesis: "Review the evidence", review_date: today, conviction: 3 },
  })).status, 200);
  const attempts = await Promise.all([
    req("/api/workspace/review-reminder", { method: "POST", headers, body: {} }),
    req("/api/workspace/review-reminder", { method: "POST", headers, body: {} }),
  ]);
  assert.ok(attempts.every(response => response.status === 200));
  const results = await Promise.all(attempts.map(response => response.json()));
  assert.deepEqual(results.map(result => result.alreadySent).sort(), [false, true]);
  const duplicate = await req("/api/workspace/review-reminder", { method: "POST", headers, body: {} });
  assert.equal(duplicate.status, 200);
  assert.equal((await duplicate.json()).alreadySent, true);
});

test("Resend responses are only successful when a delivery id is returned", () => {
  const { interpretResendResponse } = require("../lib/email");
  assert.equal(interpretResendResponse({ data: null, error: { message: "Rejected" } }).sent, false);
  assert.equal(interpretResendResponse({ data: null, error: null }).sent, false);
  assert.deepEqual(interpretResendResponse({ data: { id: "email_1" }, error: null }), {
    sent: true,
    simulated: false,
    id: "email_1",
  });
});

test("Provider health endpoint exposes an observation snapshot", async () => {
  const res = await req("/api/providers/health");
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.ok(Array.isArray(body.providers));
  assert.ok(["observing", "operational", "stale", "degraded"].includes(body.status));
  assert.equal(typeof body.stale, "boolean");
  assert.equal(typeof body.message, "string");
});

test("Provider health marks old successful observations as stale", () => {
  const { recordProvider, snapshot } = require("../lib/provider-health");
  const realNow = Date.now;
  recordProvider("Stale provider test", true, 12);
  try {
    Date.now = () => realNow() + 16 * 60 * 1000;
    const body = snapshot();
    assert.equal(body.status, "stale");
    assert.equal(body.stale, true);
  } finally {
    Date.now = realNow;
  }
});

test("Honest feedback analytics events are accepted", async () => {
  const res = await req("/api/track", { method: "POST", body: { event: "feedback_rated", properties: { rating: 1 } } });
  assert.equal(res.status, 200);
  assert.equal((await res.json()).ok, true);
});

test("Growth funnel events are accepted and unknown client events are rejected", async () => {
  for (const event of [
    "landing_page_view", "landing_cta_clicked", "guest_signup_prompt_viewed",
    "guest_signup_started", "signup_page_viewed", "analysis_resumed_after_auth",
    "checkout_requires_login", "signup_started_from_upgrade",
    "checkout_resumed_after_auth", "checkout_blocked_unverified",
    "activation_checklist_viewed", "thesis_saved", "watchlist_saved", "position_saved",
    "portfolio_questionnaire_started", "portfolio_profile_saved", "portfolio_guide_viewed",
    "review_reminder_requested", "billing_portal_opened", "checkout_cancelled",
  ]) {
    const res = await req("/api/track", { method: "POST", body: { event, properties: { ticker: "AAPL" } } });
    assert.equal(res.status, 200, `${event} should be accepted`);
  }
  const unknown = await req("/api/track", { method: "POST", body: { event: "made_up_growth_event" } });
  assert.equal(unknown.status, 400);
});

test("Anonymous funnel analytics use a stable hashed guest actor", async () => {
  const cookieRes = await req("/api/csrf");
  const setCookie = cookieRes.headers.get("set-cookie") || "";
  const gid = (setCookie.match(/il_gid=([^;]+)/) || [])[1];
  assert.ok(gid);
  const cookie = `il_gid=${gid}`;

  for (const event of ["landing_page_view", "landing_cta_clicked"]) {
    const res = await req("/api/track", {
      method: "POST",
      headers: { cookie },
      body: { event, properties: { ticker: "SMOKE" } },
    });
    assert.equal(res.status, 200);
  }

  const { db } = require("../lib/db");
  const tracked = await db.execute({
    sql: "SELECT properties FROM analytics_events WHERE event IN ('landing_page_view','landing_cta_clicked') AND json_extract(properties, '$.ticker') = 'SMOKE' ORDER BY id",
    args: [],
  });
  const actors = tracked.rows.map(row => JSON.parse(row.properties).guest_actor);
  assert.equal(actors.length, 2);
  assert.equal(actors[0], actors[1]);
  assert.equal(actors[0].length, 24);
  assert.notEqual(actors[0], gid);

  const admin = await req("/api/admin/analytics", { headers: { "X-Admin-Secret": process.env.ADMIN_SECRET } });
  assert.equal(admin.status, 200);
  const body = await admin.json();
  assert.ok(Array.isArray(body.uniqueFunnel));
  assert.ok(Array.isArray(body.acquisitionByTicker));
  assert.ok(Array.isArray(body.activation));
  assert.ok(body.retention && typeof body.retention === "object");
  const smoke = body.acquisitionByTicker.find(row => row.ticker === "SMOKE");
  assert.equal(Number(smoke.unique_views), 1);
  assert.equal(Number(smoke.unique_ctas), 1);
});

// ═══════════════════════════════════════════════════════════════
//  3. Pro gate — free users get 403 on Pro endpoints
// ═══════════════════════════════════════════════════════════════
test("Free account is not Pro-gated on /api/financials/:ticker", async () => {
  const { cookie } = await makeSession("pro_gate_user", "progate@test.com");
  const res = await req("/api/financials/AAPL", { headers: { cookie } });
  assert.notEqual(res.status, 403, "free accounts get reported financials");
  assert.notEqual(res.status, 401);
});

test("Free user gets 403 on Pro-gated valuation inputs", async () => {
  const { cookie } = await makeSession("pro_gate_user2", "progate2@test.com");
  const res = await req("/api/metrics/AAPL", { headers: { cookie } });
  assert.equal(res.status, 403);
  assert.ok((await res.json()).requiresPro);
});

test("Earnings-call research is Pro-gated", async () => {
  const { cookie } = await makeSession("calls_gate_user", "calls_gate@test.com");
  const res = await req("/api/calls/AAPL", { headers: { cookie } });
  assert.equal(res.status, 403);
  assert.equal((await res.json()).requiresPro, true);
});

test("Pro earnings-call research degrades gracefully when transcripts are unavailable", async () => {
  const email = "calls_pro@test.com";
  const { cookie, csrfToken } = await makeSession("calls_pro_user", email);
  const granted = await req("/api/admin/grant-pro", {
    method: "POST",
    headers: { cookie, "X-CSRF-Token": csrfToken, "X-Admin-Secret": process.env.ADMIN_SECRET },
    body: { email },
  });
  assert.equal(granted.status, 200);
  const res = await req("/api/calls/AAPL", { headers: { cookie } });
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.deepEqual(body.transcripts, []);
  assert.match(body.links.sec, /sec\.gov/);
});

test("Pro users do not receive free analysis quota state", async () => {
  const email = "limit_pro@test.com";
  const { cookie, csrfToken } = await makeSession("limit_pro_user", email);
  assert.equal((await req("/api/admin/grant-pro", {
    method: "POST",
    headers: { cookie, "X-CSRF-Token": csrfToken, "X-Admin-Secret": process.env.ADMIN_SECRET },
    body: { email },
  })).status, 200);
  const res = await req("/api/me/limit", { headers: { cookie } });
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.plan, "pro");
  assert.equal(body.limit, null);
  assert.equal(body.remaining, null);
});

test("Pro data routes reject malformed tickers before contacting providers", async () => {
  const email = "pro_ticker_validation@test.com";
  const { cookie, csrfToken } = await makeSession("pro_ticker_validation", email);
  assert.equal((await req("/api/admin/grant-pro", {
    method: "POST",
    headers: { cookie, "X-CSRF-Token": csrfToken, "X-Admin-Secret": process.env.ADMIN_SECRET },
    body: { email },
  })).status, 200);
  externalFetches.length = 0;
  const res = await req("/api/analyst/%3Ftoken%3Devil", { headers: { cookie } });
  assert.equal(res.status, 400);
  assert.equal(externalFetches.length, 0);
});

test("Guest gets 401 on /api/financials/:ticker", async () => {
  const res = await req("/api/financials/AAPL");
  assert.equal(res.status, 401, "guest should get 401 on Pro-gated route");
  const body = await res.json();
  assert.ok(body.requiresLogin, "response should indicate login required");
});

test("Free user gets 403 on /api/sec/:ticker", async () => {
  const { cookie } = await makeSession("sec_gate_user", "secgate@test.com");
  const res = await req("/api/sec/AAPL", { headers: { cookie } });
  assert.equal(res.status, 403, "free user should get 403 on SEC endpoint");
});

// ═══════════════════════════════════════════════════════════════
//  4. Admin endpoint hardening
// ═══════════════════════════════════════════════════════════════
test("Admin route rejects request with no secret", async () => {
  // Must have CSRF too — get a session first
  const { cookie, csrfToken } = await makeSession("admin_test1", "admintest1@test.com");
  const res = await req("/api/admin/grant-pro", {
    method: "POST",
    headers: { cookie, "X-CSRF-Token": csrfToken },
    body: { email: "admintest1@test.com" },
  });
  assert.equal(res.status, 403, "should reject missing admin secret");
});

test("Admin route rejects request with wrong secret", async () => {
  const { cookie, csrfToken } = await makeSession("admin_test2", "admintest2@test.com");
  const res = await req("/api/admin/grant-pro", {
    method: "POST",
    headers: { cookie, "X-CSRF-Token": csrfToken, "X-Admin-Secret": "wrong-secret" },
    body: { email: "admintest2@test.com" },
  });
  assert.equal(res.status, 403, "should reject wrong admin secret");
});

test("Admin route rejects secret passed in body (header-only policy)", async () => {
  const { cookie, csrfToken } = await makeSession("admin_test3", "admintest3@test.com");
  const res = await req("/api/admin/grant-pro", {
    method: "POST",
    headers: { cookie, "X-CSRF-Token": csrfToken },
    // secret in body, not header
    body: { email: "admintest3@test.com", secret: "test-admin-secret-abc123" },
  });
  assert.equal(res.status, 403, "should reject admin secret passed in request body");
});

test("Admin route grants Pro with correct header secret", async () => {
  const { cookie, csrfToken } = await makeSession("admin_test4", "admintest4@test.com");
  const res = await req("/api/admin/grant-pro", {
    method: "POST",
    headers: {
      cookie, "X-CSRF-Token": csrfToken,
      "X-Admin-Secret": "test-admin-secret-abc123",
    },
    body: { email: "admintest4@test.com" },
  });
  assert.equal(res.status, 200, "should accept valid admin secret in header");
  const body = await res.json();
  assert.ok(body.ok, "response should have ok:true");
  assert.equal(body.action, "granted");
});

// ═══════════════════════════════════════════════════════════════
//  5. Guest quota enforcement
// ═══════════════════════════════════════════════════════════════
test("GET /api/csrf returns a token for any session", async () => {
  const res = await req("/api/csrf");
  assert.equal(res.status, 200, "/api/csrf should always return 200");
  const body = await res.json();
  assert.ok(typeof body.token === "string" && body.token.length === 64,
    "CSRF token should be a 64-char hex string");
});

test("Preview quota bypass works for AAPL with preview=1", async () => {
  // /api/quote/:ticker is not Pro-gated, but uses checkAnalysisLimit
  // with preview=1 it should not consume quota
  const res = await req("/api/quote/AAPL?range=1d&preview=1");
  // Will fail with upstream error (no real Finnhub key) but not with 429
  assert.notEqual(res.status, 429, "preview=1 should not trigger quota 429");
});

test("Market routes reject malformed tickers before contacting providers", async () => {
  externalFetches.length = 0;
  const res = await req("/api/news/%3Ftoken%3Devil");
  assert.equal(res.status, 400);
  assert.equal(externalFetches.length, 0);
});

test("Quote requests default unsupported ranges and intervals to allowlisted values", async () => {
  const { cookie } = await makeSession("quote_allowlist", "quote_allowlist@test.com");
  externalFetches.length = 0;
  const res = await req("/api/quote/RANGE?range=forever&interval=evil", { headers: { cookie } });
  assert.notEqual(res.status, 429);
  const yahooRequest = externalFetches.find(url => url.includes("/v8/finance/chart/RANGE"));
  assert.ok(yahooRequest);
  assert.match(yahooRequest, /interval=1d&range=1y/);
});

// ═══════════════════════════════════════════════════════════════
//  6. Quota dedup — one ticker = one credit per day
// ═══════════════════════════════════════════════════════════════
test("Quota dedup: repeated calls for same ticker don't multiply credits", async () => {
  const { cookie } = await makeSession("dedup_user1", "dedup1@test.com");

  // Clear the dedup cache so we start fresh (exported for tests)
  const { _dedupCache } = require("../lib/plan");
  _dedupCache.clear();

  // Call /api/quote/TSLA twice for the same user
  const r1 = await req("/api/quote/TSLA?range=1y", { headers: { cookie } });
  const r2 = await req("/api/quote/TSLA?range=1y", { headers: { cookie } });

  // Neither should be blocked (below limit)
  assert.notEqual(r1.status, 429, "First TSLA call should not be rate-limited");
  assert.notEqual(r2.status, 429, "Second TSLA call (same ticker) should not be rate-limited");

  // Used header after first call should be 1
  const used1 = Number(r1.headers.get("X-Analyses-Used"));
  assert.equal(used1, 1, "First call should report 1 analysis used");

  // Used header after second call (deduped) should still be 1
  const used2 = Number(r2.headers.get("X-Analyses-Used"));
  assert.equal(used2, 1, "Second call for same ticker should still report 1 (deduped)");
});

test("Quota dedup: different tickers each cost one credit", async () => {
  const { cookie } = await makeSession("dedup_user2", "dedup2@test.com");
  const { _dedupCache } = require("../lib/plan");
  _dedupCache.clear();

  const r1 = await req("/api/quote/AAPL?range=1y", { headers: { cookie } });
  const r2 = await req("/api/quote/MSFT?range=1y", { headers: { cookie } });
  const r3 = await req("/api/quote/NVDA?range=1y", { headers: { cookie } });

  assert.equal(Number(r1.headers.get("X-Analyses-Used")), 1, "1st ticker → 1 used");
  assert.equal(Number(r2.headers.get("X-Analyses-Used")), 2, "2nd ticker → 2 used");
  assert.equal(Number(r3.headers.get("X-Analyses-Used")), 3, "3rd ticker → 3 used");
});

test("Free user is locked out after exactly 10 distinct tickers", async () => {
  const { cookie } = await makeSession("quota_exact", "quotaexact@test.com");
  const { _dedupCache } = require("../lib/plan");
  _dedupCache.clear();

  const tickers = ["A", "B", "C", "D", "E", "G", "H", "I", "J", "K", "F"];
  const statuses = [];
  for (const t of tickers) {
    const r = await req(`/api/quote/${t}?range=1y`, { headers: { cookie } });
    statuses.push(r.status);
  }
  // First 10 should not be 429; 11th should be 429
  assert.ok(statuses.slice(0, 10).every(s => s !== 429), "First 10 analyses should not be blocked");
  assert.equal(statuses[10], 429, "11th distinct ticker should return 429");
});

test("Free user can reopen an already-counted ticker after reaching the limit", async () => {
  const { cookie } = await makeSession("quota_reopen", "quotareopen@test.com");
  for (const ticker of ["AA", "BB", "CC", "DD", "EE"]) {
    const res = await req(`/api/quote/${ticker}?range=1y`, { headers: { cookie } });
    assert.notEqual(res.status, 429);
  }
  const reopened = await req("/api/quote/AA?range=1y", { headers: { cookie } });
  assert.notEqual(reopened.status, 429, "Previously counted ticker should remain accessible");
  assert.equal(Number(reopened.headers.get("X-Analyses-Used")), 5);
});

test("Guest gid cookie is set on first request", async () => {
  const res = await req("/api/csrf");
  const setCookie = res.headers.get("set-cookie") || "";
  assert.ok(setCookie.includes("il_gid="), "Response should set il_gid cookie");
  assert.ok(setCookie.includes("HttpOnly"), "il_gid should be HttpOnly");
  assert.ok(setCookie.includes("Max-Age="), "il_gid should have Max-Age");
});

test("Guest gid cookie is reused on subsequent requests", async () => {
  // First request — get the gid
  const r1 = await req("/api/csrf");
  const cookie1 = r1.headers.get("set-cookie") || "";
  const gidMatch = cookie1.match(/il_gid=([^;]+)/);
  assert.ok(gidMatch, "Should receive il_gid on first request");
  const gid = gidMatch[1];

  // Second request sending the gid back — should NOT set a new one
  const r2 = await req("/api/csrf", { headers: { cookie: `il_gid=${gid}` } });
  const cookie2 = r2.headers.get("set-cookie") || "";
  // If gid is valid, server should not issue a new il_gid
  assert.ok(!cookie2.includes("il_gid="), "Valid il_gid should not be re-issued");
});

// ═══════════════════════════════════════════════════════════════
//  7. Email verification
// ═══════════════════════════════════════════════════════════════
test("New signup has email_verified=0 in response", async () => {
  const res = await req("/api/auth/signup", {
    method: "POST",
    body: { username: "verif_new1", email: "verifnew1@test.com", password: "Password123" },
  });
  assert.equal(res.status, 201, "Signup should succeed");
  const body = await res.json();
  assert.equal(Number(body.user.email_verified), 0, "New user should have email_verified=0");
});

test("Signup completion records sanitized acquisition attribution", async () => {
  const res = await req("/api/auth/signup", {
    method: "POST",
    body: {
      username: "attributed_signup",
      email: "attributed@test.com",
      password: "Password123",
      analytics: {
        source: "guest_limit_counter",
        ticker: "NVDA",
        entry_path: "/signup",
        return_path: "/",
        ignored_secret: "do-not-store",
      },
    },
  });
  assert.equal(res.status, 201);
  const { db } = require("../lib/db");
  const tracked = await db.execute({
    sql: "SELECT properties FROM analytics_events WHERE event = 'signup_completed' AND user_id = (SELECT id FROM users WHERE email = ?) ORDER BY id DESC LIMIT 1",
    args: ["attributed@test.com"],
  });
  const props = JSON.parse(tracked.rows[0].properties);
  assert.equal(props.source, "guest_limit_counter");
  assert.equal(props.ticker, "NVDA");
  assert.ok(!("ignored_secret" in props));
  assert.ok(!("username" in props));
});

test("/api/auth/me returns email_verified field", async () => {
  const { cookie } = await makeSession("verif_me1", "verifme1@test.com");
  const res = await req("/api/auth/me", { headers: { cookie } });
  const body = await res.json();
  assert.ok("email_verified" in body.user, "/auth/me should include email_verified");
});

test("Checkout does not wait for email verification (the card is the check)", async () => {
  const { cookie, csrfToken } = await makeSession("verif_block1", "verifblock1@test.com");
  const res = await req("/api/stripe/create-checkout", {
    method: "POST",
    headers: { cookie, "X-CSRF-Token": csrfToken },
    body: { annual: false },
  });
  // Stripe is not configured in tests, so it stops there (503), not at verification.
  assert.notEqual(res.status, 403, "an unverified email must not block the trial");
  const body = await res.json();
  assert.ok(!body.requiresEmailVerification);
});

test("sign-up needs only an email and a password", async () => {
  const res = await req("/api/auth/signup", { method: "POST", body: { email: "Jane.Doe+promo@example.com", password: "correct-horse-9" } });
  assert.equal(res.status, 201);
  const body = await res.json();
  assert.match(body.user.username, /^jane\.doe\d*$/);
  const again = await req("/api/auth/signup", { method: "POST", body: { email: "jane.doe@example.org", password: "correct-horse-9" } });
  assert.equal(again.status, 201, "a taken name gets a number, not an error");
  const b2 = await again.json();
  assert.match(b2.user.username, /^jane\.doe\d{4}$/);
});

test("Checkout rejects requests without a CSRF token", async () => {
  const { cookie } = await makeSession("checkout_csrf1", "checkoutcsrf1@test.com");
  const res = await req("/api/stripe/create-checkout", {
    method: "POST",
    headers: { cookie },
    body: { annual: false },
  });
  assert.equal(res.status, 403);
});

test("Billing portal creation is POST-only and CSRF-protected", async () => {
  const { cookie } = await makeSession("portal_csrf1", "portalcsrf1@test.com");
  assert.equal((await req("/api/stripe/portal", { headers: { cookie } })).status, 404);
  assert.equal((await req("/api/stripe/portal", { method: "POST", headers: { cookie } })).status, 403);
});

test("Verification token flow: valid token marks user verified", async () => {
  const { cookie } = await makeSession("verif_flow1", "verifflow1@test.com");
  const { db } = require("../lib/db");

  // Get the user id
  const ur = await db.execute({ sql: "SELECT id FROM users WHERE email=?", args: ["verifflow1@test.com"] });
  const userId = Number(ur.rows[0].id);

  // Manually create a valid token (simulates the email link)
  const token  = "aaaa" + "0".repeat(60);
  const expiry = Date.now() + 60 * 60 * 1000;
  await db.execute({
    sql:  "INSERT INTO email_verif_tokens (token, user_id, expires_at) VALUES (?, ?, ?)",
    args: [token, userId, expiry],
  });

  // Hit the verify route
  const res = await req(`/api/verify-email?token=${token}`);
  assert.ok([200, 301, 302].includes(res.status), "Verify route should redirect");

  // Check user is now verified
  const ur2 = await db.execute({ sql: "SELECT email_verified FROM users WHERE id=?", args: [userId] });
  assert.equal(Number(ur2.rows[0].email_verified), 1, "User should be marked verified after token use");
});

test("Expired verification token is rejected", async () => {
  const { cookie } = await makeSession("verif_exp1", "verifexp1@test.com");
  const { db } = require("../lib/db");

  const ur = await db.execute({ sql: "SELECT id FROM users WHERE email=?", args: ["verifexp1@test.com"] });
  const userId = Number(ur.rows[0].id);

  const token  = "bbbb" + "0".repeat(60);
  const expiry = Date.now() - 1000; // already expired
  await db.execute({
    sql:  "INSERT INTO email_verif_tokens (token, user_id, expires_at) VALUES (?, ?, ?)",
    args: [token, userId, expiry],
  });

  const res = await req(`/api/verify-email?token=${token}`);
  // Should redirect to /?verif=expired
  const location = res.headers.get("location") || "";
  assert.ok(location.includes("expired"), "Expired token should redirect to ?verif=expired");
});

test("Resend verification is rate limited", async () => {
  const { cookie, csrfToken } = await makeSession("verif_rl1", "verifrl1@test.com");
  let lastStatus;
  // 3 allowed, 4th should be rate-limited
  for (let i = 0; i < 4; i++) {
    const r = await req("/api/auth/resend-verification", {
      method: "POST",
      headers: { cookie, "X-CSRF-Token": csrfToken },
    });
    lastStatus = r.status;
  }
  assert.equal(lastStatus, 429, "4th resend request should be rate-limited");
});

// ── Ticker / company search ───────────────────────────────────
// The endpoint has to answer without any vendor reachable: the smoke harness
// fails every external fetch, which is exactly the production case where
// Finnhub is down. A search that only works when a third party is up is not
// the search this site needs.
test("GET /api/search resolves a company name to a symbol with no vendor", async () => {
  const res = await req("/api/search?q=apple");
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.results[0].symbol, "AAPL");
  assert.equal(body.results[0].name, "Apple Inc.");
  assert.equal(body.source, "index");
});

test("GET /api/search is case-insensitive and trims what a person typed", async () => {
  const lower = await (await req("/api/search?q=%20ford%20")).json();
  assert.equal(lower.results[0].symbol, "F");
  assert.equal(lower.query, "FORD");
});

test("GET /api/search answers an empty query with an empty list, not a 500", async () => {
  const res = await req("/api/search?q=");
  assert.equal(res.status, 200);
  assert.deepEqual((await res.json()).results, []);
});

test("GET /api/search needs no session", async () => {
  const res = await req("/api/search?q=nvda");
  assert.equal(res.status, 200);
  assert.equal((await res.json()).results[0].symbol, "NVDA");
});

// ── Company logos ─────────────────────────────────────────────
// Every external fetch fails in this harness, which is the provider-outage
// case. The dashboard must get a clean 404 it can fall back from, not a 500,
// and not a redirect that would point the browser at a third party.
test("GET /api/logo/:ticker 404s cleanly when the provider is unreachable", async () => {
  const res = await req("/api/logo/AAPL", { redirect: "manual" });
  assert.equal(res.status, 404);
});

test("GET /api/logo rejects a ticker that is not one", async () => {
  const res = await req("/api/logo/..%2F..%2Fetc");
  assert.equal(res.status, 400);
});

// ── Saved cases ───────────────────────────────────────────────
// The Lab used to keep one shelf per ticker in localStorage, so a bull case
// and a bear case for the same company could not coexist: building the second
// destroyed the first, and reopening the first destroyed the second. Cases
// live on the server now. These hold the shape that makes that possible.
test("two cases for the same company coexist, each with its own numbers", async () => {
  const s = await makeSession("savedcases_one", "savedcases_one@test.com");
  const save = (label, growth) => req("/api/saves", {
    method: "POST",
    headers: { cookie: s.cookie, "X-CSRF-Token": s.csrfToken },
    body: { ticker: "AAPL", type: "projection", label, data: { model: { ticker: "AAPL", growth } } },
  });

  const bull = await (await save("Bull case", 18)).json();
  const bear = await (await save("Bear case", 4)).json();
  assert.ok(bull.ok && bear.ok, "a save was rejected");
  assert.notEqual(bull.id, bear.id, "the second case overwrote the first");

  const rows = await (await req("/api/saves", { headers: { cookie: s.cookie } })).json();
  const mine = rows.filter(r => r.ticker === "AAPL" && r.type === "projection");
  assert.equal(mine.length, 2, `${mine.length} cases came back, not 2`);
  assert.deepEqual(
    mine.map(r => [r.label, r.data.model.growth]).sort(),
    [["Bear case", 4], ["Bull case", 18]],
    "the two cases do not have their own assumptions"
  );
});

test("updating one saved case leaves the other alone", async () => {
  const s = await makeSession("savedcases_two", "savedcases_two@test.com");
  const save = (label, growth) => req("/api/saves", {
    method: "POST",
    headers: { cookie: s.cookie, "X-CSRF-Token": s.csrfToken },
    body: { ticker: "NVDA", type: "projection", label, data: { model: { ticker: "NVDA", growth } } },
  });
  const bull = await (await save("Bull", 30)).json();
  await save("Bear", 6);

  const put = await req("/api/saves/" + bull.id, {
    method: "PUT",
    headers: { cookie: s.cookie, "X-CSRF-Token": s.csrfToken },
    body: { ticker: "NVDA", type: "projection", label: "Bull", data: { model: { ticker: "NVDA", growth: 25 } } },
  });
  assert.equal(put.status, 200);

  const rows = await (await req("/api/saves", { headers: { cookie: s.cookie } })).json();
  const mine = rows.filter(r => r.ticker === "NVDA");
  assert.equal(mine.length, 2, "the update created or destroyed a row");
  assert.equal(mine.find(r => r.label === "Bull").data.model.growth, 25, "the edit did not stick");
  assert.equal(mine.find(r => r.label === "Bear").data.model.growth, 6, "editing one case changed the other");
});

// ── Rebuilt stock page ────────────────────────────────────────
test("the rebuilt stock page is served with 200 at /research and /research/:ticker[/tab]", async () => {
  for (const p of ["/research", "/research/NVDA", "/research/NVDA/financials", "/research/BRK.B/ownership"]) {
    const res = await req(p);
    assert.equal(res.status, 200, p);
    const html = await res.text();
    assert.match(html, /src="\/app\/stock\.js\?v=/, p);
    assert.match(html, /href="\/app\/lens\.css\?v=/, p);
    // The new pages are set in Inter; the legacy Plus Jakarta preloads are not injected.
    assert.doesNotMatch(html, /plus-jakarta/i, p);
  }
});

test("stock page URLs are normalised and unknown tabs fall back to the overview", async () => {
  let res = await req("/research/nvda");
  assert.equal(res.status, 301);
  assert.equal(res.headers.get("location"), "/research/NVDA");
  res = await req("/research/NVDA/overview");
  assert.equal(res.headers.get("location"), "/research/NVDA");
  res = await req("/research/NVDA/nonsense");
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("location"), "/research/NVDA");
  // Not a ticker: a real not-found page that says so, not a silent redirect (F17).
  res = await req("/research/%3Cscript%3E");
  assert.equal(res.status, 404);
  const body = await res.text();
  assert.match(body, /<title>Page not found · ImpliedLens<\/title>/);
  assert.doesNotMatch(body, /<script>/i);
});

test("unknown addresses get the not-found page with a 404, not the homepage", async () => {
  const res = await req("/definitely-not-a-page");
  assert.equal(res.status, 404);
  const body = await res.text();
  assert.match(body, /We can&rsquo;t find that page/);
  assert.doesNotMatch(body, /il-landing/);
});

test("old app links to a stock open the rebuilt page on the matching tab", async () => {
  const cases = [
    ["/?view=tool&section=analyze&symbol=nvda", "/research/NVDA"],
    ["/?view=tool&section=financials&symbol=AAPL", "/research/AAPL/financials"],
    ["/?view=tool&section=calls&symbol=AAPL", "/research/AAPL/earnings"],
    ["/?view=tool&section=institutional&symbol=AAPL", "/research/AAPL/ownership"],
    ["/?view=tool&section=analyze", "/research"],
    ["/?view=tool&section=screener", "/screener"],
    ["/?view=tool&section=workspace&workspace_tab=watchlist", "/watchlist"],
    ["/?view=tool&section=projection&symbol=AAPL", "/research/AAPL/projection"],
    ["/?view=tool&section=projection", "/projection"],
    // The rest of the retired app: every section has a page now.
    ["/?view=tool&section=dcf&symbol=AAPL", "/research/AAPL/projection#pj-dcf"],
    ["/?view=tool&section=workspace", "/saved#theses"],
    ["/?view=tool&section=reports", "/saved"],
    ["/?view=tool&section=education", "/learn"],
    ["/?view=tool&section=wealth", "/compound-calculator"],
    ["/?view=tool", "/"],
    ["/?view=home&market=1", "/"],
    ["/?pricing=1", "/pricing"],
    ["/?symbol=tsla", "/research/TSLA"],
  ];
  for (const [from, to] of cases) {
    const res = await req(from);
    assert.equal(res.status, 301, from);
    assert.equal(res.headers.get("location"), to, from);
  }
  // Arrival-only query keys keep the landing page.
  assert.equal((await req("/?utm_source=x&upgraded=1")).status, 200);
});

test("the Projection Lab is a page of its own, and the old Valuation tab address forwards to it", async () => {
  const lab = await req("/projection");
  assert.equal(lab.status, 200);
  const one = await req("/projection/amd");
  assert.equal(one.status, 301);
  assert.equal(one.headers.get("location"), "/research/AMD/projection");
  const old = await req("/research/AMD/valuation?save=4");
  assert.equal(old.status, 301);
  assert.equal(old.headers.get("location"), "/research/AMD/projection?save=4");
  const tab = await req("/research/AMD/projection");
  assert.equal(tab.status, 200);
});

test("signed-in members get their dashboard on /, whatever the query", async () => {
  const { cookie } = await makeSession("dash_member", "dash_member@test.com");
  const home = await req("/", { headers: { cookie } });
  assert.equal(home.status, 200);
  assert.match(await home.text(), /src="\/app\/home\.js\?v=/);
  const arrived = await req("/?upgraded=1", { headers: { cookie } });
  assert.match(await arrived.text(), /src="\/app\/home\.js\?v=/);
  // Visitors keep the landing page.
  const guest = await (await req("/")).text();
  assert.doesNotMatch(guest, /\/app\/home\.js/);
});

test("Compare is its own page and old compare links open it", async () => {
  const res = await req("/compare?t=NVDA,AMD");
  assert.equal(res.status, 200);
  assert.match(await res.text(), /src="\/app\/compare\.js\?v=/);
  const old = await req("/?view=tool&section=compare&symbol=nvda");
  assert.equal(old.status, 301);
  assert.equal(old.headers.get("location"), "/compare?t=NVDA");
});

test("the watchlist price snapshot answers without counting lookups", async () => {
  const res = await req("/api/market/snapshot?tickers=AAPL,msft,bad%20ticker");
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.deepEqual(body.quotes.map(q => q.symbol), ["AAPL", "MSFT"]);
  assert.equal((await req("/api/market/snapshot")).status, 400);
});

test("the weekly email can be switched off from the email and back on from the Watchlist page", async () => {
  const { cookie, csrfToken } = await makeSession("weekly_member", "weekly_member@test.com");
  const me = await (await req("/api/auth/me", { headers: { cookie } })).json();
  const id = me.user.id;
  const W = require("../lib/weekly-digest");
  assert.equal((await req(`/unsubscribe/weekly?u=${id}&t=wrong`)).status, 400);
  assert.deepEqual(await (await req("/api/workspace/digest", { headers: { cookie } })).json(), { on: true });
  const off = await req(`/unsubscribe/weekly?u=${id}&t=${W.unsubscribeToken(id)}`);
  assert.equal(off.status, 200);
  assert.match(await off.text(), /unsubscribed/);
  assert.deepEqual(await (await req("/api/workspace/digest", { headers: { cookie } })).json(), { on: false });
  const on = await req("/api/workspace/digest", { method: "PUT", headers: { cookie, "X-CSRF-Token": csrfToken }, body: { on: true } });
  assert.deepEqual(await on.json(), { on: true });
});

test("the rebuilt Screener and Watchlist pages are served", async () => {
  for (const [p, js] of [["/screener", "screener"], ["/watchlist", "watchlist"]]) {
    const res = await req(p);
    assert.equal(res.status, 200, p);
    assert.match(await res.text(), new RegExp(`src="/app/${js}\\.js\\?v=`), p);
  }
});

test("a shared /research/TICKER link names the stock without running any script (F06)", async () => {
  for (const t of ["NVDA", "AAPL"]) {
    const res = await req(`/research/${t}`);
    assert.equal(res.status, 200);
    const html = await res.text();
    assert.match(html, new RegExp(`<title>${t}[^<]*ImpliedLens</title>`));
    // One indexed URL per company: the app names the written page as canonical.
    assert.match(html, new RegExp(`<link rel="canonical" href="[^"]*/stock/${t}">`));
    assert.match(html, new RegExp(`<meta property="og:title" content="${t}`));
    assert.match(html, /<meta name="twitter:card" content="summary_large_image">/);
  }
  const other = await (await req("/research/ZM")).text();
  assert.match(other, /<meta name="robots" content="noindex,follow">/, "unpublished tickers' app pages stay out of the index");
  assert.match(other, /<link rel="canonical" href="[^"]*\/research\/ZM">/);
});

test("logos stay off, and say so, until a Logo.dev key is set", async () => {
  const saved = process.env.LOGO_DEV_TOKEN;
  delete process.env.LOGO_DEV_TOKEN;
  let res = await req("/api/logo-status");
  assert.equal(res.status, 200);
  assert.equal((await res.json()).enabled, false);
  res = await req("/api/logo/NVDA");
  assert.equal(res.status, 404);
  assert.match(res.headers.get("cache-control") || "", /max-age=86400/);
  process.env.LOGO_DEV_TOKEN = "pk_test_example_key";
  res = await req("/api/logo-status");
  assert.deepEqual(await res.json(), { enabled: true, source: "logo.dev" });
  process.env.LOGO_DEV_TOKEN = "not-a-publishable-key";
  assert.equal((await (await req("/api/logo-status")).json()).enabled, false);
  if (saved === undefined) delete process.env.LOGO_DEV_TOKEN; else process.env.LOGO_DEV_TOKEN = saved;
});

test("/saved is its own page with the Saved tab marked", async () => {
  const res = await req("/saved");
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.match(html, /<title>Saved work · ImpliedLens<\/title>/);
  assert.match(html, /data-k="saved"[^>]*aria-current="page"/);
});

test("trial buttons go straight to checkout, not through the old app", async () => {
  const html = await (await req("/pricing")).text();
  assert.match(html, /data-checkout="monthly"/);
  assert.match(html, /data-checkout="annual"/);
  assert.doesNotMatch(html, /href="\/\?pricing=1"/);
  const shell = require("node:fs").readFileSync(require("node:path").join(__dirname, "..", "public", "app", "shell.js"), "utf8");
  assert.match(shell, /\/api\/stripe\/create-checkout/);
});

test("account settings are a page of their own, and the old hand-offs open it", async () => {
  assert.equal((await req("/account")).status, 200);
  for (const [from, to] of [["/?account=1", "/account"], ["/?review=1", "/account#feedback"]]) {
    const res = await req(from);
    assert.equal(res.status, 301, from);
    assert.equal(res.headers.get("location"), to, from);
  }
  const shell = fs.readFileSync(path.join(__dirname, "..", "public", "app", "shell.js"), "utf8");
  assert.match(shell, /href="\/account">Account settings/);
});

test("the cash rate for Sharpe and Sortino is public and states its source", async () => {
  const res = await req("/api/market/risk-free");
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.ok(body.rate > 0 && body.rate < 0.2);
  assert.ok(body.source);
});

/* ── Founding offer and the owner's funnel ─────────────────────── */
test("a tagged link sets the first-touch source and records one visit", async () => {
  const res = await req("/research/NVDA?ref=x&c=launch", { headers: { accept: "text/html", "user-agent": "Mozilla/5.0 (smoke)" } });
  const set = typeof res.headers.getSetCookie === "function" ? res.headers.getSetCookie() : [res.headers.get("set-cookie") || ""];
  assert.ok(set.some(c => /^il_src=x%7Claunch%7C/.test(c)), set.join(" | "));
  await new Promise(r => setTimeout(r, 50));
  const { db } = require("../lib/db");
  const rows = await db.execute("SELECT properties FROM analytics_events WHERE event = 'visit'");
  const props = rows.rows.map(r => JSON.parse(r.properties));
  assert.ok(props.some(p => p.source === "x" && p.campaign === "launch" && p.path === "/research/NVDA"));
});

test("sign-ups carry the first-touch source; the funnel credits it", async () => {
  const today = new Date().toISOString().slice(0, 10);
  const res = await req("/api/auth/signup", { method: "POST", headers: { cookie: `il_src=youtube%7Ctsmc%7C${today}` }, body: { email: "funnel1@test.com", password: "Password123" } });
  assert.equal(res.status, 201);
  await new Promise(r => setTimeout(r, 50));
  assert.equal((await req("/api/admin/funnel")).status, 403);
  const f = await req("/api/admin/funnel?days=7", { headers: { "X-Admin-Secret": process.env.ADMIN_SECRET } });
  assert.equal(f.status, 200);
  const body = await f.json();
  assert.ok(body.funnel.signups >= 1);
  const yt = body.sources.find(s => s.source === "youtube");
  assert.ok(yt && yt.signups === 1, JSON.stringify(body.sources));
  assert.ok(body.funnel.visitors >= 1);
});

test("the funnel page opens with the admin secret typed once, kept on the session", async () => {
  const csrfRes = await req("/api/csrf");
  const cookie = cookieFromResponse(csrfRes);
  const { token } = await csrfRes.json();
  const bad = await req("/api/admin/login", { method: "POST", headers: { cookie, "X-CSRF-Token": token }, body: { secret: "nope" } });
  assert.equal(bad.status, 403);
  const ok = await req("/api/admin/login", { method: "POST", headers: { cookie, "X-CSRF-Token": token }, body: { secret: process.env.ADMIN_SECRET } });
  assert.equal(ok.status, 200);
  const f = await req("/api/admin/funnel", { headers: { cookie } });
  assert.equal(f.status, 200);
  const page = await req("/admin/funnel", { headers: { accept: "text/html" } });
  assert.equal(page.status, 200);
  assert.match(page.headers.get("x-robots-tag") || "", /noindex/);
});

test("founding offer: public terms, closed without payments, short link keeps the tag", async () => {
  const o = await (await req("/api/offer")).json();
  assert.equal(o.price, "$39");
  assert.equal(o.seats, 100);
  assert.equal(o.open, false, "Stripe is not configured in tests");
  const r = await req("/founding?ref=x&c=pinned");
  assert.equal(r.status, 302);
  assert.equal(r.headers.get("location"), "/pricing?ref=x&c=pinned#founding");
});

test("the walkthrough is members-only, saves progress, and the funnel counts it", async () => {
  const guest = await req("/welcome");
  assert.equal(guest.status, 302);
  assert.match(guest.headers.get("location"), /^\/signup\?next=%2Fwelcome/);

  const { cookie, csrfToken } = await makeSession("tour_user", "tour1@test.com");
  const page = await req("/welcome", { headers: { cookie } });
  assert.equal(page.status, 200);
  assert.match(await page.text(), /\/app\/welcome\.js/);

  assert.equal((await req("/api/onboarding/state", { headers: { cookie } })).status, 200);
  const bad = await req("/api/onboarding/event", { method: "POST", headers: { cookie, "X-CSRF-Token": csrfToken }, body: { event: "hacked" } });
  assert.equal(bad.status, 400);
  const noCsrf = await req("/api/onboarding/event", { method: "POST", headers: { cookie }, body: { event: "started" } });
  assert.equal(noCsrf.status, 403);

  for (const body of [{ event: "started", step: 1 }, { event: "step", step: 2, level: "new" }, { event: "step", step: 3, level: "new", ticker: "AAPL" }]) {
    const r = await req("/api/onboarding/event", { method: "POST", headers: { cookie, "X-CSRF-Token": csrfToken }, body });
    assert.equal(r.status, 200);
  }
  let st = (await (await req("/api/onboarding/state", { headers: { cookie } })).json()).state;
  assert.equal(st.status, "in_progress");
  assert.equal(st.level, "new");
  assert.equal(st.ticker, "AAPL");
  assert.equal(st.step, 3);

  await req("/api/onboarding/event", { method: "POST", headers: { cookie, "X-CSRF-Token": csrfToken }, body: { event: "completed", step: 7 } });
  st = (await (await req("/api/onboarding/state", { headers: { cookie } })).json()).state;
  assert.equal(st.status, "completed");
  assert.ok(st.completedAt);

  await new Promise(r => setTimeout(r, 50));
  const f = await (await req("/api/admin/funnel?days=7", { headers: { "X-Admin-Secret": process.env.ADMIN_SECRET } })).json();
  assert.ok(f.activation, "activation section present");
  assert.ok(f.activation.started >= 1 && f.activation.completed >= 1, JSON.stringify(f.activation));
  assert.ok(f.activation.steps.some(s => s.step === 3));
});

test("the walkthrough's company data is members-only and needs a graded company", async () => {
  assert.equal((await req("/api/onboarding/company/AAPL")).status, 401);
  const { cookie } = await makeSession("tour_user2", "tour2@test.com");
  assert.equal((await req("/api/onboarding/company/not$valid", { headers: { cookie } })).status, 400);
  require("../lib/peer-universe").put("ZZZQ", { name: "Test Co", industry: "Software", metric: { revenueGrowthTTMYoy: 10, netProfitMarginTTM: 20, grossMarginTTM: 50, peTTM: 25 } });
  const ungraded = await req("/api/onboarding/company/ZZZQ", { headers: { cookie } });
  assert.equal(ungraded.status, 404);
});

test("IndexNow: key file served; only new or filing-changed pages are submitted", async () => {
  const indexNow = require("../lib/indexnow");
  const key = await req(`/${indexNow.KEY}.txt`);
  assert.equal(key.status, 200);
  assert.equal((await key.text()).trim(), indexNow.KEY);

  const base = { factors: [{ key: "growth", grade: "A" }, { key: "profitability", grade: "B" }, { key: "health", grade: "A" }, { key: "momentum", grade: "C" }, { key: "value", grade: "D" }],
    raw: { revenueGrowth: 12.34, netMargin: 20.1, pe: 30, marketCap: 1000, ps: 5 } };
  const fp = indexNow.stockFingerprint(base);
  const priceMoved = { ...base, raw: { ...base.raw, pe: 31.5, marketCap: 1050 }, factors: base.factors.map(f => f.key === "momentum" ? { ...f, grade: "A" } : f) };
  assert.equal(indexNow.stockFingerprint(priceMoved), fp, "price-only changes must not resubmit");
  const newResults = { ...base, raw: { ...base.raw, revenueGrowth: 15 } };
  assert.notEqual(indexNow.stockFingerprint(newResults), fp);
  assert.equal(indexNow.stockFingerprint(null), null);

  const stored = new Map([["https://x/a", "1"], ["https://x/b", "2"]]);
  const out = indexNow.changed([{ url: "https://x/a", fingerprint: "1" }, { url: "https://x/b", fingerprint: "3" }, { url: "https://x/c", fingerprint: "4" }, { url: "https://x/d", fingerprint: null }], stored);
  assert.deepEqual(out.map(e => e.url), ["https://x/b", "https://x/c"]);

  assert.ok(indexNow.fileFor("/start-investing"));
  assert.ok(indexNow.fileFor("/blog/pe-ratio-explained"));
  assert.ok(indexNow.fileFor("/learn/what-is-a-stock"));
  assert.equal(indexNow.fileFor("/../server"), null);
  assert.equal(indexNow.enabled("https://impliedlens.com"), false, "never outside production");
});

test("any grade can explain itself: /api/lens-explain matches the stored grade and shows its working", async () => {
  const peers = require("../lib/peer-universe");
  const sector = peers.sectorFromIndustry("Semiconductors") || "Tech";
  for (let k = 0; k < 24; k++) {
    peers.put("XQ" + k, { name: "Peer " + k, industry: "Semiconductors", sector, price: 100, metric: {
      revenueGrowthTTMYoy: k * 2, revenueGrowth3Y: k, epsGrowthTTMYoy: k * 3, grossMarginTTM: 30 + k, operatingMarginTTM: 10 + k,
      netProfitMarginTTM: 5 + k, roeTTM: 10 + k, roiTTM: 8 + k, "totalDebt/totalEquityQuarterly": 1.2 - k / 30, currentRatioQuarterly: 1 + k / 20,
      marketCapitalization: 1000 + k * 100, peTTM: 12 + k, psTTM: 2 + k / 4, pfcfShareTTM: 14 + k,
      "priceRelativeToS&P50013Week": k - 10, "priceRelativeToS&P50026Week": k - 8, "priceRelativeToS&P50052Week": k - 6, "52WeekHigh": 120 } });
  }
  require("../lib/universe-grades")._reset();
  const ug = require("../lib/universe-grades").get("XQ20");
  assert.ok(ug, "graded in the universe");
  const r = await req("/api/lens-explain/XQ20");
  assert.equal(r.status, 200);
  const { grades: g } = await r.json();
  assert.equal(g.score, ug.score, "same score as the screener");
  assert.deepEqual(Object.fromEntries(g.factors.map(f => [f.key, f.grade])), ug.grades, "same grades");
  const growth = g.factors.find(f => f.key === "growth");
  assert.ok(growth.metrics.length >= 3 && growth.metrics.every(m => "peerMedian" in m && "weight" in m && m.why));
  assert.ok(Number.isFinite(g.composite) && Number.isFinite(g.rankPercentile));
  assert.equal((await req("/api/lens-explain/NOPE1")).status, 404);
});
