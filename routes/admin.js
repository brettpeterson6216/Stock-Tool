"use strict";
// ============================================================
//  Owner-only funnel: where visitors come from, and how many of
//  them sign up, start a trial and pay.
//    POST /api/admin/login    { secret }  (sets an admin flag on the session)
//    POST /api/admin/logout
//    GET  /api/admin/funnel?days=30
//  The page at /admin/funnel calls these. The admin secret is typed
//  by the owner into that page; it is never stored in the browser.
// ============================================================
const express = require("express");
const crypto = require("node:crypto");
const rateLimit = require("express-rate-limit");
const { db } = require("../lib/db");
const { validateCsrf } = require("../lib/csrf");
const { ADMIN_SECRET, STRIPE_SECRET_KEY } = require("../lib/config");
const founding = require("../lib/founding");

const router = express.Router();
const stripe = STRIPE_SECRET_KEY ? require("stripe")(STRIPE_SECRET_KEY) : null;

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, max: process.env.NODE_ENV === "test" ? 1000 : 10,
  standardHeaders: true, legacyHeaders: false, message: { error: "Too many attempts. Try again in 15 minutes." },
});

function secretMatches(given) {
  if (!ADMIN_SECRET || typeof given !== "string" || !given) return false;
  const a = crypto.createHash("sha256").update(given).digest(), b = crypto.createHash("sha256").update(ADMIN_SECRET).digest();
  return crypto.timingSafeEqual(a, b);
}
function isAdmin(req) {
  return !!(req.session && req.session.isAdmin) || secretMatches(req.headers["x-admin-secret"]);
}

router.post("/admin/login", loginLimiter, validateCsrf, (req, res) => {
  if (!secretMatches(req.body && req.body.secret)) {
    console.warn("[admin] funnel login rejected");
    return res.status(403).json({ error: "That isn't the admin secret." });
  }
  req.session.isAdmin = true;
  res.json({ ok: true });
});
router.post("/admin/logout", validateCsrf, (req, res) => {
  if (req.session) req.session.isAdmin = false;
  res.json({ ok: true });
});

/* The account's first-touch source, from its signup_completed event. Older
   accounts (before first-touch tracking) have none. */
const SIGNUP_SOURCE = `
  SELECT user_id,
         COALESCE(NULLIF(json_extract(properties, '$.first_source'), ''), 'before tracking') AS src,
         json_extract(properties, '$.first_campaign') AS campaign
  FROM analytics_events
  WHERE event = 'signup_completed' AND user_id IS NOT NULL
  GROUP BY user_id`;

const rows = r => (r && r.rows ? r.rows.map(x => ({ ...x })) : []);
const n = v => Number(v || 0);

/* Activation: of the accounts created in the period, how many took the
   walkthrough, looked at a company, followed one, started a trial and paid.
   A cohort, so every rate reads "of the people who signed up". */
async function activationFor(since) {
  const cohort = `SELECT DISTINCT user_id FROM analytics_events
                  WHERE event = 'signup_completed' AND user_id IS NOT NULL AND created_at >= datetime('now', ?)`;
  const did = events => `(SELECT COUNT(DISTINCT e.user_id) FROM analytics_events e
                          WHERE e.user_id IN (${cohort}) AND e.event IN (${events}))`;
  const [counts, steps] = await Promise.all([
    db.execute({
      sql: `SELECT
              (SELECT COUNT(*) FROM (${cohort})) AS signups,
              ${did("'onboarding_started', 'onboarding_restarted'")} AS started,
              ${did("'onboarding_completed'")} AS completed,
              ${did("'onboarding_skipped'")} AS skipped,
              (SELECT COUNT(*) FROM (${cohort}) c WHERE EXISTS
                 (SELECT 1 FROM analysis_usage a WHERE a.subject_id = 'u:' || c.user_id)) AS analysed,
              (SELECT COUNT(*) FROM (${cohort}) c WHERE EXISTS
                 (SELECT 1 FROM watchlist_items w WHERE w.user_id = c.user_id)) AS watchlist,
              ${did("'checkout_completed'")} AS trials,
              (SELECT COUNT(DISTINCT e.user_id) FROM analytics_events e
                 WHERE e.user_id IN (${cohort}) AND e.event = 'subscription_updated'
                   AND json_extract(e.properties, '$.status') = 'active') AS paying`,
      args: [since, since, since, since, since, since, since, since],
    }),
    db.execute({
      sql: `SELECT json_extract(properties, '$.step') AS step, COUNT(DISTINCT user_id) AS n
            FROM analytics_events WHERE event = 'onboarding_step' AND created_at >= datetime('now', ?)
            GROUP BY step ORDER BY step`,
      args: [since],
    }),
  ]);
  const c = rows(counts)[0] || {};
  return {
    signups: n(c.signups), started: n(c.started), completed: n(c.completed), skipped: n(c.skipped),
    analysed: n(c.analysed), watchlist: n(c.watchlist), trials: n(c.trials), paying: n(c.paying),
    steps: rows(steps).filter(r => r.step != null).map(r => ({ step: n(r.step), n: n(r.n) })),
  };
}

router.get("/admin/funnel", async (req, res) => {
  if (!isAdmin(req)) return res.status(403).json({ error: "Admin only.", login: true });
  const days = [7, 30, 90, 365].includes(Number(req.query.days)) ? Number(req.query.days) : 30;
  const since = `-${days} days`;
  const actor = "COALESCE(json_extract(properties, '$.guest_actor'), session_id, CAST(user_id AS TEXT))";
  try {
    const [visits, signups, trials, paidNow, foundingNow, plans, byVisitSource, bySignupSource, byTrialSource, byPaidSource, daily, landings, campaigns, offer] = await Promise.all([
      db.execute({ sql: `SELECT COUNT(*) AS visits, COUNT(DISTINCT ${actor}) AS visitors,
                           SUM(CASE WHEN json_extract(properties, '$.new_visitor') THEN 1 ELSE 0 END) AS new_visitors
                         FROM analytics_events WHERE event = 'visit' AND created_at >= datetime('now', ?)`, args: [since] }),
      db.execute({ sql: "SELECT COUNT(DISTINCT user_id) AS n FROM analytics_events WHERE event = 'signup_completed' AND created_at >= datetime('now', ?)", args: [since] }),
      db.execute({ sql: `SELECT COUNT(DISTINCT user_id) AS n,
                           COUNT(DISTINCT CASE WHEN json_extract(properties, '$.founding') THEN user_id END) AS founding
                         FROM analytics_events WHERE event = 'checkout_completed' AND created_at >= datetime('now', ?)`, args: [since] }),
      db.execute({ sql: `SELECT COUNT(DISTINCT user_id) AS n FROM analytics_events
                         WHERE event = 'subscription_updated' AND json_extract(properties, '$.status') = 'active'
                           AND created_at >= datetime('now', ?)`, args: [since] }),
      db.execute("SELECT COUNT(*) AS n FROM users WHERE founding_member = 1").catch(() => ({ rows: [{ n: 0 }] })),
      db.execute("SELECT plan, COUNT(*) AS n FROM users GROUP BY plan"),
      db.execute({ sql: `SELECT COALESCE(json_extract(properties, '$.first_source'), 'direct') AS src, COUNT(DISTINCT ${actor}) AS visitors
                         FROM analytics_events WHERE event = 'visit' AND created_at >= datetime('now', ?) GROUP BY src`, args: [since] }),
      db.execute({ sql: `SELECT su.src, COUNT(*) AS n FROM (${SIGNUP_SOURCE}) su
                         JOIN users u ON u.id = su.user_id WHERE u.created_at >= datetime('now', ?) GROUP BY su.src`, args: [since] }),
      db.execute({ sql: `SELECT COALESCE(su.src, 'before tracking') AS src, COUNT(DISTINCT e.user_id) AS n
                         FROM analytics_events e LEFT JOIN (${SIGNUP_SOURCE}) su ON su.user_id = e.user_id
                         WHERE e.event = 'checkout_completed' AND e.created_at >= datetime('now', ?) GROUP BY src`, args: [since] }),
      db.execute(`SELECT COALESCE(su.src, 'before tracking') AS src, COUNT(*) AS n
                  FROM users u LEFT JOIN (${SIGNUP_SOURCE}) su ON su.user_id = u.id
                  WHERE u.plan = 'pro' GROUP BY src`),
      db.execute({ sql: `SELECT substr(created_at, 1, 10) AS day,
                           COUNT(DISTINCT CASE WHEN event = 'visit' THEN ${actor} END) AS visitors,
                           COUNT(DISTINCT CASE WHEN event = 'signup_completed' THEN user_id END) AS signups,
                           COUNT(DISTINCT CASE WHEN event = 'checkout_completed' THEN user_id END) AS trials
                         FROM analytics_events
                         WHERE event IN ('visit', 'signup_completed', 'checkout_completed') AND created_at >= datetime('now', ?)
                         GROUP BY day ORDER BY day`, args: [since] }),
      db.execute({ sql: `SELECT json_extract(properties, '$.path') AS path, COUNT(*) AS n
                         FROM analytics_events WHERE event = 'visit' AND json_extract(properties, '$.new_visitor')
                           AND created_at >= datetime('now', ?) GROUP BY path ORDER BY n DESC LIMIT 12`, args: [since] }),
      db.execute({ sql: `SELECT json_extract(properties, '$.source') AS src, json_extract(properties, '$.campaign') AS campaign, COUNT(DISTINCT ${actor}) AS visitors
                         FROM analytics_events WHERE event = 'visit' AND json_extract(properties, '$.campaign') IS NOT NULL
                           AND created_at >= datetime('now', ?) GROUP BY src, campaign ORDER BY visitors DESC LIMIT 20`, args: [since] }),
      founding.status(stripe).catch(() => null),
    ]);

    /* One row per source across the funnel. */
    const table = new Map();
    const row = src => { if (!table.has(src)) table.set(src, { source: src, visitors: 0, signups: 0, trials: 0, paying: 0 }); return table.get(src); };
    rows(byVisitSource).forEach(r => { row(r.src).visitors = n(r.visitors); });
    rows(bySignupSource).forEach(r => { row(r.src).signups = n(r.n); });
    rows(byTrialSource).forEach(r => { row(r.src).trials = n(r.n); });
    rows(byPaidSource).forEach(r => { row(r.src).paying = n(r.n); });
    const sources = [...table.values()].sort((a, b) => b.paying - a.paying || b.trials - a.trials || b.signups - a.signups || b.visitors - a.visitors);

    const v = rows(visits)[0] || {};
    const activation = await activationFor(since).catch(e => { console.error("[admin] activation query failed:", e.message); return null; });
    const planCounts = Object.fromEntries(rows(plans).map(r => [r.plan || "free", n(r.n)]));
    res.set("Cache-Control", "no-store");
    res.json({
      days,
      funnel: {
        visitors: n(v.visitors), newVisitors: n(v.new_visitors), visits: n(v.visits),
        signups: n(rows(signups)[0]?.n), trials: n(rows(trials)[0]?.n), foundingTrials: n(rows(trials)[0]?.founding),
        becamePaying: n(rows(paidNow)[0]?.n),
      },
      now: {
        users: Object.values(planCounts).reduce((s, x) => s + x, 0),
        free: planCounts.free || 0, trial: planCounts.trial || 0, pro: planCounts.pro || 0, pastDue: planCounts.past_due || 0,
        founding: n(rows(foundingNow)[0]?.n),
      },
      offer: offer ? { open: offer.open, remaining: offer.remaining, seats: offer.seats, price: offer.price, endsLabel: offer.endsLabel } : null,
      sources, daily: rows(daily), landings: rows(landings), campaigns: rows(campaigns),
      activation,
      trackingSince: "2026-12-05",
    });
  } catch (e) {
    console.error("[admin] funnel query failed:", e.message);
    res.status(500).json({ error: "Funnel query failed: " + String(e.message || e).slice(0, 160) });
  }
});

module.exports = router;
