// ============================================================
//  New-member onboarding: /welcome
//
//  A short, optional walk through one real company: its grades, a question
//  about its own numbers, what its price assumes, and a watchlist. The page
//  is public/app/welcome.html; this file holds its data and its progress.
//
//  · GET  /api/onboarding/state          where this member left off
//  · POST /api/onboarding/event          a step, a finish, a skip, a restart
//  · GET  /api/onboarding/company/:t     the company's summary from stored
//                                         grades and filing figures
//
//  The company endpoint reads only what the site already keeps (the same
//  data as the public /stock pages), so it fetches nothing and does not use
//  up the member's daily analyses. Progress is kept on the account so the
//  tour is offered once, and can be skipped or restarted any time.
// ============================================================
"use strict";

const express = require("express");
const { db } = require("../lib/db");
const { validateCsrf } = require("../lib/csrf");
const { track } = require("../lib/analytics");

const router = express.Router();

const LEVELS = new Set(["new", "some", "experienced"]);
const EVENTS = {
  started: "onboarding_started",
  step: "onboarding_step",
  completed: "onboarding_completed",
  skipped: "onboarding_skipped",
  restarted: "onboarding_restarted",
};
const STEPS = 7;
const TICKER_RE = /^[A-Z][A-Z0-9.-]{0,9}$/;

function requireUser(req, res, next) {
  if (!req.session || !req.session.userId) return res.status(401).json({ error: "Log in to continue." });
  next();
}

function parseState(raw) {
  try {
    const s = JSON.parse(raw || "null");
    return s && typeof s === "object" ? s : null;
  } catch (_) { return null; }
}

async function readState(userId) {
  try {
    const r = await db.execute({ sql: "SELECT onboarding FROM users WHERE id = ?", args: [userId] });
    return parseState(r.rows[0] && r.rows[0].onboarding);
  } catch (_) { return null; }
}

router.get("/onboarding/state", requireUser, async (req, res) => {
  res.set("Cache-Control", "no-store");
  res.json({ state: await readState(req.session.userId) });
});

router.post("/onboarding/event", requireUser, validateCsrf, async (req, res) => {
  const body = req.body || {};
  const kind = String(body.event || "");
  if (!EVENTS[kind]) return res.status(400).json({ error: "Unknown onboarding event." });
  const level = LEVELS.has(body.level) ? body.level : null;
  const step = Number.isInteger(body.step) && body.step >= 1 && body.step <= STEPS ? body.step : null;
  const t = String(body.ticker || "").toUpperCase();
  const tickerOk = TICKER_RE.test(t) ? t : null;

  const prev = (await readState(req.session.userId)) || {};
  const status = kind === "completed" ? "completed"
    : kind === "skipped" ? "skipped"
    : kind === "started" || kind === "restarted" ? "in_progress"
    : prev.status === "completed" ? "completed" : "in_progress";
  const next = {
    status,
    level: level || prev.level || null,
    step: step || prev.step || 1,
    ticker: tickerOk || prev.ticker || null,
    updatedAt: new Date().toISOString(),
    completedAt: kind === "completed" ? new Date().toISOString() : prev.completedAt || null,
  };
  try {
    await db.execute({ sql: "UPDATE users SET onboarding = ? WHERE id = ?", args: [JSON.stringify(next), req.session.userId] });
  } catch (e) {
    console.error("[onboarding] save failed:", e.message);
  }
  track(EVENTS[kind], { step, level: next.level, ticker: tickerOk }, req.sessionID, req.session.userId);
  res.json({ state: next });
});

router.get("/onboarding/company/:ticker", requireUser, async (req, res) => {
  const t = String(req.params.ticker || "").toUpperCase();
  if (!TICKER_RE.test(t)) return res.status(400).json({ error: "Invalid ticker." });
  try {
    const summary = await require("../lib/company-summary").forTicker(t);
    if (!summary || summary.score == null) {
      return res.status(404).json({ error: "We have not graded this company yet. Try another, or one of the suggestions." });
    }
    res.set("Cache-Control", "private, max-age=300");
    res.json({ summary });
  } catch (e) {
    console.error("[onboarding] company failed:", e.message);
    res.status(500).json({ error: "Could not load this company." });
  }
});

module.exports = router;
