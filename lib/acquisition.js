"use strict";
/* ═══════════════════════════════════════════════════════════════════════════
   Where visitors come from, recorded on the server so ad blockers and
   disabled scripts don't hide it.

   On a page request (a GET for HTML, not an API call or an asset):
     · the first time a browser arrives, its source is worked out from the
       link (?ref= / ?utm_source= / ?via=) or the referring site, and kept in a
       first-party cookie, il_src, for 90 days: this is "first touch";
     · once per browser per day a "visit" event is recorded with that source,
       the page, and the campaign if there is one.
   At sign-up the first-touch source is copied onto the account's
   signup_completed event, which is how the funnel page attributes trials and
   payments back to the post or creator that brought someone in.

   No IP addresses, no third parties; obvious bots are skipped.
   ═══════════════════════════════════════════════════════════════════════════ */

const crypto = require("node:crypto");
const { track } = require("./analytics");

const SRC_COOKIE = "il_src";
const DAY_COOKIE = "il_vd";
const SRC_MAX_AGE = 90 * 86400;

const BOT = /bot|crawl|spider|slurp|preview|facebookexternalhit|embedly|quora link|whatsapp|telegram|discord|slack|headless|lighthouse|monitor|uptime|curl|wget|python|axios|node-fetch|go-http/i;

/* Known referrers → a short, stable source name. */
const HOSTS = [
  [/(^|\.)(x\.com|twitter\.com|t\.co)$/, "x"],
  [/(^|\.)(youtube\.com|youtu\.be)$/, "youtube"],
  [/(^|\.)reddit\.com$/, "reddit"],
  [/(^|\.)(google\.[a-z.]+)$/, "google"],
  [/(^|\.)bing\.com$/, "bing"],
  [/(^|\.)duckduckgo\.com$/, "duckduckgo"],
  [/(^|\.)(facebook\.com|fb\.com|instagram\.com|threads\.net)$/, "meta"],
  [/(^|\.)linkedin\.com$/, "linkedin"],
  [/(^|\.)(tiktok\.com)$/, "tiktok"],
  [/(^|\.)(substack\.com)$/, "substack"],
  [/(^|\.)(chatgpt\.com|openai\.com|perplexity\.ai|claude\.ai)$/, "ai-assistant"],
];

const clean = v => String(v || "").toLowerCase().replace(/[^a-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40);

/* Pure: the source of an arrival. Link tags win over the referrer; an
   arrival from our own site (or none at all) is "direct". */
function classify({ query = {}, referer = "", ownHost = "impliedlens.com" } = {}) {
  const tagged = clean(query.ref || query.via || query.utm_source);
  const campaign = clean(query.utm_campaign || query.c);
  const medium = clean(query.utm_medium);
  if (tagged) return { source: tagged, medium: medium || null, campaign: campaign || null, referrer: null };
  let host = "";
  try { host = new URL(referer).hostname.replace(/^www\./, "").toLowerCase(); } catch (_) { host = ""; }
  if (!host || host === ownHost || host.endsWith("." + ownHost) || host === "localhost" || host === "127.0.0.1") {
    return { source: "direct", medium: null, campaign: campaign || null, referrer: null };
  }
  const known = HOSTS.find(([re]) => re.test(host));
  return { source: known ? known[1] : host.slice(0, 60), medium: known && ["google", "bing", "duckduckgo"].includes(known[1]) ? "search" : (medium || null), campaign: campaign || null, referrer: host.slice(0, 80) };
}

function readCookie(header, name) {
  const m = String(header || "").match(new RegExp("(?:^|;\\s*)" + name + "=([^;]*)"));
  if (!m) return null;
  try { return decodeURIComponent(m[1]); } catch (_) { return null; }
}

/* The first-touch record from a request's cookies, or null. */
function firstTouch(req) {
  const raw = readCookie(req.headers && req.headers.cookie, SRC_COOKIE);
  if (!raw) return null;
  const [source, campaign, day] = raw.split("|");
  return source ? { source: clean(source) || "direct", campaign: clean(campaign) || null, firstSeen: /^\d{4}-\d{2}-\d{2}$/.test(day || "") ? day : null } : null;
}

function isPageRequest(req) {
  if (req.method !== "GET") return false;
  const p = req.path || "";
  if (p.startsWith("/api/") || p.startsWith("/admin") || /\.[a-z0-9]{2,5}$/i.test(p)) return false;
  return /text\/html/.test(String(req.headers.accept || ""));
}

function middleware({ ownHost = "impliedlens.com" } = {}) {
  return function acquisition(req, res, next) {
    try {
      if (!isPageRequest(req) || BOT.test(String(req.headers["user-agent"] || ""))) return next();
      const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
      const today = new Date().toISOString().slice(0, 10);
      let first = firstTouch(req);
      const now = classify({ query: req.query || {}, referer: req.headers.referer || req.headers.referrer, ownHost });
      if (!first) {
        first = { source: now.source, campaign: now.campaign, firstSeen: today };
        res.append("Set-Cookie", `${SRC_COOKIE}=${encodeURIComponent([first.source, first.campaign || "", today].join("|"))}; Max-Age=${SRC_MAX_AGE}; Path=/; HttpOnly; SameSite=Lax${secure}`);
      }
      if (readCookie(req.headers.cookie, DAY_COOKIE) !== today) {
        res.append("Set-Cookie", `${DAY_COOKIE}=${today}; Max-Age=${36 * 3600}; Path=/; HttpOnly; SameSite=Lax${secure}`);
        const props = {
          source: now.source, campaign: now.campaign, medium: now.medium, referrer: now.referrer,
          first_source: first.source, first_campaign: first.campaign,
          path: String(req.path || "/").slice(0, 120), new_visitor: first.firstSeen === today,
        };
        if (req.guestId) props.guest_actor = crypto.createHash("sha256").update(req.guestId).digest("hex").slice(0, 24);
        track("visit", props, req.sessionID || null, (req.session && req.session.userId) || null).catch(() => {});
      }
    } catch (_) { /* never in the way of a page */ }
    next();
  };
}

module.exports = { classify, firstTouch, middleware, isPageRequest, SRC_COOKIE };
