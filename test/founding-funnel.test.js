"use strict";
/* The founding-member offer (lib/founding.js) and first-touch source
   tracking (lib/acquisition.js). */
process.env.NODE_ENV = "test";
const test = require("node:test");
const assert = require("node:assert/strict");
const founding = require("../lib/founding");
const acq = require("../lib/acquisition");

test("founding terms: $39 a year against $59.99, 100 places, closing Jan 31 2027", () => {
  const t = founding.terms({});
  assert.equal(t.enabled, true);
  assert.equal(t.price, "$39");
  assert.equal(t.regular, "$59.99");
  assert.equal(t.amountOffCents, 5999 - 3900);
  assert.equal(t.seats, 100);
  assert.equal(t.savePercent, 35);
  assert.equal(t.endsLabel, "January 31, 2027");
  assert.equal(new Date(t.endsAt).toISOString(), "2027-02-01T05:00:00.000Z", "midnight in New York at the end of the day");
  assert.equal(founding.terms({ FOUNDING_OFFER: "off" }).enabled, false);
  assert.equal(founding.terms({ FOUNDING_PRICE_CENTS: "7000" }).enabled, false, "never above the regular price");
  assert.notEqual(founding.terms({ FOUNDING_PRICE_CENTS: "4900" }).couponId, founding.terms({}).couponId, "new terms, new coupon");
});

test("founding offer is open until the places or the dates run out", () => {
  const t = founding.terms({});
  const before = Date.parse("2026-12-10");
  assert.deepEqual(founding.openFrom(t, null, before), { open: true, remaining: 100, reason: null });
  assert.equal(founding.openFrom(t, { times_redeemed: 37, valid: true }, before).remaining, 63);
  assert.equal(founding.openFrom(t, { times_redeemed: 100, valid: true }, before).open, false);
  assert.equal(founding.openFrom(t, { times_redeemed: 3, valid: false }, before).open, false);
  assert.equal(founding.openFrom(t, null, t.endsAt).reason, "ended");
});

test("founding coupon: created on first use with Stripe enforcing the cap and the date", async () => {
  founding._reset();
  const made = [];
  const fake = {
    coupons: {
      retrieve: async () => { throw Object.assign(new Error("No such coupon"), { code: "resource_missing" }); },
      create: async p => { made.push(p); return { ...p, times_redeemed: 0, valid: true }; },
    },
  };
  const id = await founding.couponForCheckout(fake);
  const t = founding.terms();
  assert.equal(id, t.couponId);
  assert.equal(made.length, 1);
  assert.deepEqual(
    [made[0].amount_off, made[0].currency, made[0].duration, made[0].max_redemptions, made[0].redeem_by],
    [2099, "usd", "forever", 100, Math.floor(t.endsAt / 1000)],
  );
  founding._reset();
  const full = { coupons: { retrieve: async () => ({ id: t.couponId, times_redeemed: 100, valid: true }) } };
  assert.equal(await founding.couponForCheckout(full), null, "full: the regular price applies");
  founding._reset();
  const s = await founding.status(null);
  assert.equal(s.open, false, "no payments, no offer");
});

test("source of an arrival: tagged links first, then the referring site", () => {
  assert.deepEqual(acq.classify({ query: { ref: "X", c: "Pinned Post" } }), { source: "x", medium: null, campaign: "pinned-post", referrer: null });
  assert.equal(acq.classify({ query: { utm_source: "youtube", utm_campaign: "tsmc" } }).campaign, "tsmc");
  assert.equal(acq.classify({ referer: "https://t.co/abc" }).source, "x");
  assert.equal(acq.classify({ referer: "https://www.youtube.com/watch?v=1" }).source, "youtube");
  const g = acq.classify({ referer: "https://www.google.com/" });
  assert.deepEqual([g.source, g.medium], ["google", "search"]);
  assert.equal(acq.classify({ referer: "https://impliedlens.com/pricing" }).source, "direct", "our own pages are not a source");
  assert.equal(acq.classify({}).source, "direct");
  assert.equal(acq.classify({ referer: "https://someblog.example/post" }).source, "someblog.example");
});

test("first touch: one cookie the first time, a visit once a day, never for bots or API calls", () => {
  const mw = acq.middleware();
  const run = (headers, path = "/research/NVDA", query = {}) => {
    const set = [];
    const req = { method: "GET", path, query, headers: { accept: "text/html", "user-agent": "Mozilla/5.0", ...headers }, session: {} };
    let called = false;
    mw(req, { append: (k, v) => set.push(v) }, () => { called = true; });
    assert.ok(called);
    return set;
  };
  const first = run({}, "/founding", { ref: "x", c: "pinned" });
  assert.ok(first.some(c => /^il_src=x%7Cpinned%7C\d{4}-\d{2}-\d{2};/.test(c)), first.join(" "));
  assert.ok(first.some(c => /^il_vd=/.test(c)));
  const today = new Date().toISOString().slice(0, 10);
  const again = run({ cookie: `il_src=x%7Cpinned%7C${today}; il_vd=${today}` });
  assert.equal(again.length, 0, "the same browser on the same day: nothing new");
  assert.equal(run({ "user-agent": "Twitterbot/1.0" }).length, 0, "link previews are not visitors");
  assert.equal(run({}, "/api/quote/NVDA").length, 0);
  assert.equal(run({ accept: "image/png" }, "/logo.png").length, 0);
  assert.deepEqual(acq.firstTouch({ headers: { cookie: `il_src=youtube%7Ctsmc%7C2026-12-05` } }), { source: "youtube", campaign: "tsmc", firstSeen: "2026-12-05" });
});
