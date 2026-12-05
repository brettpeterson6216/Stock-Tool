"use strict";
/* ═══════════════════════════════════════════════════════════════════════════
   The founding-member offer: Pro billed yearly at a founding price (default
   $39 instead of $59.99) for the first 100 members, until a closing date,
   renewing at that price for as long as the subscription continues.

   It is a Stripe coupon applied to annual checkouts while the offer is open:
   an amount off the annual price, "forever" (every renewal), with Stripe
   itself enforcing the cap (max_redemptions) and the closing date
   (redeem_by). The server creates the coupon the first time it is needed, so
   there is nothing to set up in the Stripe dashboard.

   The discount is a fixed amount off the regular annual price. If that price
   is ever raised, founders' renewals rise by the same amount unless they are
   moved to a price of their own, so honour the promise before changing it.

   Environment (all optional):
     FOUNDING_OFFER=off          switch the offer off
     FOUNDING_PRICE_CENTS=3900   founding price per year
     FOUNDING_SEATS=100          how many
     FOUNDING_ENDS=2027-01-31    last day to join (inclusive, US Eastern close)
   ═══════════════════════════════════════════════════════════════════════════ */

const { PRODUCT_CONFIG } = require("./product-config");

function terms(env = process.env, config = PRODUCT_CONFIG) {
  const int = (v, d) => (/^\d+$/.test(String(v || "")) ? Number(v) : d);
  const regular = config.pricing.annual.unitAmountCents;
  const priceCents = int(env.FOUNDING_PRICE_CENTS, 3900);
  const seats = int(env.FOUNDING_SEATS, 100);
  const endsOn = /^\d{4}-\d{2}-\d{2}$/.test(String(env.FOUNDING_ENDS || "")) ? env.FOUNDING_ENDS : "2027-01-31";
  /* Midnight at the end of that day in New York (05:00 UTC the next day). */
  const endsAt = Date.parse(endsOn + "T00:00:00Z") + 29 * 3600 * 1000;
  const enabled = String(env.FOUNDING_OFFER || "on").toLowerCase() !== "off" && priceCents > 0 && priceCents < regular && seats > 0;
  const money = c => "$" + (c % 100 ? (c / 100).toFixed(2) : String(c / 100));
  return {
    enabled, priceCents, regularCents: regular, seats, endsOn, endsAt,
    amountOffCents: regular - priceCents,
    price: money(priceCents), regular: "$" + (regular / 100).toFixed(2),
    savePercent: Math.round((1 - priceCents / regular) * 100),
    endsLabel: new Date(endsOn + "T12:00:00Z").toLocaleDateString("en-US", { month: "long", day: "numeric", year: "numeric", timeZone: "UTC" }),
    /* A new price makes a new coupon, so a changed offer never reuses old terms. */
    couponId: `il-founding-${priceCents}-${regular}-${seats}`,
  };
}

/* Pure: is the offer open, given the coupon as Stripe reports it? */
function openFrom(t, coupon, now = Date.now()) {
  if (!t.enabled || now >= t.endsAt) return { open: false, remaining: 0, reason: !t.enabled ? "off" : "ended" };
  if (!coupon) return { open: true, remaining: t.seats, reason: null };
  const used = Number(coupon.times_redeemed || 0);
  const remaining = Math.max(0, t.seats - used);
  if (coupon.valid === false || remaining <= 0) return { open: false, remaining: 0, reason: "full" };
  return { open: true, remaining, reason: null };
}

let cache = { at: 0, coupon: undefined };
async function fetchCoupon(stripe, t) {
  if (cache.coupon !== undefined && Date.now() - cache.at < 2 * 60 * 1000) return cache.coupon;
  let coupon = null;
  try { coupon = await stripe.coupons.retrieve(t.couponId); }
  catch (e) { if (e?.code !== "resource_missing" && e?.statusCode !== 404) throw e; }
  cache = { at: Date.now(), coupon };
  return coupon;
}

/* What the pages show: open or not, and how many places are left. */
async function status(stripe) {
  const t = terms();
  if (!stripe) return { ...t, open: false, remaining: 0, reason: "payments-off" };
  let coupon = null;
  try { coupon = await fetchCoupon(stripe, t); } catch (_) { return { ...t, open: false, remaining: 0, reason: "unavailable" }; }
  return { ...t, ...openFrom(t, coupon) };
}

/* The coupon to put on an annual checkout, creating it on first use; null
   when the offer is closed. */
async function couponForCheckout(stripe) {
  const t = terms();
  if (!stripe || !t.enabled) return null;
  let coupon = await fetchCoupon(stripe, t);
  if (!coupon) {
    try {
      coupon = await stripe.coupons.create({
        id: t.couponId,
        name: "Founding member",
        amount_off: t.amountOffCents,
        currency: PRODUCT_CONFIG.currency,
        duration: "forever",
        max_redemptions: t.seats,
        redeem_by: Math.floor(t.endsAt / 1000),
        metadata: { offer: "founding", price_cents: String(t.priceCents) },
      });
    } catch (e) {
      // Two checkouts at once: the other one created it.
      if (e?.code !== "resource_already_exists") throw e;
      coupon = await stripe.coupons.retrieve(t.couponId);
    }
    cache = { at: Date.now(), coupon };
  }
  return openFrom(t, coupon).open ? t.couponId : null;
}

function _reset() { cache = { at: 0, coupon: undefined }; }

module.exports = { terms, openFrom, status, couponForCheckout, _reset };
