// ============================================================
//  Billing routes — Stripe checkout, webhook, portal
// ============================================================
const express = require("express");
const Stripe  = require("stripe");

const { db }                                                    = require("../lib/db");
const { subscriptionStatusToPlan } = require("../lib/plan");
const { validateCsrf } = require("../lib/csrf");
const { track }        = require("../lib/analytics");
const founding         = require("../lib/founding");
const { PRODUCT_CONFIG, verifyStripeCatalog } = require("../lib/product-config");
const { STRIPE_SECRET_KEY, STRIPE_WEBHOOK_SECRET,
        STRIPE_PRICE_MONTHLY, STRIPE_PRICE_ANNUAL, APP_URL }   = require("../lib/config");

const stripe = STRIPE_SECRET_KEY ? Stripe(STRIPE_SECRET_KEY) : null;
const router = express.Router();

function stripeId(value) {
  if (!value) return null;
  return typeof value === "string" ? value : value.id || null;
}

async function stripeCustomerEmail(customerId) {
  if (!stripe || !customerId) return null;
  try {
    const customer = await stripe.customers.retrieve(customerId);
    return customer && !customer.deleted ? customer.email || null : null;
  } catch (_) {
    return null;
  }
}

async function findUserIdForStripeEvent({ userId, customerId, subscriptionId, email }) {
  if (userId) {
    const byId = await db.execute({ sql: "SELECT id FROM users WHERE id = ? LIMIT 1", args: [userId] });
    if (byId.rows.length) return Number(byId.rows[0].id);
  }

  if (customerId || subscriptionId) {
    const byStripe = await db.execute({
      sql: "SELECT id FROM users WHERE stripe_customer_id = ? OR stripe_subscription_id = ? LIMIT 1",
      args: [customerId || "", subscriptionId || ""],
    });
    if (byStripe.rows.length) return Number(byStripe.rows[0].id);
  }

  if (email) {
    const byEmail = await db.execute({
      sql: "SELECT id FROM users WHERE email = ? LIMIT 1",
      args: [String(email).toLowerCase()],
    });
    if (byEmail.rows.length) return Number(byEmail.rows[0].id);
  }

  return null;
}

// ============================================================
//  POST /api/stripe/create-checkout
// ============================================================
router.post("/stripe/create-checkout", validateCsrf, async (req, res) => {
  if (!req.session.userId)    return res.status(401).json({ error: "Login required." });
  const annual = req.body?.annual === true;

  try {
    const userRow  = await db.execute({
      sql: "SELECT id, email, plan, trial_ends_at, stripe_customer_id, stripe_subscription_id, email_verified FROM users WHERE id = ?",
      args: [req.session.userId],
    });
    const user     = userRow.rows[0];
    if (!user)     return res.status(404).json({ error: "User not found." });
    /* The trial no longer waits for email verification: Stripe checkout
       takes a card, which is the real check, and a second inbox round-trip
       right before paying was where people left. Verification still runs in
       the background for account recovery and email alerts. */

    if (!stripe) return res.status(503).json({ error: "Payments not configured yet." });

    if (user.stripe_subscription_id) {
      try {
        const current = await stripe.subscriptions.retrieve(user.stripe_subscription_id);
        if (["active", "trialing", "past_due"].includes(current.status)) {
          return res.status(409).json({
            error: "You already have a subscription. Manage it from your billing portal.",
            hasSubscription: true,
          });
        }
      } catch (e) {
        if (e?.code !== "resource_missing") throw e;
      }
    }

    const priceId = annual ? STRIPE_PRICE_ANNUAL : STRIPE_PRICE_MONTHLY;
    if (!priceId) return res.status(503).json({ error: "Price not configured." });

    /* Catalog check: loud by default, blocking only when asked.

       verifyStripeCatalog compares the live Stripe price against the amount,
       currency and interval in lib/product-config.js. Blocking on a mismatch
       is the right INSTINCT — charging a price the page did not advertise is
       worse than not charging at all — but it fails closed, and it fails
       closed on a transient Stripe error too. Turning it on blind, in the same
       deploy that introduces it, risks 503'ing every checkout on a site that
       is already taking money, with nobody watching.

       So the first deploy only reports. The log line names exactly what did
       not line up (booleans only — never IDs, amounts or provider errors), and
       GET /readyz carries the same answer, so the mismatch is visible without
       reading Render logs and without a Stripe dashboard round trip.

       Set STRIPE_CATALOG_ENFORCE=1 once the catalog is confirmed against the
       real prices, and it blocks from then on. */
    const catalog = await verifyStripeCatalog({
      stripe,
      priceIds: { monthly: STRIPE_PRICE_MONTHLY, annual: STRIPE_PRICE_ANNUAL },
    }).catch(() => null);
    const enforceCatalog = /^(1|true|yes)$/i.test(String(process.env.STRIPE_CATALOG_ENFORCE || ""));
    if (!catalog || !catalog.ready) {
      console.error("[stripe] product catalog does not match plan configuration",
        catalog || { ready: false, reason: "verification threw" });
      if (enforceCatalog) {
        return res.status(503).json({ error: "Payments are temporarily unavailable." });
      }
      console.warn("[stripe] continuing anyway: STRIPE_CATALOG_ENFORCE is not set. " +
        "Confirm the Stripe prices, then set it to 1 to make this block.");
    }

    /* Founding members: annual checkouts carry the founding coupon while the
       offer is open (lib/founding.js). Never fails a checkout: if Stripe
       cannot be asked, the regular annual price is charged. */
    const foundingCoupon = annual ? await founding.couponForCheckout(stripe).catch(e => {
      console.error("[stripe] founding coupon unavailable:", e?.message || e);
      return null;
    }) : null;
    const metadata = { userId: String(req.session.userId), ...(foundingCoupon ? { founding: "1" } : {}) };
    const params = {
      mode: "subscription",
      payment_method_types: ["card"],
      payment_method_collection: PRODUCT_CONFIG.trial.requiresCard ? "always" : "if_required",
      line_items: [{ price: priceId, quantity: 1 }],
      subscription_data: { trial_period_days: PRODUCT_CONFIG.trial.days, metadata },
      success_url: `${APP_URL}/?upgraded=1`,
      cancel_url:  `${APP_URL}/pricing?checkout=cancelled`,
      client_reference_id: String(req.session.userId),
      metadata,
      allow_promotion_codes: PRODUCT_CONFIG.checkout.allowPromotionCodes,
    };
    if (foundingCoupon) {
      // Stripe takes either a set discount or the promotion-code box, not both.
      params.discounts = [{ coupon: foundingCoupon }];
      delete params.allow_promotion_codes;
    }
    if (user.stripe_customer_id) {
      params.customer = user.stripe_customer_id;
    } else {
      params.customer_email = user.email;
    }

    const checkoutSession = await stripe.checkout.sessions.create(params, {
      idempotencyKey: `checkout:${req.session.userId}:${annual ? "annual" : "monthly"}${foundingCoupon ? ":founding" : ""}:${Math.floor(Date.now() / (5 * 60 * 1000))}`,
    });
    track("checkout_started", {
      annual,
      plan: annual ? "annual" : "monthly",
      trialDays: PRODUCT_CONFIG.trial.days,
      promotionCodes: PRODUCT_CONFIG.checkout.allowPromotionCodes,
      founding: !!foundingCoupon,
    },
          req.sessionID, req.session.userId).catch(() => {});
    res.json({ url: checkoutSession.url });
  } catch (err) {
    console.error("Stripe checkout error:", err);
    res.status(500).json({ error: "Could not create checkout session." });
  }
});

// ============================================================
//  GET /api/offer — the founding-member offer, for the pricing page
// ============================================================
router.get("/offer", async (_req, res) => {
  const s = await founding.status(stripe);
  res.set("Cache-Control", "public, max-age=60");
  res.json({
    open: s.open, remaining: s.remaining, seats: s.seats, price: s.price, priceCents: s.priceCents,
    regular: s.regular, savePercent: s.savePercent, endsOn: s.endsOn, endsLabel: s.endsLabel,
  });
});

// ============================================================
//  POST /api/stripe/webhook
// ============================================================
router.post("/stripe/webhook", async (req, res) => {
  if (!stripe) return res.status(503).send("Not configured");
  const sig = req.headers["stripe-signature"];
  let event;
  try {
    event = stripe.webhooks.constructEvent(req.rawBody, sig, STRIPE_WEBHOOK_SECRET);
  } catch (err) {
    console.error("Webhook signature error:", err.message);
    return res.status(400).send("Webhook error: " + err.message);
  }

  try {
    const processed = await db.execute({
      sql: "SELECT 1 FROM stripe_events WHERE event_id = ? LIMIT 1",
      args: [event.id],
    });
    if (processed.rows.length) return res.json({ received: true, duplicate: true });

    switch (event.type) {
      case "checkout.session.completed": {
        const sess   = event.data.object;
        const subscriptionId = stripeId(sess.subscription);
        const customerId = stripeId(sess.customer);
        if (!subscriptionId) break;
        const sub    = await stripe.subscriptions.retrieve(subscriptionId);
        const email  = sess.customer_details?.email || sess.customer_email || await stripeCustomerEmail(customerId);
        const userId = await findUserIdForStripeEvent({
          userId: sess.metadata?.userId || sess.client_reference_id,
          customerId,
          subscriptionId,
          email,
        });
        if (!userId) {
          console.warn("[stripe] checkout completed could not be linked to a user", { customerId, subscriptionId, email });
          break;
        }
        const plan   = subscriptionStatusToPlan(sub.status);
        const trialEnd = sub.trial_end ? new Date(sub.trial_end * 1000).toISOString() : null;
        await db.execute({
          sql:  "UPDATE users SET plan=?, trial_ends_at=?, stripe_customer_id=?, stripe_subscription_id=? WHERE id=?",
          args: [plan, trialEnd, customerId || stripeId(sub.customer), subscriptionId, userId],
        });
        const isFounding = sess.metadata?.founding === "1";
        if (isFounding) {
          await db.execute({ sql: "UPDATE users SET founding_member = 1 WHERE id = ?", args: [userId] }).catch(() => {});
        }
        track("checkout_completed", { plan, trial: plan === "trial", founding: isFounding }, null, Number(userId)).catch(() => {});
        break;
      }
      case "customer.subscription.updated": {
        const sub = event.data.object;
        const customerId = stripeId(sub.customer);
        const userId = await findUserIdForStripeEvent({
          userId: sub.metadata?.userId,
          customerId,
          subscriptionId: sub.id,
          email: await stripeCustomerEmail(customerId),
        });
        if (!userId) {
          console.warn("[stripe] subscription update could not be linked to a user", { customerId, subscriptionId: sub.id });
          break;
        }
        const plan = subscriptionStatusToPlan(sub.status);
        const trialEnd = sub.trial_end ? new Date(sub.trial_end * 1000).toISOString() : null;
        await db.execute({
          sql: "UPDATE users SET plan=?, trial_ends_at=?, stripe_customer_id=?, stripe_subscription_id=? WHERE id=?",
          args: [plan, trialEnd, customerId, sub.id, userId],
        });
        track("subscription_updated", { status: sub.status, plan }, null, Number(userId)).catch(() => {});
        break;
      }
      case "customer.subscription.deleted": {
        const sub = event.data.object;
        const customerId = stripeId(sub.customer);
        const userId = await findUserIdForStripeEvent({
          userId: sub.metadata?.userId,
          customerId,
          subscriptionId: sub.id,
          email: await stripeCustomerEmail(customerId),
        });
        if (!userId) break;
        await db.execute({
          sql: "UPDATE users SET plan='free', trial_ends_at=NULL, stripe_customer_id=?, stripe_subscription_id=? WHERE id=?",
          args: [customerId, sub.id, userId],
        });
        track("subscription_cancelled", {}, null, Number(userId)).catch(() => {});
        break;
      }
      case "invoice.payment_failed": {
        // Stripe may retry a failed invoice while the subscription remains active
        // or past_due. Access is updated from customer.subscription.updated.
        const invoice = event.data.object;
        const customerId = stripeId(invoice.customer);
        // Newer Stripe API versions (2025+) moved this under parent.subscription_details.
        const subscriptionId = stripeId(invoice.subscription || invoice.parent?.subscription_details?.subscription);
        const userId = await findUserIdForStripeEvent({
          customerId,
          subscriptionId,
          email: await stripeCustomerEmail(customerId),
        });
        if (userId) track("payment_failed", {}, null, Number(userId)).catch(() => {});
        break;
      }
      default:
        console.log(`[stripe] unhandled webhook event: ${event.type}`);
    }
    await db.execute({
      sql: "INSERT OR IGNORE INTO stripe_events (event_id, event_type) VALUES (?, ?)",
      args: [event.id, event.type],
    });
  } catch (err) {
    console.error(`[stripe] webhook handler error on event ${event.type}:`, err);
    return res.status(500).json({ error: "Webhook processing failed." });
  }

  res.json({ received: true });
});

// ============================================================
//  POST /api/stripe/portal
// ============================================================
router.post("/stripe/portal", validateCsrf, async (req, res) => {
  if (!req.session.userId) return res.status(401).json({ error: "Login required." });
  if (!stripe)             return res.status(503).json({ error: "Payments not configured." });
  try {
    const r          = await db.execute({ sql: "SELECT stripe_customer_id FROM users WHERE id = ?", args: [req.session.userId] });
    const customerId = r.rows[0]?.stripe_customer_id;
    if (!customerId) return res.status(404).json({ error: "No subscription found." });
    const portalSession = await stripe.billingPortal.sessions.create({
      customer:   customerId,
      return_url: `${APP_URL}/`,
    });
    track("billing_portal_opened", {}, req.sessionID, req.session.userId).catch(() => {});
    res.json({ url: portalSession.url });
  } catch (err) {
    console.error("portal error:", err);
    res.status(500).json({ error: "Could not open the billing portal." });
  }
});

router.verifyCatalog = (options = {}) => verifyStripeCatalog({
  stripe,
  priceIds: { monthly: STRIPE_PRICE_MONTHLY, annual: STRIPE_PRICE_ANNUAL },
  ...options,
});

module.exports = router;
