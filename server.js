require('dotenv').config();
const express = require('express');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');

const app = express();
const PORT = process.env.PORT || 3000;
const BASE_URL = (process.env.BASE_URL || `http://localhost:${PORT}`).replace(/\/$/, '');

// Hard-locked $3.99 USD product pricing (never trusted from client)
const PRODUCT_PRICE_USD = '3.99';
const PRODUCT_PRICE_CENTS = 399;
const PRODUCT_CURRENCY = 'USD';

const ACTIVE_PROVIDER = (process.env.PAYMENT_PROVIDER || 'razorpay').toLowerCase() === 'paypal'
  ? 'paypal'
  : 'razorpay';

const RAZORPAY_ENV = (process.env.RAZORPAY_ENV || 'test').toLowerCase();
const RAZORPAY_KEY_ID = process.env.RAZORPAY_KEY_ID || '';
const RAZORPAY_KEY_SECRET = process.env.RAZORPAY_KEY_SECRET || '';
const RAZORPAY_WEBHOOK_SECRET = process.env.RAZORPAY_WEBHOOK_SECRET || '';

const PAYPAL_ENV = (process.env.PAYPAL_ENV || 'sandbox').toLowerCase() === 'live' ? 'live' : 'sandbox';
const PAYPAL_CLIENT_ID = process.env.PAYPAL_CLIENT_ID || '';
const PAYPAL_CLIENT_SECRET = process.env.PAYPAL_CLIENT_SECRET || '';
const PAYPAL_WEBHOOK_ID = process.env.PAYPAL_WEBHOOK_ID || '';

const DOWNLOAD_TOKEN_SECRET = process.env.DOWNLOAD_TOKEN_SECRET || crypto.randomBytes(32).toString('hex');

const DATA_DIR = path.join(__dirname, 'data');
const ORDERS_FILE = path.join(DATA_DIR, 'orders.json');
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
if (!fs.existsSync(ORDERS_FILE)) fs.writeFileSync(ORDERS_FILE, JSON.stringify({}, null, 2), 'utf8');

function readOrders() {
  try {
    return JSON.parse(fs.readFileSync(ORDERS_FILE, 'utf8'));
  } catch {
    return {};
  }
}

function writeOrders(orders) {
  fs.writeFileSync(ORDERS_FILE, JSON.stringify(orders, null, 2), 'utf8');
}

function sanitizeText(value, maxLen = 180) {
  if (typeof value !== 'string') return '';
  return value.replace(/[<>]/g, '').trim().slice(0, maxLen);
}

async function notifyTelegramSale(order) {
  const { TELEGRAM_BOT_TOKEN: token, TELEGRAM_CHAT_ID: chatId } = process.env;
  if (!token || !chatId) {
    console.warn('Telegram alert skipped: TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID is missing.');
    return;
  }

  const amount = order.amount ?? (order.amountCents ? (order.amountCents / 100).toFixed(2) : PRODUCT_PRICE_USD);
  const currency = order.currency || PRODUCT_CURRENCY;

  const text =
    `🎄 *MAISON NOËL Sale Verified*\n` +
    `• Provider: ${order.provider}\n` +
    `• Order: \`${order.orderId}\`\n` +
    `• Ref: \`${order.paymentRef || ''}\`\n` +
    `• Amount: ${amount} ${currency}`.trim();

  try {
    const res = await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chat_id: chatId, text, parse_mode: 'Markdown' })
    });
    if (!res.ok) {
      const errText = await res.text();
      console.error('Telegram API error:', res.status, errText);
    }
  } catch (err) {
    console.error('Telegram send failed:', err.message);
  }
}

function signEntitlementToken(orderId, referenceId, provider) {
  const payload = `${orderId}:${referenceId}:${provider}`;
  const sig = crypto.createHmac('sha256', DOWNLOAD_TOKEN_SECRET).update(payload).digest('hex');
  return `${orderId}.${sig}`;
}

function verifyEntitlementToken(token, referenceId) {
  if (!token || typeof token !== 'string' || !token.includes('.')) return null;
  const [orderId, providedSig] = token.split('.');
  const orders = readOrders();
  const order = orders[orderId];
  if (!order || order.status !== 'paid') return null;
  if (referenceId && order.paymentRef !== referenceId) return null;
  const expectedPayload = `${orderId}:${order.paymentRef}:${order.provider}`;
  const expectedSig = crypto.createHmac('sha256', DOWNLOAD_TOKEN_SECRET).update(expectedPayload).digest('hex');
  if (providedSig.length !== expectedSig.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(providedSig), Buffer.from(expectedSig))) return null;
  return order;
}

app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors({ origin: true }));

// Razorpay webhook MUST use raw body for signature verification
app.post('/api/webhooks/razorpay', express.raw({ type: 'application/json' }), async (req, res) => {
  if (!RAZORPAY_WEBHOOK_SECRET) {
    return res.status(503).json({ error: 'Razorpay webhook secret is not configured.' });
  }
  const signature = req.headers['x-razorpay-signature'];
  if (!signature || typeof signature !== 'string') {
    return res.status(400).json({ error: 'Missing x-razorpay-signature header.' });
  }
  const expected = crypto
    .createHmac('sha256', RAZORPAY_WEBHOOK_SECRET)
    .update(req.body)
    .digest('hex');
  if (signature.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected))) {
    return res.status(400).json({ error: 'Invalid Razorpay webhook signature.' });
  }

  let event;
  try {
    event = JSON.parse(req.body.toString('utf8'));
  } catch {
    return res.status(400).json({ error: 'Invalid JSON payload.' });
  }

  const orderId = event?.payload?.payment?.entity?.notes?.orderId || event?.payload?.order?.entity?.notes?.orderId;
  if (orderId && (event.event === 'payment.captured' || event.event === 'order.paid')) {
    const orders = readOrders();
    if (orders[orderId]) {
      const wasAlreadyPaid = orders[orderId].status === 'paid';
      orders[orderId].status = 'paid';
      orders[orderId].paidAt = orders[orderId].paidAt || new Date().toISOString();
      orders[orderId].paymentRef = event?.payload?.payment?.entity?.id || orders[orderId].paymentRef || orderId;
      writeOrders(orders);
      if (!wasAlreadyPaid) {
        await notifyTelegramSale(orders[orderId]);
      }
    }
  }
  res.json({ received: true });
});

app.use(express.json({ limit: '1mb' }));
app.use('/api/', rateLimit({ windowMs: 15 * 60 * 1000, max: 100, standardHeaders: true, legacyHeaders: false }));

app.get('/api/config', (req, res) => {
  res.json({
    activeProvider: ACTIVE_PROVIDER,
    currency: PRODUCT_CURRENCY,
    priceCents: PRODUCT_PRICE_CENTS,
    priceFormatted: '$3.99 USD',
    razorpay: {
      env: RAZORPAY_ENV,
      keyId: RAZORPAY_KEY_ID,
      configured: Boolean(RAZORPAY_KEY_ID && RAZORPAY_KEY_SECRET)
    },
    paypal: {
      env: PAYPAL_ENV,
      configured: Boolean(PAYPAL_CLIENT_ID && PAYPAL_CLIENT_SECRET)
    }
  });
});

// ---------------- RAZORPAY ROUTES ----------------
app.post('/api/razorpay/create-order', async (req, res) => {
  try {
    if (!RAZORPAY_KEY_ID || !RAZORPAY_KEY_SECRET) {
      return res.status(503).json({ error: 'Razorpay keys are not configured in .env.' });
    }
    const personalization = {
      brandTitle: sanitizeText(req.body?.brandTitle, 60) || 'MAISON NOËL · WINTER GALA',
      recipientName: sanitizeText(req.body?.recipientName, 80) || 'Sophia & Daniel',
      message: sanitizeText(req.body?.message, 180) || 'Wishing you a magical Christmas night beneath the golden moon.',
      senderName: sanitizeText(req.body?.senderName, 80) || 'Alexander Cole'
    };
    const orderId = `MN-RZP-${Date.now()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;

    const auth = Buffer.from(`${RAZORPAY_KEY_ID}:${RAZORPAY_KEY_SECRET}`).toString('base64');
    const rzpRes = await fetch('https://api.razorpay.com/v1/orders', {
      method: 'POST',
      headers: {
        Authorization: `Basic ${auth}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        amount: PRODUCT_PRICE_CENTS, // 399 cents = $3.99
        currency: PRODUCT_CURRENCY,
        receipt: orderId,
        notes: { orderId, recipientName: personalization.recipientName }
      })
    });
    const rzpOrder = await rzpRes.json();
    if (!rzpRes.ok || !rzpOrder.id) {
      return res.status(502).json({ error: rzpOrder?.error?.description || 'Failed to create Razorpay order.' });
    }

    const orders = readOrders();
    orders[orderId] = {
      orderId,
      provider: 'razorpay',
      env: RAZORPAY_ENV,
      razorpayOrderId: rzpOrder.id,
      paymentRef: rzpOrder.id,
      status: 'pending',
      amountCents: PRODUCT_PRICE_CENTS,
      currency: PRODUCT_CURRENCY,
      personalization,
      createdAt: new Date().toISOString()
    };
    writeOrders(orders);

    res.json({
      orderId,
      keyId: RAZORPAY_KEY_ID,
      razorpayOrderId: rzpOrder.id,
      amount: PRODUCT_PRICE_CENTS,
      currency: PRODUCT_CURRENCY
    });
  } catch (err) {
    console.error('Razorpay create-order error:', err.message);
    res.status(500).json({ error: 'Unable to initialize Razorpay order.' });
  }
});

app.post('/api/razorpay/verify', async (req, res) => {
  const { orderId, razorpay_order_id, razorpay_payment_id, razorpay_signature } = req.body || {};
  if (!orderId || !razorpay_order_id || !razorpay_payment_id || !razorpay_signature) {
    return res.status(400).json({ verified: false, error: 'Missing Razorpay verification fields.' });
  }
  const orders = readOrders();
  const order = orders[orderId];
  if (!order || order.razorpayOrderId !== razorpay_order_id) {
    return res.status(404).json({ verified: false, error: 'Order not found.' });
  }
  const expectedSig = crypto
    .createHmac('sha256', RAZORPAY_KEY_SECRET)
    .update(`${razorpay_order_id}|${razorpay_payment_id}`)
    .digest('hex');

  if (expectedSig.length !== razorpay_signature.length ||
      !crypto.timingSafeEqual(Buffer.from(expectedSig), Buffer.from(razorpay_signature))) {
    return res.status(400).json({ verified: false, error: 'Invalid payment signature.' });
  }

  const wasAlreadyPaid = order.status === 'paid';
  order.status = 'paid';
  order.paymentRef = razorpay_payment_id;
  order.paidAt = order.paidAt || new Date().toISOString();
  writeOrders(orders);

  if (!wasAlreadyPaid) {
    await notifyTelegramSale(order);
  }

  const unlockToken = signEntitlementToken(order.orderId, order.paymentRef, 'razorpay');
  res.json({
    verified: true,
    orderId: order.orderId,
    provider: 'razorpay',
    paymentRef: order.paymentRef,
    amountFormatted: '$3.99 USD',
    unlockToken
  });
});

// ---------------- PAYPAL ROUTES ----------------
async function getPayPalAccessToken() {
  const base = PAYPAL_ENV === 'live' ? 'https://api-m.paypal.com' : 'https://api-m.sandbox.paypal.com';
  const auth = Buffer.from(`${PAYPAL_CLIENT_ID}:${PAYPAL_CLIENT_SECRET}`).toString('base64');
  const tokenRes = await fetch(`${base}/v1/oauth2/token`, {
    method: 'POST',
    headers: {
      Authorization: `Basic ${auth}`,
      'Content-Type': 'application/x-www-form-urlencoded'
    },
    body: 'grant_type=client_credentials'
  });
  const tokenData = await tokenRes.json();
  if (!tokenRes.ok || !tokenData.access_token) {
    throw new Error('Failed to authenticate with PayPal.');
  }
  return { base, accessToken: tokenData.access_token };
}

app.post('/api/paypal/create-order', async (req, res) => {
  try {
    if (!PAYPAL_CLIENT_ID || !PAYPAL_CLIENT_SECRET) {
      return res.status(503).json({ error: 'PayPal credentials are not configured in .env.' });
    }
    const personalization = {
      brandTitle: sanitizeText(req.body?.brandTitle, 60) || 'MAISON NOËL · WINTER GALA',
      recipientName: sanitizeText(req.body?.recipientName, 80) || 'Sophia & Daniel',
      message: sanitizeText(req.body?.message, 180) || 'Wishing you a magical Christmas night beneath the golden moon.',
      senderName: sanitizeText(req.body?.senderName, 80) || 'Alexander Cole'
    };
    const orderId = `MN-PP-${Date.now()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;

    const { base, accessToken } = await getPayPalAccessToken();
    const ppRes = await fetch(`${base}/v2/checkout/orders`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        intent: 'CAPTURE',
        purchase_units: [
          {
            reference_id: orderId,
            description: 'MAISON NOËL · Winter Gala Card (1080×1920)',
            amount: { currency_code: PRODUCT_CURRENCY, value: PRODUCT_PRICE_USD }
          }
        ],
        application_context: {
          return_url: `${BASE_URL}/success.html?provider=paypal&order_id=${encodeURIComponent(orderId)}`,
          cancel_url: `${BASE_URL}/cancel.html?provider=paypal&order_id=${encodeURIComponent(orderId)}`
        }
      })
    });
    const ppOrder = await ppRes.json();
    const approveLink = (ppOrder.links || []).find(l => l.rel === 'approve')?.href;
    if (!ppRes.ok || !ppOrder.id || !approveLink) {
      return res.status(502).json({ error: 'Failed to create PayPal order.' });
    }

    const orders = readOrders();
    orders[orderId] = {
      orderId,
      provider: 'paypal',
      env: PAYPAL_ENV,
      paypalOrderId: ppOrder.id,
      paymentRef: ppOrder.id,
      status: 'pending',
      amountCents: PRODUCT_PRICE_CENTS,
      currency: PRODUCT_CURRENCY,
      personalization,
      createdAt: new Date().toISOString()
    };
    writeOrders(orders);

    res.json({ orderId, paypalOrderId: ppOrder.id, approveUrl: approveLink });
  } catch (err) {
    console.error('PayPal create-order error:', err.message);
    res.status(500).json({ error: err.message || 'Unable to start PayPal checkout.' });
  }
});

app.post('/api/paypal/capture-order', async (req, res) => {
  try {
    const orderId = sanitizeText(req.body?.orderId, 100);
    const token = sanitizeText(req.body?.token, 120);
    const orders = readOrders();
    const order = orders[orderId];
    if (!order || order.provider !== 'paypal') {
      return res.status(404).json({ verified: false, error: 'PayPal order not found.' });
    }
    const paypalOrderId = token || order.paypalOrderId;

    const { base, accessToken } = await getPayPalAccessToken();
    const capRes = await fetch(`${base}/v2/checkout/orders/${encodeURIComponent(paypalOrderId)}/capture`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': 'application/json'
      }
    });
    const capData = await capRes.json();
    const capture = capData?.purchase_units?.[0]?.payments?.captures?.[0];
    if (
      !capRes.ok ||
      capData.status !== 'COMPLETED' ||
      !capture ||
      capture.amount?.currency_code !== 'USD' ||
      capture.amount?.value !== PRODUCT_PRICE_USD
    ) {
      return res.status(402).json({ verified: false, error: 'PayPal payment not completed for $3.99 USD.' });
    }

    const wasAlreadyPaid = order.status === 'paid';
    order.status = 'paid';
    order.paymentRef = capture.id;
    order.paidAt = order.paidAt || new Date().toISOString();
    writeOrders(orders);

    if (!wasAlreadyPaid) {
      await notifyTelegramSale(order);
    }

    const unlockToken = signEntitlementToken(order.orderId, order.paymentRef, 'paypal');
    res.json({
      verified: true,
      orderId: order.orderId,
      provider: 'paypal',
      paymentRef: order.paymentRef,
      amountFormatted: '$3.99 USD',
      unlockToken
    });
  } catch (err) {
    console.error('PayPal capture error:', err.message);
    res.status(500).json({ verified: false, error: 'Failed to capture PayPal payment.' });
  }
});

// ---------------- VERIFY & DOWNLOAD ENTITLEMENT ----------------
app.get('/api/orders/verify', (req, res) => {
  const orderId = sanitizeText(req.query.order_id, 100);
  const paymentRef = sanitizeText(req.query.payment_ref, 120);
  const orders = readOrders();
  const order = orders[orderId];
  if (!order || order.status !== 'paid') {
    return res.status(402).json({ verified: false, error: 'Payment not verified.' });
  }
  const ref = paymentRef || order.paymentRef;
  const unlockToken = signEntitlementToken(order.orderId, ref, order.provider);
  res.json({
    verified: true,
    orderId: order.orderId,
    provider: order.provider,
    paymentRef: ref,
    amountFormatted: '$3.99 USD',
    unlockToken
  });
});

app.post('/api/download/authorize', (req, res) => {
  const { unlockToken, paymentRef } = req.body || {};
  const order = verifyEntitlementToken(unlockToken, paymentRef);
  if (!order) {
    return res.status(403).json({ authorized: false, error: 'Download locked. Verified payment required.' });
  }
  res.json({ authorized: true, orderId: order.orderId, provider: order.provider });
});

// Allow search engines to crawl public pages
app.get('/robots.txt', (req, res) => {
  res.type('text/plain');
  res.send(`User-agent: *\nAllow: /\nSitemap: ${BASE_URL}/sitemap.xml\n`);
});

// Basic XML sitemap for Search Console
app.get('/sitemap.xml', (req, res) => {
  res.type('application/xml');
  res.send(
    `<?xml version="1.0" encoding="UTF-8"?>\n` +
    `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n` +
    `  <url><loc>${BASE_URL}/</loc><changefreq>weekly</changefreq><priority>1.0</priority></url>\n` +
    `</urlset>`
  );
});

app.use(express.static(path.join(__dirname, 'public')));

app.get('/health', (req, res) => {
  res.json({ ok: true, provider: ACTIVE_PROVIDER, priceCents: PRODUCT_PRICE_CENTS });
});

app.use((req, res) => {
  if (req.path.startsWith('/api/')) return res.status(404).json({ error: 'Endpoint not found.' });
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`MAISON NOËL store running on ${BASE_URL} [provider=${ACTIVE_PROVIDER}, price=$3.99 USD]`);
  });
}

module.exports = app;
