const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const app = require('../server');

let server;
let baseUrl;

test.before(async () => {
  server = http.createServer(app);
  await new Promise(resolve => server.listen(0, resolve));
  const { port } = server.address();
  baseUrl = `http://127.0.0.1:${port}`;
});

test.after(() => {
  server.close();
});

test('GET /health returns ok with fixed $3.99 (399 cents) price', async () => {
  const res = await fetch(`${baseUrl}/health`);
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.ok, true);
  assert.equal(data.priceCents, 399);
});

test('GET /api/config never exposes secret keys and shows $3.99 USD', async () => {
  const res = await fetch(`${baseUrl}/api/config`);
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.currency, 'USD');
  assert.equal(data.priceCents, 399);
  assert.equal(data.priceFormatted, '$3.99 USD');
  assert.equal('secretKey' in data, false);
});

test('GET /api/orders/verify rejects missing order_id', async () => {
  const res = await fetch(`${baseUrl}/api/orders/verify`);
  assert.ok([400, 402].includes(res.status));
  const data = await res.json();
  assert.equal(data.verified, false);
});

test('POST /api/download/authorize blocks unverified tokens', async () => {
  const res = await fetch(`${baseUrl}/api/download/authorize`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ unlockToken: 'fake.token', paymentRef: 'pay_fake' })
  });
  assert.equal(res.status, 403);
  const data = await res.json();
  assert.equal(data.authorized, false);
});

test('POST /api/webhooks/razorpay rejects unsigned requests', async () => {
  const res = await fetch(`${baseUrl}/api/webhooks/razorpay`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ event: 'payment.captured' })
  });
  assert.ok([400, 503].includes(res.status));
});

test('Static pages /, /success.html, /cancel.html load properly', async () => {
  for (const route of ['/', '/success.html', '/cancel.html']) {
    const res = await fetch(`${baseUrl}${route}`);
    assert.equal(res.status, 200, `${route} should return 200`);
  }
});