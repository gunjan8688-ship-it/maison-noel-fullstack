# MAISON NOËL · Grand Winter Gala — Full-Stack Store ($3.99 USD)

Complete Node.js + Express + Stripe Checkout digital product storefront for the personalized animated **MAISON NOËL · Grand Winter Gala** Christmas greeting card (`1080×1920` PNG export).

## Folder Structure
```
maison-noel-fullstack/
├── server.js               # Express backend, Stripe Checkout, webhook verification & entitlement gating
├── package.json            # Dependencies & scripts
├── .env.example            # Test/Live mode Stripe environment template
├── .gitignore
├── data/                   # Runtime order storage (auto-created, never stores card data)
├── public/
│   ├── index.html          # Animated 9:16 card, Web Audio music, personalization & Buy Now ($3.99 USD)
│   ├── success.html        # Verified payment receipt & unlock page
│   └── cancel.html         # Payment cancelled/failed retry page
└── tests/
    └── server.test.js      # Automated backend security & route tests
```

## Quick Start
1. Install dependencies:
   ```bash
   npm install
   ```
2. Copy `.env.example` to `.env` and add your **Stripe Test Mode** keys:
   ```bash
   cp .env.example .env
   ```
3. Run the server:
   ```bash
   npm start
   ```
   Open `http://localhost:3000`.
4. Run automated tests:
   ```bash
   npm test
   ```

## Stripe Webhook Setup (Local Testing)
```bash
stripe listen --forward-to localhost:3000/api/webhooks/stripe
```
Paste the printed `whsec_...` into `STRIPE_TEST_WEBHOOK_SECRET` inside `.env`.

## Security Highlights
- **Fixed Server-Side Price:** `$3.99 USD` (`399` cents) is hardcoded in `server.js` — clients cannot alter it.
- **No Hardcoded Secrets:** All keys are loaded from `.env` with separate `STRIPE_MODE=test` / `live` keys.
- **Verified Unlock Only:** High-resolution `1080×1920` PNG download and sharing buttons stay locked until Stripe webhook / server verification confirms `payment_status === 'paid'`.
- **PCI-Safe:** No card numbers or CVVs are ever collected or stored on your server.
