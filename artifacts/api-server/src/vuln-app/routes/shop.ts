/**
 * VULNERABLE APP - SHOP / BUSINESS LOGIC VULNERABILITIES
 *
 * [VULN: PRICE-MANIP]   Price comes from hidden form field — tamper to pay $0 (Easy)
 * [VULN: COUPON-ABUSE]  Coupon code not atomically checked — race condition / reuse (Medium)
 * [VULN: RACE-COND]     Balance transfer vulnerable to race condition (Hard)
 * [VULN: CSRF]          All shop actions lack CSRF protection (Medium)
 */

import { Router, type Request, type Response } from "express";
import { getDb } from "../db.js";
import { layout } from "../layout.js";

const router = Router();

const PRODUCTS = [
  { id: 1, name: "Security Training Course", price: 199.99, description: "Advanced penetration testing course" },
  { id: 2, name: "VPN License (1 year)", price: 89.99, description: "Enterprise VPN subscription" },
  { id: 3, name: "Password Manager", price: 49.99, description: "Team password manager license" },
  { id: 4, name: "Firewall Appliance", price: 999.99, description: "Next-gen firewall hardware" },
];

function requireAuth(req: Request, res: Response): boolean {
  if (!(req.session as any).userId) {
    res.redirect("/?msg=Please+login+first");
    return false;
  }
  return true;
}

router.get("/shop", (req: Request, res: Response) => {
  if (!requireAuth(req, res)) return;
  const session = req.session as any;
  const user = { id: session.userId, username: session.username, role: session.role };
  const db = getDb();
  const balance = (db.prepare("SELECT amount FROM balances WHERE user_id = ?").get(session.userId) as any)?.amount ?? 0;

  const productCards = PRODUCTS.map(p => `
    <div class="col-md-6 mb-3">
      <div class="card h-100">
        <div class="card-body">
          <h5 class="card-title">${p.name}</h5>
          <p class="card-text text-muted">${p.description}</p>
          <p class="fw-bold text-success">$${p.price.toFixed(2)}</p>
          <!-- [VULN: CSRF] No CSRF token -->
          <form method="POST" action="/shop/buy">
            <input type="hidden" name="product_id" value="${p.id}">
            <input type="hidden" name="product_name" value="${p.name}">
            <!-- [VULN: PRICE-MANIP] Price comes from hidden field — change it to 0.01 in DevTools -->
            <input type="hidden" name="price" value="${p.price}">
            <div class="input-group input-group-sm mb-2">
              <span class="input-group-text text-danger" title="Vulnerable field">Price $</span>
              <input type="text" name="price_visible" class="form-control" value="${p.price}"
                style="max-width:80px" title="[VULN: PRICE-MANIP] This visible field is ignored; hidden price is used">
              <span class="input-group-text small text-danger">hidden used</span>
            </div>
            <button type="submit" class="btn btn-primary btn-sm">Buy Now</button>
          </form>
        </div>
      </div>
    </div>
  `).join("");

  const db2 = getDb();
  const orders = db2.prepare("SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC LIMIT 5").all(session.userId) as any[];
  const orderRows = orders.map(o => `
    <tr>
      <td>${o.item}</td>
      <td class="text-muted text-decoration-line-through">$${o.original_price?.toFixed(2)}</td>
      <td class="${o.paid_price < o.original_price ? "text-danger fw-bold" : ""}">$${o.paid_price?.toFixed(2)}</td>
      <td>${o.created_at}</td>
    </tr>
  `).join("");

  res.send(layout("Shop", `
    <div class="d-flex justify-content-between mb-3">
      <h2><i class="bi bi-cart-fill"></i> Company Store</h2>
      <span class="badge bg-success align-self-center fs-6">Balance: $${balance.toFixed(2)}</span>
    </div>

    <div class="alert alert-danger">
      <strong>[VULN: PRICE-MANIP]</strong> Product prices come from hidden form fields.
      Use browser DevTools or Burp Suite to modify the <code>price</code> hidden input before submitting.
      Try setting it to <code>0.01</code> or <code>-100</code>.
    </div>

    <div class="row mb-4">${productCards}</div>

    <div class="card mb-4">
      <div class="card-header"><strong>Apply Coupon</strong> <span class="vuln-badge">COUPON-ABUSE</span></div>
      <div class="card-body">
        <form method="POST" action="/shop/coupon" class="row g-2">
          <!-- [VULN: CSRF] No CSRF token -->
          <div class="col-md-6">
            <input type="text" name="code" class="form-control" placeholder="Enter coupon code">
            <div class="form-text">Try: SAVE10, DISCOUNT20, ADMIN50</div>
          </div>
          <div class="col-md-2">
            <input type="number" name="amount" class="form-control" value="100" placeholder="Order total">
          </div>
          <div class="col-md-4">
            <button type="submit" class="btn btn-success w-100">Apply Coupon</button>
          </div>
        </form>
        <div class="form-text text-danger mt-1">
          [VULN: COUPON-ABUSE] Coupons have max_uses=100 but check is non-atomic — concurrent requests bypass the limit.
        </div>
      </div>
    </div>

    <div class="card mb-4">
      <div class="card-header"><strong>Transfer Balance</strong> <span class="vuln-badge">RACE-COND</span></div>
      <div class="card-body">
        <form method="POST" action="/shop/transfer" class="row g-2">
          <!-- [VULN: CSRF] No CSRF token -->
          <!-- [VULN: RACE-COND] Balance checked and debited in two separate queries — race condition -->
          <div class="col-md-4">
            <input type="text" name="to_user" class="form-control" placeholder="Recipient username">
          </div>
          <div class="col-md-3">
            <input type="number" name="amount" class="form-control" placeholder="Amount" step="0.01">
          </div>
          <div class="col-md-5">
            <button type="submit" class="btn btn-warning w-100">Transfer</button>
          </div>
        </form>
        <div class="form-text text-danger mt-1">
          [VULN: RACE-COND] Balance check and debit are separate queries. Send concurrent requests to transfer more than available balance.
        </div>
      </div>
    </div>

    ${orders.length > 0 ? `
    <div class="card">
      <div class="card-header"><strong>Recent Orders</strong></div>
      <div class="card-body p-0">
        <table class="table table-sm mb-0">
          <thead class="table-secondary">
            <tr><th>Item</th><th>Original Price</th><th>Paid</th><th>Time</th></tr>
          </thead>
          <tbody>${orderRows}</tbody>
        </table>
      </div>
    </div>
    ` : ""}
  `, user));
});

// ─── BUY ─────────────────────────────────────────────────────────────────────

router.post("/shop/buy", (req: Request, res: Response): void => {
  if (!requireAuth(req, res)) return;
  const session = req.session as any;

  // [VULN: PRICE-MANIP] Price accepted directly from POST body without server-side verification
  const productName = req.body.product_name;
  const productId = parseInt(req.body.product_id);
  const paidPrice = parseFloat(req.body.price); // ← VULNERABLE: client-controlled value

  const realProduct = PRODUCTS.find(p => p.id === productId);
  const originalPrice = realProduct?.price ?? paidPrice;

  const db = getDb();
  const balance = (db.prepare("SELECT amount FROM balances WHERE user_id = ?").get(session.userId) as any)?.amount ?? 0;

  if (balance < paidPrice && paidPrice > 0) {
    const user = { id: session.userId, username: session.username, role: session.role };
    res.send(layout("Insufficient Funds", `
      <div class="alert alert-danger">Insufficient balance. You have $${balance.toFixed(2)}, need $${paidPrice.toFixed(2)}.</div>
      <a href="/shop" class="btn btn-secondary">Back to Shop</a>
    `, user)); return;
  }

  db.prepare("UPDATE balances SET amount = amount - ? WHERE user_id = ?").run(Math.max(paidPrice, 0), session.userId);
  db.prepare("INSERT INTO orders (user_id, item, original_price, paid_price) VALUES (?, ?, ?, ?)").run(
    session.userId, productName, originalPrice, paidPrice
  );

  const wasTampered = paidPrice < originalPrice;
  const user = { id: session.userId, username: session.username, role: session.role };
  res.send(layout("Purchase Complete", `
    <div class="alert alert-${wasTampered ? "danger" : "success"}">
      <h4>${wasTampered ? "⚠ Price Manipulation Successful!" : "✓ Purchase Complete"}</h4>
      <p>Item: <strong>${productName}</strong></p>
      <p>Original price: <strong>$${originalPrice.toFixed(2)}</strong></p>
      <p>You paid: <strong class="${wasTampered ? "text-danger" : ""}">$${paidPrice.toFixed(2)}</strong></p>
      ${wasTampered ? `<p><strong>[VULN: PRICE-MANIP]</strong> You saved $${(originalPrice - paidPrice).toFixed(2)} by manipulating the hidden price field!</p>` : ""}
    </div>
    <a href="/shop" class="btn btn-primary">Back to Shop</a>
  `, user));
});

// ─── COUPON ───────────────────────────────────────────────────────────────────

router.post("/shop/coupon", (req: Request, res: Response): void => {
  if (!requireAuth(req, res)) return;
  const session = req.session as any;
  const user = { id: session.userId, username: session.username, role: session.role };
  const { code, amount } = req.body;
  const orderAmount = parseFloat(amount) || 100;
  const db = getDb();

  // [VULN: COUPON-ABUSE] Non-atomic: SELECT then UPDATE — concurrent requests can use same coupon multiple times
  const coupon = db.prepare("SELECT * FROM coupons WHERE code = ?").get(code) as any;
  if (!coupon) {
    res.send(layout("Coupon", `<div class="alert alert-danger">Invalid coupon code.</div><a href="/shop" class="btn btn-secondary">Back</a>`, user)); return;
  }

  if (coupon.used_count >= coupon.max_uses) {
    res.send(layout("Coupon", `
      <div class="alert alert-warning">Coupon already used max times (${coupon.max_uses}).</div>
      <div class="alert alert-info"><strong>[VULN: COUPON-ABUSE]</strong>
        Send concurrent requests before the counter increments to reuse this coupon!</div>
      <a href="/shop" class="btn btn-secondary">Back</a>
    `, user)); return;
  }

  // Non-atomic: gap between check and update allows race condition
  const saving = (orderAmount * coupon.discount) / 100;
  db.prepare("UPDATE coupons SET used_count = used_count + 1 WHERE id = ?").run(coupon.id);

  res.send(layout("Coupon Applied", `
    <div class="alert alert-success">
      Coupon <strong>${code}</strong> applied! Saved $${saving.toFixed(2)} (${coupon.discount}% off $${orderAmount})
    </div>
    <div class="alert alert-warning">
      <strong>[VULN: COUPON-ABUSE]</strong> To abuse: send multiple concurrent POST requests to /shop/coupon
      with the same code before the counter increments. Use tools like <code>curl &amp; curl &amp; curl</code>
      or a Burp Suite Intruder with multiple threads.
    </div>
    <a href="/shop" class="btn btn-primary">Back to Shop</a>
  `, user));
});

// ─── BALANCE TRANSFER ────────────────────────────────────────────────────────

router.post("/shop/transfer", (req: Request, res: Response): void => {
  if (!requireAuth(req, res)) return;
  const session = req.session as any;
  const user = { id: session.userId, username: session.username, role: session.role };
  const toUser = req.body.to_user;
  const amount = parseFloat(req.body.amount);
  const db = getDb();

  // [VULN: RACE-COND] Balance check and debit happen separately — no transaction/locking
  const fromBalance = (db.prepare("SELECT amount FROM balances WHERE user_id = ?").get(session.userId) as any)?.amount ?? 0;

  if (amount <= 0 || amount > fromBalance) {
    res.send(layout("Transfer", `
      <div class="alert alert-danger">Invalid amount. Balance: $${fromBalance.toFixed(2)}</div>
      <a href="/shop" class="btn btn-secondary">Back</a>
    `, user)); return;
  }

  const recipient = db.prepare("SELECT * FROM users WHERE username = ?").get(toUser) as any;
  if (!recipient) {
    res.send(layout("Transfer", `<div class="alert alert-danger">User not found.</div><a href="/shop" class="btn btn-secondary">Back</a>`, user)); return;
  }

  // [VULN: RACE-COND] No atomic transaction — two concurrent requests can both pass the balance check
  db.prepare("UPDATE balances SET amount = amount - ? WHERE user_id = ?").run(amount, session.userId);
  db.prepare("INSERT OR IGNORE INTO balances (user_id, amount) VALUES (?, 0)").run(recipient.id);
  db.prepare("UPDATE balances SET amount = amount + ? WHERE user_id = ?").run(amount, recipient.id);

  res.send(layout("Transfer Complete", `
    <div class="alert alert-success">
      Transferred $${amount.toFixed(2)} to ${toUser}.
    </div>
    <div class="alert alert-warning">
      <strong>[VULN: RACE-COND]</strong> Send two concurrent POST requests to /shop/transfer with the
      same amount. Both may pass the balance check before either debit executes,
      effectively transferring 2x your balance.
    </div>
    <a href="/shop" class="btn btn-primary">Back to Shop</a>
  `, user));
});

export default router;
