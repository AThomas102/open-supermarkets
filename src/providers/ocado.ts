import axios, { AxiosInstance } from 'axios';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import * as readline from 'readline';
import { GroceryProvider, Product, Basket, BasketItem, DeliverySlot, Order, SearchOptions } from './types';
import { perUnit, sumKnown, toPrice, toStock } from './normalise';

/**
 * Ocado provider — rebuilt 2026-07 against Ocado's current internal web-app
 * JSON API (the old `/api/search/v1/*` / `/api/trolley/v1/*` REST endpoints
 * were removed when Ocado became a client-side SPA — see issue #5).
 *
 * Verified live endpoints (all relative to https://www.ocado.com):
 *   GET  /api/cart/v1/carts/active?cartProductSorting=CATEGORIES   read trolley
 *   POST /api/cart/v1/carts/active/apply-quantity?...              write trolley
 *        body: [{ productId: "<uuid>", quantity: <DELTA> }]
 *        — quantity is a DELTA: +N adds, -N removes, 0 is a silent no-op.
 *        To delete a line entirely send -currentQty.
 *   PUT  /api/webproductpagews/v6/products                         product info
 *        body: ["<uuid>", ...] (batch) — name, price, available, ratingSummary
 *
 * Auth model:
 *   - Session cookies (Playwright login or cookie import) sent as Cookie header.
 *   - Writes additionally require header `x-csrf-token`. The token is embedded
 *     in every page's HTML initial-state blob: "csrf":{"token":"..."}.
 *     It is session-scoped and reusable; on 403 re-scrape once and retry.
 *   - Plain HTTP works — no browser/WAF dance needed once you hold cookies.
 *
 * Product identity: the API addresses products by UUID (`productId`), NOT the
 * numeric SKU in /products/slug/<sku> URLs. Search returns UUIDs; use those
 * for all basket operations.
 *
 * Not yet reverse-engineered (contributions welcome): slot booking and
 * checkout — booking sits behind AWS WAF bot detection. Those two methods
 * throw a clear error; everything else (search, browse, favourites, basket,
 * slots, orders, regulars) works.
 */

const BASE_URL = 'https://www.ocado.com';
const CART_URL = '/api/cart/v1/carts/active?cartProductSorting=CATEGORIES';
const APPLY_QTY_URL = '/api/cart/v1/carts/active/apply-quantity?cartProductSorting=CATEGORIES';
const PRODUCTS_URL = '/api/webproductpagews/v6/products';

const SESSION_DIR = path.join(os.homedir(), '.ocado');
const SESSION_FILE = path.join(SESSION_DIR, 'session.json');

// Meal-plan host-OS User-Agent: match the machine replaying imported cookies
// (Windows Chrome cookies under a Mac UA trip Ocado more often).
const USER_AGENT =
  process.platform === 'win32'
    ? 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
    : process.platform === 'linux'
      ? 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
      : 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

const NOT_IMPLEMENTED_YET =
  'Ocado slot booking and checkout have not been reverse-engineered ' +
  '(capturing them requires performing a real booking). Everything else ' +
  'works: login, search, browse, favourites, basket, slots, orders.';

interface OcadoSession {
  cookies: any[];
  savedAt: string;
}

function ask(question: string): Promise<string> {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  return new Promise(resolve => {
    rl.question(question, answer => {
      rl.close();
      resolve(answer.trim());
    });
  });
}

function num(v: any): number | undefined {
  if (v === null || v === undefined) return undefined;
  const n = parseFloat(String(v));
  return Number.isNaN(n) ? undefined : n;
}

/**
 * Extract the `productEntities` blob embedded in server-rendered Ocado pages
 * (`"productEntities":{<uuid>:{...}}`) via balanced-brace scanning — the blob
 * is raw JSON inside HTML, so a single regex can't safely bound it.
 */
export function extractProductEntities(html: string): Record<string, any> {
  const marker = '"productEntities":{';
  const i = html.indexOf(marker);
  if (i < 0) return {};
  const start = i + marker.length - 1; // index of the opening '{'
  let depth = 0;
  let end = -1;
  for (let j = start; j < html.length; j++) {
    const c = html[j];
    if (c === '{') depth++;
    else if (c === '}') {
      depth--;
      if (depth === 0) { end = j; break; }
    }
  }
  if (end < 0) return {};
  try {
    return JSON.parse(html.slice(start, end + 1));
  } catch {
    return {};
  }
}

/** Fresh CSRF token scraped from any ocado.com page's HTML. */
function scrapeCsrf(html: string): string | null {
  const m = /"csrf":\{"token":"([^"]+)"/.exec(html);
  return m ? m[1] : null;
}

/** Stable message when Ocado HTML/API is a WAF challenge or dead session. */
export const OCADO_WAF_OR_SESSION_MESSAGE =
  'Ocado returned a page with no product data — AWS WAF challenge or expired session. ' +
  'Run `groc --provider ocado login` or `import-session --file <cookies.json>`.';

/**
 * Return true when `id` is an Ocado productsInfo / basket UUID.
 *
 * Numeric retailer SKUs from `/products/…-<sku>` URLs are not accepted by
 * productsInfo (HTTP 400 for the whole PUT if any id is invalid).
 */
export function isOcadoProductsInfoUid(id: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(
    String(id || '').trim(),
  );
}

/**
 * Pull the primary product object from a product-page HTML blob.
 *
 * PDPs embed the listing under `window.__QUERY_INITIAL_STATE__` as
 * `queries[].state.data.product` (productId UUID + retailerProductId SKU).
 * That is separate from the smaller `productEntities` carousel blob.
 */
export function extractPdpProduct(html: string): {
  productId: string
  retailerProductId: string
  name?: string
  packSizeDescription?: string
  priceAmount?: string
  imageUrl?: string
  categoryPath?: string[]
} | null {
  const body = String(html || '')
  const m =
    /"product":\{"productId":"([0-9a-f-]{36})","retailerProductId":"(\d+)"(?:,|"type")/.exec(
      body,
    )
  if (!m) return null
  const productId = m[1]!
  const retailerProductId = m[2]!
  const at = m.index ?? body.indexOf(`"productId":"${productId}"`)
  const window = body.slice(at, at + 2500)
  const name = /"name":"([^"]+)"/.exec(window)?.[1]
  const packSizeDescription = /"packSizeDescription":"([^"]*)"/.exec(window)?.[1]
  // A deal lives in promoPrice; price is the pre-deal shelf price.
  const priceAmount = /"promoPrice":\{"amount":"([^"]+)"/.exec(window)?.[1]
    ?? /"price":\{"amount":"([^"]+)"/.exec(window)?.[1]
  // Current PDPs embed `"image":{"src":…}` with JSON-escaped (backslash-u002F) slashes.
  const imagePath = (
    /"imageUrl":"([^"]+)"/.exec(window)?.[1]
    || /"image":\{"src":"([^"]+)"/.exec(window)?.[1]
    || /"url":"(\/product_images\/[^"]+)"/.exec(window)?.[1]
  )?.replace(/\\u002F/gi, '/')
  return {
    productId,
    retailerProductId,
    name,
    packSizeDescription,
    priceAmount,
    imageUrl: imagePath
      ? (imagePath.startsWith('http') ? imagePath : `${BASE_URL}${imagePath}`)
      : undefined,
    categoryPath: pdpCategoryPath(body, at),
  }
}

/** The product's `categoryPath` list, read after the product block in a PDP blob. */
function pdpCategoryPath(body: string, from: number): string[] | undefined {
  const m = /"categoryPath":(\[[^\]]*\])/.exec((body.slice(from, from + 60000).split('"productId":"')[1] ?? ''));
  if (!m) return undefined;
  try {
    return categoryPathOf(JSON.parse(m[1]));
  } catch {
    return undefined;
  }
}

/** Turn a full Ocado product URL into a site path for the HTML client. */
export function ocadoProductUrlPath(productUrl: string): string {
  const raw = String(productUrl || '').trim()
  if (!raw) return ''
  try {
    const u = new URL(raw)
    return `${u.pathname}${u.search}`.replace(/\/$/, '') || u.pathname
  } catch {
    return raw.startsWith('/') ? raw.replace(/\/$/, '') : ''
  }
}

/**
 * Return true when an Ocado HTML response is a bot challenge / login wall.
 *
 * Prefer productEntities: real search/listing/PDP HTML embeds that blob even
 * for zero hits. Challenge pages never do. Successful Ocado pages also inject
 * the aws-waf captcha SDK (`edge.captcha-sdk.awswaf.com`,
 * `aws-waf-captcha-api-key`), so captcha/cloudflare markers alone are not WAF.
 */
export function ocadoHtmlLooksLikeWaf(html: string, status?: number): boolean {
  if (status === 202) return true;
  const body = String(html || '');
  // Prefer productEntities over captcha SDK script tags on real pages.
  if (body.includes('"productEntities"')) {
    return false;
  }
  if (/cf-mitigated|cloudflare|captcha|are you a robot|access denied/i.test(body)) {
    return true;
  }
  // Missing listing blob — treat as challenge / login / empty shell.
  return true;
}

/**
 * Ocado states a guaranteed product life on most fresh lines:
 *
 *   guaranteedProductLife: { quantity: 6, unit: "DAY" }
 *
 * It is the number behind the `LIFE 3d+` badge on the site, it arrives in the
 * same search response the listing scrape already parses, and it was being
 * dropped on the floor.
 *
 * 🔴 AN UNRECOGNISED UNIT RETURNS undefined, NOT A GUESS. Live sampling showed
 * DAY and WEEK; MONTH and YEAR are handled because they are the obvious
 * remainder of the enum, but I have not observed them, and Ocado's bot
 * protection makes exhaustive sampling impractical. If a fifth unit appears,
 * "no answer" degrades to a name-based estimate upstream, whereas a wrong
 * number silently mis-sequences a plan. Same reasoning as rejecting a barcode
 * that fails its check digit.
 */
const LIFE_UNIT_DAYS: Record<string, number> = { DAY: 1, WEEK: 7, MONTH: 30, YEAR: 365 };

export function shelfLifeDays(raw?: { quantity?: unknown; unit?: unknown } | null): number | undefined {
  if (!raw) return undefined;
  const quantity = Number(raw.quantity);
  if (!Number.isFinite(quantity) || quantity <= 0) return undefined;
  // Tolerate "DAYS"/"days" as well as "DAY".
  const unit = String(raw.unit ?? '').trim().toUpperCase().replace(/S$/, '');
  const perUnit = LIFE_UNIT_DAYS[unit];
  if (!perUnit) return undefined;
  return Math.round(quantity * perUnit);
}

/**
 * Map one `productEntities` entry onto the shared `Product` shape.
 *
 * Exported as a standalone function — the same shape `tesco-hu` uses — so the
 * mapping can be regression-tested against a captured entity without
 * constructing a provider or touching the network.
 */
/** Build an Ocado /products/… URL from the listing name and numeric SKU. */
export function ocadoProductPageUrl(name: string, retailerProductId: string): string {
  const sku = String(retailerProductId || '').trim();
  if (!sku) return '';
  const slug = String(name || 'product')
    .toLowerCase()
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/&/g, ' and ')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '') || 'product';
  return `${BASE_URL}/products/${slug}-${sku}`;
}

/** Convert an Ocado money object to pounds (unit prices may come in pence, `GBX`). */
function ocadoPounds(money: any): number | undefined {
  const amount = num(money?.amount);
  if (amount === undefined) return undefined;
  return money?.currency === 'GBX' ? amount / 100 : amount;
}

/**
 * Normalise an Ocado pricing basis to `each` / `kg` / `litre` / `100g` / ….
 *
 * Search entities say `fop.price.per.kg`; productsInfo says `PER_1KG` / `EACH`.
 */
export function ocadoUnitBasis(raw: unknown): string {
  const basis = String(raw ?? '')
    .trim()
    .toLowerCase()
    .replace(/^fop\.price\.per\./, '')
    .replace(/^per_/, '');
  return basis.replace(/^1(?=kg$|litre$|l$)/, '');
}

/**
 * Unit price with its basis and the regular item price it was computed from.
 *
 * Search: `price.current` + `price.unit { label, current }`. productsInfo:
 * `price.amount` + `unitPrice { unitName, price }`. Both pair the unit price
 * with the pre-deal price, so `item_price` is never the promo price.
 */
export function ocadoUnitPrice(e: any): Product['unit_price'] {
  const search = e?.price?.unit;
  if (search && (search.current || search.amount !== undefined)) {
    const price = ocadoPounds(search.current ?? { amount: search.amount });
    const measure = ocadoUnitBasis(search.label);
    if (price === undefined || !measure) return undefined;
    return { measure, price, item_price: num(e?.price?.current?.amount ?? e?.price?.amount) ?? null };
  }
  const info = e?.unitPrice;
  if (info) {
    const price = ocadoPounds(info.price);
    const measure = ocadoUnitBasis(info.unitName ?? info.unit);
    if (price === undefined || !measure) return undefined;
    return { measure, price, item_price: num(e?.price?.amount) ?? null };
  }
  return undefined;
}

/**
 * Offers that change what the shopper pays.
 *
 * Ocado also lists price-range badges ("Everyday Savers") as offers. Those have
 * no reduced price, required quantity or amount in their text, so they are dropped.
 *
 * @param e Raw Ocado product entity.
 * @returns Offer descriptions, or undefined when there are none.
 */
export function ocadoDeals(e: any): string[] | undefined {
  const promos = [...(Array.isArray(e?.promotions) ? e.promotions : []), ...(Array.isArray(e?.offers) ? e.offers : [])];
  const deals = promos
    .filter((p: any) => p?.limitReached !== true)
    .filter((p: any) => Number(p?.requiredProductQuantity) > 1 || /£\s?\d|\d\s?(p\b|%)|half price|\bfree\b|\d for \d/i.test(String(p?.description ?? '')))
    .map((p: any) => String(p.description ?? '').trim())
    .filter(Boolean);
  return deals.length > 0 ? [...new Set(deals)] : undefined;
}

export function normaliseEntity(e: any, provider: string = 'ocado'): Product {
  // productsInfo keeps the deal in promoPrice; price.amount is the pre-deal shelf price.
  const price = num(e?.promoPrice?.amount ?? e?.price?.current?.amount ?? e?.price?.amount);
  const rating = num(e?.ratingSummary?.overallRating);
  const sku = e?.retailerProductId != null ? String(e.retailerProductId).trim() : '';
  const url = sku ? ocadoProductPageUrl(String(e?.name ?? ''), sku) : undefined;
  return {
    product_uid: e.productId,
    name: e.name,
    description: e.brand ? `Brand: ${e.brand}` : undefined,
    retail_price: { price: price !== undefined && price >= 0 ? price : null },
    unit_price: ocadoUnitPrice(e),
    in_stock: toStock(e.available),
    deals: ocadoDeals(e),
    // Search entities use a string path or carry { src }; productsInfo often returns { url }.
    image_url: (() => {
      const raw = e?.image;
      const nested = raw && typeof raw === 'object' ? (raw.url ?? raw.src) : undefined;
      const path = typeof raw === 'string'
        ? raw
        : typeof nested === 'string'
          ? nested
          : '';
      if (!path || path.includes('[object Object]')) return undefined;
      return path.startsWith('http') ? path : `${BASE_URL}${path}`;
    })(),
    url,
    provider,
    rating,
    review_count: e?.ratingSummary?.count ?? undefined,
    size: e?.size?.value ?? undefined,
    shelf_life_days: shelfLifeDays(e?.guaranteedProductLife),
    category_path: categoryPathOf(e?.categoryPath),
  };
}

/** Keep an Ocado `categoryPath` only when it is a non-empty list of names. */
function categoryPathOf(raw: unknown): string[] | undefined {
  if (!Array.isArray(raw)) return undefined;
  const names = raw.map((name) => String(name ?? '').trim()).filter(Boolean);
  return names.length > 0 ? names : undefined;
}

export class OcadoProvider implements GroceryProvider {
  readonly name = 'ocado';
  private client: AxiosInstance;
  private csrfToken: string | null = null;

  constructor() {
    this.client = axios.create({
      baseURL: BASE_URL,
      maxRedirects: 5,
      headers: {
        'User-Agent': USER_AGENT,
        'Accept': 'application/json',
      },
    });
    this.loadSession();
  }

  // ---------------------------------------------------------------- auth --

  private loadSession(): void {
    try {
      if (!fs.existsSync(SESSION_FILE)) return;
      const session: OcadoSession = JSON.parse(fs.readFileSync(SESSION_FILE, 'utf-8'));
      if (session.cookies?.length) {
        this.client.defaults.headers.common['Cookie'] =
          session.cookies.map((c: any) => `${c.name}=${c.value}`).join('; ');
      }
    } catch {
      // Ignore corrupt session — isAuthenticated() will report false.
    }
  }

  static saveSession(cookies: any[]): void {
    if (!fs.existsSync(SESSION_DIR)) fs.mkdirSync(SESSION_DIR, { recursive: true });
    const session: OcadoSession = { cookies, savedAt: new Date().toISOString() };
    fs.writeFileSync(SESSION_FILE, JSON.stringify(session, null, 2), { mode: 0o600 });
  }

  async login(email: string, password: string): Promise<void> {
    // Playwright login against https://www.ocado.com/login.
    // If this proves brittle (Ocado tweaks their SPA), use
    // `groc --provider ocado import-session --file <cookies.json>` instead —
    // the same escape hatch the Tesco provider uses for Akamai.
    const { chromium } = await import('playwright');
    const browser = await chromium.launch({ headless: false });
    const context = await browser.newContext({ userAgent: USER_AGENT });
    const page = await context.newPage();
    try {
      await page.goto(`${BASE_URL}/login`, { waitUntil: 'domcontentloaded' });
      await page.waitForTimeout(3000);

      // Cookie consent, if present
      try {
        const accept = page.locator('#onetrust-accept-btn-handler');
        if (await accept.isVisible({ timeout: 3000 })) {
          await accept.click();
          await page.waitForTimeout(1500);
        }
      } catch { /* no banner */ }

      await page.waitForSelector('input[type="email"], input[name="email"], #username', { timeout: 15000 });
      await page.fill('input[type="email"], input[name="email"], #username', email);
      await page.fill('input[type="password"], input[name="password"], #password', password);
      await page.click('[data-synthetics="login-submit-button"]');

      const otpInput = page.locator('[data-synthetics="username-input"], input[name="otpVerify"]');

      if (await otpInput.isVisible({ timeout: 8000 }).catch(() => false)) {
        console.log('\n🔐 MFA required — check your email for a one-time code.');
        const otp = await ask('Enter the OTP code from your email: ');
        if (!otp || otp.length < 6) throw new Error('Invalid OTP code');
        await otpInput.fill(otp);
        await page.waitForTimeout(400);
        // yes, it really does identify as password-reset-button
        await page.click('[data-synthetics="password-reset-button"]');
      }

      // Logged-in pages greet the user / drop the login form
      await page.waitForTimeout(6000);
      if (page.url().includes('/login')) {
        throw new Error('still on /login after submit — wrong credentials or MFA challenge');
      }

      const cookies = await context.cookies();
      OcadoProvider.saveSession(cookies);
      this.client.defaults.headers.common['Cookie'] =
        cookies.map((c: any) => `${c.name}=${c.value}`).join('; ');
    } finally {
      await browser.close();
    }
  }

  async logout(): Promise<void> {
    if (fs.existsSync(SESSION_FILE)) fs.unlinkSync(SESSION_FILE);
    delete this.client.defaults.headers.common['Cookie'];
    this.csrfToken = null;
  }

  // Guest cart responds without login. Prefer SSR isLoggedIn so status/orders
  // do not claim authenticated when cookies are only a visitor session.
  async isAuthenticated(): Promise<boolean> {
    try {
      const res = await this.client.get('/', {
        headers: { Accept: 'text/html,application/xhtml+xml' },
      });
      const html = String(res.data ?? '');
      const logged = /"isLoggedIn"\s*:\s*(true|false)/.exec(html);
      if (logged) {
        return logged[1] === 'true';
      }
      // No SSR marker — do not treat a guest cart as signed in.
      return false;
    } catch {
      return false;
    }
  }

  // ------------------------------------------------------------ CSRF core --

  private async getCsrfToken(forceRefresh = false): Promise<string> {
    if (this.csrfToken && !forceRefresh) return this.csrfToken;
    const res = await this.client.get('/', {
      headers: { Accept: 'text/html,application/xhtml+xml' },
    });
    const tok = scrapeCsrf(String(res.data));
    if (!tok) {
      throw new Error(
        'No CSRF token in ocado.com HTML — session expired or logged out. ' +
        'Run `groc --provider ocado login` or `import-session --file <cookies.json>`.'
      );
    }
    this.csrfToken = tok;
    return tok;
  }

  // ------------------------------------------------------------- raw API --

  private async rawCart(): Promise<any> {
    const res = await this.client.get(CART_URL);
    return res.data;
  }

  private async productsInfo(uuids: string[]): Promise<any[]> {
    if (uuids.length === 0) return [];
    const call = async () => this.client.put(PRODUCTS_URL, uuids, {
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'x-csrf-token': await this.getCsrfToken(),
      },
      // 202 is a challenge interstitial; 403 is often a stale CSRF token.
      validateStatus: (status) => status === 200 || status === 202 || status === 403,
    });
    const interpret = (res: any): any[] => {
      if (res?.status === 403) {
        const err: any = new Error('Ocado productsInfo HTTP 403');
        err.response = { status: 403 };
        throw err;
      }
      if (res?.status === 202) {
        throw new Error(OCADO_WAF_OR_SESSION_MESSAGE);
      }
      const data = res?.data;
      if (typeof data === 'string' || !data || typeof data !== 'object') {
        throw new Error(OCADO_WAF_OR_SESSION_MESSAGE);
      }
      const products = data.products;
      return Array.isArray(products) ? products : [];
    };
    try {
      return interpret(await call());
    } catch (e: any) {
      if (e.response?.status === 403) {
        this.csrfToken = null; // stale token — rescrape once
        return interpret(await call());
      }
      throw e;
    }
  }

  /**
   * The one and only trolley write. Quantity is a DELTA (+N adds, -N removes,
   * 0 silently no-ops, unavailable products silently no-op).
   *
   * The Ocado endpoint accepts an array of deltas in one POST. Prefer
   * {@link applyQuantities} when adding many lines.
   */
  private async applyQuantity(productId: string, delta: number, retry = true): Promise<void> {
    return this.applyQuantities([{ productId, quantity: delta }], retry);
  }

  /**
   * Apply many trolley quantity deltas in one Ocado POST.
   *
   * Meal-plan-app marker: applyQuantities-batch
   */
  private async applyQuantities(
    deltas: { productId: string; quantity: number }[],
    retry = true,
  ): Promise<void> {
    const body = deltas
      .map((row) => ({
        productId: String(row.productId || '').trim(),
        quantity: row.quantity,
      }))
      .filter((row) => row.productId && row.quantity !== 0);
    if (body.length === 0) return;
    try {
      await this.client.post(
        APPLY_QTY_URL,
        body,
        {
          headers: {
            'Content-Type': 'application/json; charset=utf-8',
            'x-csrf-token': await this.getCsrfToken(),
          },
        }
      );
    } catch (e: any) {
      if (e.response?.status === 403 && retry) {
        this.csrfToken = null;
        return this.applyQuantities(deltas, false);
      }
      const status = e.response?.status;
      throw new Error(`Ocado basket write failed${status ? ` (HTTP ${status})` : ''}: ${e.message}`);
    }
  }

  private static cartItems(cartJson: any): any[] {
    const raw = cartJson?.items ?? [];
    return Array.isArray(raw) ? raw : Object.values(raw);
  }

  // ------------------------------------------------------------- mapping --

  private mapEntity(e: any): Product {
    return normaliseEntity(e, this.name);
  }

  /**
   * Scrape a server-rendered listing page (search results, favourites,
   * regulars, category browse) into ranked Products. All these pages embed
   * the same `productEntities` blob; DOM anchor order = site ranking.
   */
  private async scrapeProductsPage(urlPath: string, limit = 100): Promise<Product[]> {
    const res = await this.client.get(urlPath, {
      headers: { Accept: 'text/html,application/xhtml+xml' },
      // Challenge pages often arrive as HTTP 202 with tiny HTML.
      validateStatus: (status) => (status >= 200 && status < 300) || status === 202,
    });
    const html = String(res.data);
    if (ocadoHtmlLooksLikeWaf(html, res.status)) {
      throw new Error(OCADO_WAF_OR_SESSION_MESSAGE);
    }
    const entities = extractProductEntities(html);

    const bySku: Record<string, any> = {};
    for (const id of Object.keys(entities)) {
      const e = entities[id];
      if (e?.retailerProductId) bySku[e.retailerProductId] = e;
    }

    const out: Product[] = [];
    const seen = new Set<string>();
    const linkRe = /href="(\/products\/[^"]+)"/g;
    let m: RegExpExecArray | null;
    while ((m = linkRe.exec(html)) !== null && out.length < limit) {
      const path = m[1].replace(/\/$/, '');
      const sku = path.split('/').pop()!;
      if (seen.has(sku)) continue;
      seen.add(sku);
      const e = bySku[sku];
      if (e?.name) {
        const product = this.mapEntity(e);
        // Prefer the live href over a reconstructed slug (Ocado is picky).
        product.url = `${BASE_URL}${path}`;
        out.push(product);
      }
    }

    // Fallback: page had entities but no matching anchors (layout change)
    if (out.length === 0) {
      for (const id of Object.keys(entities).slice(0, limit)) {
        if (entities[id]?.name) out.push(this.mapEntity(entities[id]));
      }
    }
    return out;
  }

  // -------------------------------------------------------------- search --

  async search(query: string, options?: SearchOptions): Promise<Product[]> {
    return this.scrapeProductsPage(`/search?q=${encodeURIComponent(query)}`, options?.limit ?? 24);
  }

  /**
   * Confirm Ocado HTML listings are reachable (not a WAF/login wall).
   *
   * Basket/cart can still succeed while product HTML is challenged, so this
   * probes a cheap search page before treating empty productsInfo as not-found.
   */
  private async assertHtmlSession(): Promise<void> {
    await this.scrapeProductsPage('/search?q=milk', 1);
  }

  async getProduct(productId: string): Promise<Product> {
    const id = String(productId || '').trim();
    // productsInfo expects basket UUIDs. Numeric retailer SKUs return HTTP 400.
    if (!isOcadoProductsInfoUid(id)) {
      throw new Error(`Ocado product not found: ${id}`);
    }
    const products = await this.productsInfo([id]);
    if (products.length) return this.mapEntity(products[0]);
    // [] is ambiguous: missing SKU vs WAF. HTML signals decide.
    await this.assertHtmlSession();
    throw new Error(`Ocado product not found: ${id}`);
  }

  /**
   * Resolve a public Ocado product page URL to a basket-UUID Product.
   *
   * The URL only carries the retailer SKU. The PDP HTML embeds the UUID under
   * `__QUERY_INITIAL_STATE__`. Prefer that payload (one HTML GET) and only call
   * productsInfo when pack size is still missing — a second API hit often WAF's.
   */
  async getProductByUrl(productUrl: string): Promise<Product> {
    const path = ocadoProductUrlPath(productUrl);
    if (!path.startsWith('/products/')) {
      throw new Error(`Expected an Ocado /products/… URL, got: ${productUrl}`);
    }
    const res = await this.client
      .get(path, {
        headers: { Accept: 'text/html,application/xhtml+xml' },
        validateStatus: (status) => (status >= 200 && status < 300) || status === 202,
      })
      .catch((e: any) => {
        // A plain 404 on the page itself: Ocado no longer lists the product. Worded
        // apart from a productsInfo 404, which says nothing about this product.
        if (e?.response?.status === 404) {
          throw new Error(`Ocado product page not found (HTTP 404): ${productUrl}`);
        }
        throw e;
      });
    const html = String(res.data);
    if (ocadoHtmlLooksLikeWaf(html, res.status)) {
      throw new Error(OCADO_WAF_OR_SESSION_MESSAGE);
    }
    const pdp = extractPdpProduct(html);
    if (!pdp?.productId) {
      throw new Error(`Ocado product page had no product id: ${productUrl}`);
    }
    const pageUrl = productUrl.startsWith('http')
      ? productUrl.split('?')[0]
      : `${BASE_URL}${path}`;
    const price = pdp.priceAmount != null ? num(pdp.priceAmount) : undefined;
    const fromPdp: Product = {
      product_uid: pdp.productId,
      name: pdp.name || pdp.productId,
      size: pdp.packSizeDescription || undefined,
      retail_price: { price: price ?? null },
      url: pageUrl,
      image_url: pdp.imageUrl,
      category_path: pdp.categoryPath,
      provider: this.name,
      in_stock: true,
    };
    if (fromPdp.size) {
      return fromPdp;
    }
    try {
      const products = await this.productsInfo([pdp.productId]);
      if (products.length) {
        const mapped = this.mapEntity(products[0]);
        mapped.url = pageUrl;
        // productsInfo carries no image; keep the one read from the page.
        mapped.image_url = mapped.image_url || fromPdp.image_url;
        mapped.category_path = mapped.category_path || fromPdp.category_path;
        return mapped;
      }
    } catch (e: any) {
      if (!/no product data|waf|expired session/i.test(String(e?.message || e))) {
        throw e;
      }
    }
    return fromPdp;
  }

  /**
   * Fetch many products in one productsInfo PUT (same endpoint as the basket).
   *
   * Only Ocado UUIDs are sent. Numeric retailer SKUs (from product URLs) make
   * Ocado return HTTP 400 for the whole batch, so they are omitted and treated
   * as missing after the HTML session probe.
   *
   * Missing uids are omitted after a single HTML session probe confirms the
   * empty slots are real not-founds, not a WAF empty list.
   */
  async getProducts(productIds: string[]): Promise<Product[]> {
    const requested = [
      ...new Set(
        productIds.map((id) => String(id || '').trim()).filter(Boolean),
      ),
    ];
    const ids = requested.filter((id) => isOcadoProductsInfoUid(id));
    if (ids.length === 0) {
      if (requested.length > 0) {
        await this.assertHtmlSession();
      }
      return [];
    }
    const raw = await this.productsInfo(ids);
    const hits: Product[] = [];
    const found = new Set<string>();
    for (const row of raw) {
      const mapped = this.mapEntity(row);
      hits.push(mapped);
      const uid = String(row?.productId || mapped.product_uid || '').trim();
      if (uid) found.add(uid);
    }
    const missing = requested.filter((id) => !found.has(id));
    if (missing.length === 0) return hits;
    // Confirm HTML session before callers treat missing uids as unavailable.
    // If the probe WAF's after a partial hit list, keep the hits — do not throw
    // away a good rematch and fail the whole shop sync.
    try {
      await this.assertHtmlSession();
    } catch (e: any) {
      if (hits.length > 0) return hits;
      throw e;
    }
    return hits;
  }

  async getCategories(): Promise<any> {
    // /categories is server-rendered; links look like
    // /categories/<slug>/<uuid> (depth 1) with deeper nesting below.
    const res = await this.client.get('/categories', {
      headers: { Accept: 'text/html,application/xhtml+xml' },
    });
    const html = String(res.data);
    const cats: any[] = [];
    const seen = new Set<string>();
    const re = /<a[^>]+href="(\/categories\/[^"?#]+)[^"]*"[^>]*>([\s\S]*?)<\/a>/g;
    let m: RegExpExecArray | null;
    while ((m = re.exec(html)) !== null) {
      const path = m[1].replace(/\/$/, '');
      const name = m[2].replace(/<[^>]+>/g, ' ')
        .replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>')
        .replace(/&quot;/g, '"').replace(/&#x27;|&#39;|&apos;/g, "'")
        .replace(/\s+/g, ' ').trim();
      if (!name || seen.has(path)) continue;
      seen.add(path);
      const segs = path.split('/').filter(Boolean); // ["categories", slug, uuid, ...]
      if (segs.length < 3) continue;
      cats.push({ name, path, slug: segs[1], id: segs[2], depth: segs.length - 3 });
    }
    return cats;
  }

  /**
   * Browse a category listing. Accepts a path from getCategories()
   * (/categories/<slug>/<uuid>[/...]) — the numeric SKU-style UUID in the
   * path is required, a bare slug 404s.
   */
  async browseCategory(categoryPath: string, options?: SearchOptions): Promise<Product[]> {
    const clean = categoryPath.split('?')[0].replace(/\/$/, '');
    if (!clean.startsWith('/categories/')) {
      throw new Error(`Expected a /categories/... path from getCategories(), got: ${categoryPath}`);
    }
    return this.scrapeProductsPage(clean, options?.limit ?? 100);
  }

  /** Favourite/frequently-bought products (/favorites page, server-rendered). */
  async getFavourites(options?: SearchOptions): Promise<Product[]> {
    return this.scrapeProductsPage('/favorites', options?.limit ?? 100);
  }

  /** Ocado has no server-side favourites search — filter favourites by name. */
  async searchFavourites(query: string, options?: SearchOptions): Promise<Product[]> {
    const words = query.toLowerCase().split(/\s+/).filter(Boolean);
    const favs = await this.getFavourites({ limit: 500 });
    return favs
      .filter(p => words.every(w => p.name.toLowerCase().includes(w)))
      .slice(0, options?.limit ?? 24);
  }

  // -------------------------------------------------------------- basket --

  async getBasket(): Promise<Basket> {
    const cart = await this.rawCart();
    const items = OcadoProvider.cartItems(cart);
    const uuids = items.map((i: any) => i.productId).filter(Boolean);
    const info = new Map<string, any>();
    for (const p of await this.productsInfo(uuids)) info.set(p.productId, p);

    const basketItems: BasketItem[] = items.map((i: any) => {
      const p = info.get(i.productId) ?? {};
      const qty = i.quantity ?? 0;
      const lineTotal = toPrice(i?.finalPrice?.amount);
      return {
        item_id: i.productId,
        product_uid: i.productId,
        name: p.name ?? i.productId,
        quantity: qty,
        unit_price: perUnit(lineTotal, qty),
        total_price: lineTotal,
      };
    });

    const totalCost =
      num(cart?.totals?.subTotal?.amount) ??
      num(cart?.activeCheckoutGroupTotals?.itemPriceAfterPromos?.amount) ??
      sumKnown(basketItems.map((b) => b.total_price));

    return {
      items: basketItems,
      total_quantity: basketItems.reduce((s, b) => s + b.quantity, 0),
      total_cost: totalCost,
      provider: this.name,
    };
  }

  async addToBasket(productId: string, quantity: number): Promise<void> {
    await this.applyQuantity(productId, quantity);
  }

  /**
   * Add many products in one apply-quantity POST (deltas).
   *
   * Meal-plan-app marker: addToBasketMany
   */
  async addToBasketMany(items: { productId: string; quantity: number }[]): Promise<void> {
    await this.applyQuantities(
      items.map((row) => ({ productId: row.productId, quantity: row.quantity })),
    );
  }

  async updateBasketItem(itemId: string, quantity: number): Promise<void> {
    // Interface semantics are absolute; Ocado's API is delta-based.
    const cart = await this.rawCart();
    const current = OcadoProvider.cartItems(cart)
      .find((i: any) => i.productId === itemId)?.quantity ?? 0;
    const delta = quantity - current;
    if (delta !== 0) await this.applyQuantity(itemId, delta);
  }

  async removeFromBasket(itemId: string): Promise<void> {
    const cart = await this.rawCart();
    const current = OcadoProvider.cartItems(cart)
      .find((i: any) => i.productId === itemId)?.quantity ?? 0;
    if (current === 0) throw new Error(`Item not in Ocado trolley: ${itemId}`);
    await this.applyQuantity(itemId, -current);
  }

  async clearBasket(): Promise<void> {
    const cart = await this.rawCart();
    for (const i of OcadoProvider.cartItems(cart)) {
      if (i.productId && i.quantity) await this.applyQuantity(i.productId, -i.quantity);
    }
  }

  // --------------------------------------------- slots, orders, regulars --

  /** deliveryDestinationId + regionId, scraped from the /checkout page HTML. */
  private locationIds: { dest: string; region: string } | null = null;

  private async getLocationIds(): Promise<{ dest: string; region: string }> {
    if (this.locationIds) return this.locationIds;
    const res = await this.client.get('/checkout', {
      headers: { Accept: 'text/html,application/xhtml+xml' },
    });
    const html = String(res.data);
    const dest = /"deliveryDestinationId":"([0-9a-f-]{36})"/.exec(html)?.[1];
    const region = /"regionId":"([0-9a-f-]{36})"/.exec(html)?.[1];
    if (!dest || !region) {
      throw new Error('Could not find deliveryDestinationId/regionId on /checkout — logged out?');
    }
    this.locationIds = { dest, region };
    return this.locationIds;
  }

  async getDeliverySlots(): Promise<DeliverySlot[]> {
    const { dest, region } = await this.getLocationIds();
    const res = await this.client.post(
      '/api/ecomslots/v2/slots',
      {
        deliveryDestinationId: dest,
        regionId: region,
        displayConfiguration: 'DELIVERY_METHOD',
        shippingGroupType: 'default home delivery',
        numberOfDays: 7,
      },
      { headers: { 'x-csrf-token': await this.getCsrfToken() } }
    );
    const out: DeliverySlot[] = [];
    for (const carrier of res.data?.carriers ?? []) {
      for (const day of carrier.gridSlots ?? []) {
        for (const s of day.slots ?? []) {
          out.push({
            slot_id: s.slotId,
            start_time: s.slotWindow?.startTime ?? '',
            end_time: s.slotWindow?.endTime ?? '',
            date: day.day ?? (s.slotWindow?.startTime ?? '').slice(0, 10),
            price: num(s.deliveryPrice?.amount) ?? 0,
            available: (s.attributes ?? []).includes('AVAILABLE'),
          });
        }
      }
    }
    return out;
  }

  // Ocado retired GraphQL completedOrders. List + detail are both REST v6.
  // Detail GETs are sequential with a short gap. A Promise.all fan-out trips WAF.
  // Meal-plan incremental sync: summariesOnly / detailIds avoid re-fetching
  // unchanged orders that already live on disk.
  async getOrders(options?: {
    summariesOnly?: boolean;
    detailIds?: string[] | null;
  }): Promise<Order[]> {
    const res = await this.client.get('/api/order/v6/orders');
    const entities = res.data?.entities?.order ?? {};
    const ids: string[] = Array.isArray(res.data?.result)
      ? res.data.result.map((id: any) => String(id))
      : Object.keys(entities);

    const summariesOnly = options?.summariesOnly === true;
    const detailIdSet =
      options?.detailIds == null
        ? null
        : new Set(options.detailIds.map((id) => String(id).trim()).filter(Boolean));

    const out: Order[] = [];
    const detailGapMs = 150;
    let detailFetches = 0;
    for (let i = 0; i < ids.length; i++) {
      const orderId = ids[i]!;
      const node = entities[orderId] ?? { orderId };
      let items: BasketItem[] = [];
      let dates = node.dates;
      let status = node.status ?? '';
      let total =
        num(node?.orderTotals?.totalPrice?.amount) ??
        num(node?.orderTotals?.finalPrice?.amount) ??
        0;
      const wantDetail =
        !summariesOnly && (detailIdSet === null || detailIdSet.has(orderId));
      if (wantDetail) {
        if (detailFetches > 0 && detailGapMs > 0) {
          await new Promise((r) => setTimeout(r, detailGapMs));
        }
        detailFetches += 1;
        try {
          const detail = await this.client.get(`/api/order/v6/orders/${orderId}`);
          const order = detail.data?.entities?.order?.[orderId];
          if (order) {
            dates = order.dates ?? dates;
            status = order.status ?? status;
            total =
              num(order?.orderTotals?.totalPrice?.amount) ??
              num(order?.orderTotals?.finalPrice?.amount) ??
              total;
            items = (order?.groupedProducts?.products ?? []).map((p: any) => ({
              item_id: p.productId,
              product_uid: p.productId,
              name: p.name,
              quantity: p.quantity ?? 0,
              unit_price: num(p?.prices?.pricePerItem?.amount) ?? num(p?.prices?.offered?.amount) ?? 0,
              total_price: num(p?.prices?.offered?.amount) ?? num(p?.prices?.retail?.amount) ?? 0,
            }));
          }
        } catch { /* detail fetch best-effort */ }
      }
      const start = dates?.deliveryStartDate ?? '';
      const end = dates?.deliveryEndDate ?? '';
      out.push({
        order_id: orderId,
        status,
        total,
        delivery_slot: start || end ? {
          slot_id: node.slotId ?? '',
          start_time: start,
          end_time: end,
          date: String(start || end).slice(0, 10),
          price: 0,
          available: false,
        } : undefined,
        items,
      });
    }
    return out;
  }

  /** Recurring-shopping ("Regulars") definitions. Empty array if none set up. */
  async getRegulars(): Promise<any[]> {
    const res = await this.client.get('/api/recurringshopping/v2/web/definitions');
    return Array.isArray(res.data) ? res.data : [];
  }

  // --------------------------------------------- not yet reverse-engineered --

  async bookSlot(_slotId: string): Promise<void> {
    throw new Error(NOT_IMPLEMENTED_YET);
  }

  async checkout(_dryRun?: boolean): Promise<Order> {
    throw new Error(NOT_IMPLEMENTED_YET);
  }
}

/**
 * Import cookies exported from a real browser as the Ocado session — the
 * reliable alternative to Playwright login. Accepts Playwright storage_state
 * ({ cookies: [...] }), a bare cookie array, or Cookie-Editor style exports.
 *
 * Usage: groc --provider ocado import-session --file ~/Downloads/ocado-cookies.json
 */
export function importSession(filePath: string): void {
  const resolved = filePath.startsWith('~')
    ? path.join(os.homedir(), filePath.slice(1))
    : path.resolve(filePath);
  if (!fs.existsSync(resolved)) throw new Error(`Cookie file not found: ${resolved}`);

  const raw = JSON.parse(fs.readFileSync(resolved, 'utf-8'));
  let cookies: any[];
  if (Array.isArray(raw)) cookies = raw;
  else if (Array.isArray(raw.cookies)) cookies = raw.cookies;
  else cookies = Object.values(raw).flat() as any[];

  cookies = cookies
    .filter((c: any) => (c.name || c.Name) && (c.value !== undefined || c.Value !== undefined))
    .map((c: any) => ({
      name: c.name ?? c.Name,
      value: c.value ?? c.Value,
      domain: c.domain ?? c.Domain ?? '.ocado.com',
      path: c.path ?? c.Path ?? '/',
      expires: c.expirationDate ?? c.expires ?? -1,
      httpOnly: c.httpOnly ?? c.HttpOnly ?? false,
      secure: c.secure ?? c.Secure ?? false,
      sameSite: c.sameSite ?? c.SameSite ?? 'Lax',
    }));
  if (cookies.length === 0) throw new Error('No cookies found in the file — check the export format.');

  OcadoProvider.saveSession(cookies);
  console.log(`✅ Imported ${cookies.length} cookies to ${SESSION_FILE}`);
}
