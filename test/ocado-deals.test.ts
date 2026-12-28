/** Offers that change the price are kept, and range badges are dropped. */
import assert from 'node:assert';
import { ocadoDeals } from '../src/providers/ocado';

const promo = (description: string, extra = {}) => ({ promotions: [{ description, ...extra }] });

assert.deepStrictEqual(ocadoDeals(promo('Buy any 3 for £6', { requiredProductQuantity: 3 })), ['Buy any 3 for £6']);
assert.deepStrictEqual(ocadoDeals(promo('Now 85p, was £1.05')), ['Now 85p, was £1.05']);
assert.deepStrictEqual(ocadoDeals(promo('Save 25%')), ['Save 25%']);
assert.strictEqual(ocadoDeals(promo('Everyday Savers')), undefined);
assert.strictEqual(ocadoDeals(promo('Now £2, was £3', { limitReached: true })), undefined);
assert.strictEqual(ocadoDeals({}), undefined);
console.log('ocado deals: ok');
