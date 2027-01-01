/**
 * Univariate polynomials over F_p: coefficient arrays, index = degree, trailing
 * zeros trimmed (the zero polynomial is []). Every multiplication goes through
 * `Field.mul`, so an attack's cost is the field's counter.
 *
 * The attacks need four things: products (to build the cipher as a polynomial),
 * remainders and gcds (a univariate Gröbner basis IS the gcd), X^p mod f (to keep
 * only the roots that lie in F_p), and equal-degree splitting to read the roots off.
 */
import type { Field } from '../field/field';

export type Poly = bigint[];

export function trim(a: Poly): Poly {
  let n = a.length;
  while (n > 0 && a[n - 1] === 0n) n--;
  return n === a.length ? a : a.slice(0, n);
}

export const deg = (a: Poly): number => trim(a).length - 1;

export function add(F: Field, a: Poly, b: Poly): Poly {
  const out: Poly = [];
  for (let i = 0; i < Math.max(a.length, b.length); i++) out.push(F.add(a[i] ?? 0n, b[i] ?? 0n));
  return trim(out);
}

export function sub(F: Field, a: Poly, b: Poly): Poly {
  const out: Poly = [];
  for (let i = 0; i < Math.max(a.length, b.length); i++) out.push(F.sub(a[i] ?? 0n, b[i] ?? 0n));
  return trim(out);
}

export function scale(F: Field, a: Poly, c: bigint): Poly {
  return trim(a.map((x) => F.mul(x, c)));
}

export function mul(F: Field, a: Poly, b: Poly): Poly {
  if (!a.length || !b.length) return [];
  const out: Poly = new Array(a.length + b.length - 1).fill(0n);
  for (let i = 0; i < a.length; i++) {
    if (a[i] === 0n) continue;
    for (let j = 0; j < b.length; j++) {
      if (b[j] === 0n) continue;
      out[i + j] = F.add(out[i + j], F.mul(a[i], b[j]));
    }
  }
  return trim(out);
}

/** Remainder of a divided by b (b ≠ 0). */
export function mod(F: Field, a: Poly, b: Poly): Poly {
  const d = trim(b);
  if (!d.length) throw new RangeError('Division by the zero polynomial.');
  const r = trim(a.slice());
  const db = d.length - 1;
  const lead = F.inv(d[db]);
  for (let top = r.length - 1; top >= db; top--) {
    const q = F.mul(r[top], lead);
    if (q === 0n) continue;
    const shift = top - db;
    for (let i = 0; i <= db; i++) r[shift + i] = F.sub(r[shift + i], F.mul(q, d[i]));
  }
  return trim(r.slice(0, db));
}

export function monic(F: Field, a: Poly): Poly {
  const t = trim(a);
  if (!t.length) return t;
  return scale(F, t, F.inv(t[t.length - 1]));
}

/** The monic greatest common divisor — for one variable, the reduced Gröbner basis of the ideal (a, b). */
export function gcd(F: Field, a: Poly, b: Poly): Poly {
  let x = trim(a);
  let y = trim(b);
  while (y.length) [x, y] = [y, mod(F, x, y)];
  return monic(F, x);
}

export function evaluate(F: Field, a: Poly, x: bigint): bigint {
  let r = 0n;
  for (let i = a.length - 1; i >= 0; i--) r = F.add(F.mul(r, x), a[i]);
  return r;
}

/** (X + shift)^e mod f by square-and-multiply. */
export function powXMod(F: Field, shift: bigint, e: bigint, f: Poly): Poly {
  const base = mod(F, [F.norm(shift), 1n], f);
  let r: Poly = mod(F, [1n], f);
  for (let i = e.toString(2).length - 1; i >= 0; i--) {
    r = mod(F, mul(F, r, r), f);
    if ((e >> BigInt(i)) & 1n) r = mod(F, mul(F, r, base), f);
  }
  return r;
}

/** gcd(f, X^p − X): the product of (X − a) over the distinct roots a of f that lie in F_p. */
export function rootPart(F: Field, f: Poly): Poly {
  const xp = powXMod(F, 0n, F.p, f);
  return gcd(F, f, sub(F, xp, [0n, 1n]));
}

/**
 * The roots of f in F_p, sorted. Equal-degree splitting (Cantor–Zassenhaus with
 * a = 1, 2, 3, …): gcd(g, (X + a)^((p−1)/2) − 1) separates the roots r with r + a a
 * square from the rest.
 */
export function roots(F: Field, f: Poly): bigint[] {
  if (deg(f) < 1) return [];
  const out: bigint[] = [];
  const split = (g: Poly, a: bigint): void => {
    const d = deg(g);
    if (d < 1) return;
    if (d === 1) {
      out.push(F.neg(F.mul(g[0], F.inv(g[1]))));
      return;
    }
    for (let shift = a; ; shift++) {
      const h = gcd(F, g, sub(F, powXMod(F, shift, (F.p - 1n) / 2n, g), [1n]));
      const dh = deg(h);
      if (dh > 0 && dh < d) {
        split(h, shift + 1n);
        split(divExact(F, g, h), shift + 1n);
        return;
      }
      if (shift > a + 200n) throw new Error('Splitting did not converge.');
    }
  };
  split(rootPart(F, f), 1n);
  return out.sort((x, y) => (x < y ? -1 : x > y ? 1 : 0));
}

/** a / b when b divides a exactly. */
export function divExact(F: Field, a: Poly, b: Poly): Poly {
  const r = trim(a.slice());
  const d = trim(b);
  const db = d.length - 1;
  const lead = F.inv(d[db]);
  const q: Poly = new Array(Math.max(0, r.length - db)).fill(0n);
  for (let top = r.length - 1; top >= db; top--) {
    const c = F.mul(r[top], lead);
    q[top - db] = c;
    if (c === 0n) continue;
    for (let i = 0; i <= db; i++) r[top - db + i] = F.sub(r[top - db + i], F.mul(c, d[i]));
  }
  if (trim(r.slice(0, db)).length) throw new RangeError('Not an exact division.');
  return trim(q);
}
