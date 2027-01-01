/**
 * The worked program and the control, written once in TypeScript so the unit tests and
 * the shared fixtures run exactly what python/solutions/*.py do.
 */
import { Field, P64 } from '../field/field';
import { deg, gcd, mul, trim, type Poly } from '../poly/poly';

type View = { x: number; y: string; p: string; rounds: number; constants: string[]; queriesLeft: number };
type Oracle = { encrypt(x: number): Promise<unknown> };

/** E_K(x) − y as a polynomial in the unknown key K. */
export function keyPoly(F: Field, v: View): Poly {
  let s: Poly = [BigInt(v.x)];
  for (const c of v.constants) {
    const t = s.slice();
    while (t.length < 2) t.push(0n);
    t[0] = F.add(t[0], BigInt(c));
    t[1] = F.add(t[1], 1n);
    s = mul(F, mul(F, t, t), t);
  }
  s = s.slice();
  s[0] = F.sub(s[0], BigInt(v.y));
  s[1] = F.add(s[1], 1n);
  return trim(s);
}

/** Worked: two (or three) known pairs, one key polynomial each, and their gcd. Gives up above 8 rounds. */
export async function worked(oracle: Oracle): Promise<{ key: string }> {
  const F = new Field(P64);
  const v = (await oracle.encrypt(1)) as View;
  if (v.rounds > 8) return { key: '0' };
  let g = keyPoly(F, v);
  for (const x of [2, 3]) {
    g = gcd(F, g, keyPoly(F, (await oracle.encrypt(x)) as View));
    if (deg(g) === 1) break;
  }
  if (deg(g) !== 1) return { key: '0' };
  return { key: F.neg(F.mul(g[0], F.inv(g[1]))).toString() };
}

/** Control: try the keys 0 to 999 against one pair. */
export async function control(oracle: Oracle): Promise<{ key: string }> {
  const v = (await oracle.encrypt(1)) as View;
  const p = BigInt(v.p);
  for (let k = 0n; k < 1000n; k++) {
    let s = 1n;
    for (const c of v.constants) s = (s + k + BigInt(c)) % p, s = (s * s * s) % p;
    if ((s + k) % p === BigInt(v.y)) return { key: k.toString() };
  }
  return { key: '0' };
}
