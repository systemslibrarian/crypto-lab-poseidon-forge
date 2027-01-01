/**
 * A rank-1 constraint system over the BN254 scalar field, built together with its
 * witness. A constraint is (A·w) × (B·w) = (C·w) for linear combinations A, B, C of the
 * wires w, where w_0 = 1. Additions and multiplications by constants live inside the
 * linear combinations and cost nothing; every constraint is one multiplication. That
 * is the whole reason zero-knowledge circuits want hashes with few multiplications.
 */
import { BN254_R, Field } from '../field/field';

/** A linear combination: wire index → coefficient. Wire 0 is the constant 1. */
export type LC = Map<number, bigint>;

export type Kind = 'booleanity' | 'xor' | 'and' | 'addition' | 'sbox' | 'linear' | 'output';
export interface Constraint { readonly a: LC; readonly b: LC; readonly c: LC; readonly kind: Kind }

export class R1CS {
  readonly F: Field;
  readonly values: bigint[] = [1n];
  readonly constraints: Constraint[] = [];
  /**
   * Wires a verifier would see (review P2, 2027-01-01). Every other wire is private witness. The
   * constraint system alone proves nothing to anyone: binding the claimed digest to a public wire
   * is what makes a wrong claim fail a constraint — and a proof system is still needed on top.
   */
  readonly publicWires: number[] = [];
  constructor(p: bigint = BN254_R) {
    this.F = new Field(p);
  }

  const(v: bigint): LC {
    const n = this.F.norm(v);
    return n === 0n ? new Map() : new Map([[0, n]]);
  }
  wireLC(i: number): LC {
    return new Map([[i, 1n]]);
  }
  /** A new private wire holding v. */
  alloc(v: bigint): number {
    this.values.push(this.F.norm(v));
    return this.values.length - 1;
  }
  /** A new PUBLIC wire holding v (an input or output a verifier knows). */
  allocPublic(v: bigint): number {
    const w = this.alloc(v);
    this.publicWires.push(w);
    return w;
  }
  /** Bind a computed value to a public wire holding the CLAIMED value: (lc) × 1 = claimed. One constraint. */
  bindPublic(lc: LC, claimed: bigint): number {
    const w = this.allocPublic(claimed);
    this.enforce(lc, this.const(1n), this.wireLC(w), 'output');
    return w;
  }
  isConst(a: LC): boolean {
    for (const k of a.keys()) if (k !== 0) return false;
    return true;
  }
  value(a: LC): bigint {
    let s = 0n;
    for (const [k, c] of a) s = this.F.add(s, this.F.mul(c, this.values[k]));
    return s;
  }
  add(a: LC, b: LC, scaleB = 1n): LC {
    const out = new Map(a);
    const sb = this.F.norm(scaleB);
    for (const [k, c] of b) {
      const v = this.F.add(out.get(k) ?? 0n, this.F.mul(c, sb));
      if (v === 0n) out.delete(k);
      else out.set(k, v);
    }
    return out;
  }
  scale(a: LC, s: bigint): LC {
    return this.add(new Map(), a, s);
  }
  enforce(a: LC, b: LC, c: LC, kind: Kind): void {
    this.constraints.push({ a, b, c, kind });
  }
  /** a × b as a linear combination: free if either side is a constant, else one new wire and one constraint. */
  mul(a: LC, b: LC, kind: Kind): LC {
    if (this.isConst(a)) return this.scale(b, a.get(0) ?? 0n);
    if (this.isConst(b)) return this.scale(a, b.get(0) ?? 0n);
    const w = this.alloc(this.F.mul(this.value(a), this.value(b)));
    this.enforce(a, b, this.wireLC(w), kind);
    return this.wireLC(w);
  }
  /** A new wire holding bit v, with its booleanity constraint w·(w − 1) = 0. */
  bit(v: bigint): LC {
    const w = this.wireLC(this.alloc(v));
    this.enforce(w, this.add(w, this.const(1n), -1n), new Map(), 'booleanity');
    return w;
  }
  /** Index of the first constraint the witness does not satisfy, or −1. */
  firstUnsatisfied(): number {
    return this.constraints.findIndex((k) => this.F.mul(this.value(k.a), this.value(k.b)) !== this.value(k.c));
  }
  countByKind(): Record<Kind, number> {
    const out: Record<Kind, number> = { booleanity: 0, xor: 0, and: 0, addition: 0, sbox: 0, linear: 0, output: 0 };
    for (const k of this.constraints) out[k.kind]++;
    return out;
  }
}
