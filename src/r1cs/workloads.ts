/**
 * Review P1 (2027-01-01): matched COMPLETE-hash workloads, each built as a whole circuit and
 * counted — the sponge with its padding and every permutation call, SHA-256 with its padding and
 * every compression, byte-to-element encoding where the input is bytes, and the digest bound to
 * public wires in both. Nothing here is scaled from a per-call figure.
 *
 * Security target: both sides aim at 128-bit security — SHA-256 with a 256-bit digest, the
 * Poseidon BN254 t = 3 instance (designed for 128 bits) with a one-element (254-bit) digest.
 */
import type { PoseidonParams } from '../poseidon/params';
import { R1CS } from './r1cs';
import { bytesToElements, poseidonSpongeCircuit, sha256HashCircuit, type HashCircuitRun } from './circuits';

export interface Workload {
  readonly id: 'one-element' | 'two-elements' | 'bytes-64';
  readonly label: string;
  /** What SHA-256 hashes: the same data as bytes. */
  readonly shaBytes: Uint8Array;
  /** What the sponge absorbs: field elements, or bytes packed in the circuit. */
  readonly poseidon: { readonly elements: readonly bigint[] } | { readonly bytes: Uint8Array };
}

const be32 = (v: bigint): Uint8Array => Uint8Array.from({ length: 32 }, (_, i) => Number((v >> BigInt(8 * (31 - i))) & 255n));

export const WORKLOADS: readonly Workload[] = [
  { id: 'one-element', label: 'One field element (42); SHA-256 hashes its 32-byte big-endian encoding', shaBytes: be32(42n), poseidon: { elements: [42n] } },
  { id: 'two-elements', label: 'Two field elements (42, 43), as in a Merkle node; SHA-256 hashes their 64 bytes', shaBytes: new Uint8Array([...be32(42n), ...be32(43n)]), poseidon: { elements: [42n, 43n] } },
  { id: 'bytes-64', label: '64 bytes (0, 1, …, 63) given as bytes; the sponge first packs them into 31-byte elements', shaBytes: Uint8Array.from({ length: 64 }, (_, i) => i), poseidon: { bytes: Uint8Array.from({ length: 64 }, (_, i) => i) } },
];

export interface WorkloadRun {
  readonly workload: Workload;
  readonly sha: HashCircuitRun;
  readonly poseidon: HashCircuitRun;
  /** Constraints the sponge spent turning bytes into field elements (0 for field-element input). */
  readonly encoding: number;
  readonly elements: number;
  readonly ratio: number;
}

export function runWorkload(params: PoseidonParams, w: Workload): WorkloadRun {
  const sha = sha256HashCircuit(w.shaBytes);
  const cs = new R1CS(params.spec.p);
  let encoding = 0;
  let elements: number;
  let poseidon: HashCircuitRun;
  if ('elements' in w.poseidon) {
    elements = w.poseidon.elements.length;
    poseidon = poseidonSpongeCircuit(params, w.poseidon.elements, undefined, cs);
  } else {
    const packed = bytesToElements(cs, w.poseidon.bytes);
    encoding = cs.constraints.length;
    elements = packed.lcs.length;
    poseidon = poseidonSpongeCircuit(params, { lcs: packed.lcs }, undefined, cs);
  }
  return { workload: w, sha, poseidon, encoding, elements, ratio: sha.constraints / poseidon.constraints };
}
