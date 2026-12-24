# hnp-lattice

Hidden Number Problem lattice attack: recover your own
secp256k1 private key from ECDSA signatures whose nonces
are biased (small). Pure Python, standard library only,
offline.

The attack is the classic Boneh-Venkatesan Hidden Number
Problem. With `k_i = t_i * d + u_i (mod n)`, where
`t_i = r_i / s_i` and `u_i = z_i / s_i`, a nonce below a
bound `B` means `t_i * d + u_i (mod n)` is small. One
signature leaks nothing on its own, but several together
force the key into a short lattice vector: build the
standard embedding lattice, reduce it with exact LLL, and
the key falls out of the reduced basis. This tool packages
that experiment standalone, with the lab's measured
configurations as reference values.

## Install

```bash
pip install git+https://github.com/deyman12/hnp-lattice.git
```

## Usage

Recover a synthetic key whose nonces are all below 2^160
(the lab's regression configuration, 5 signatures):

```bash
hnp-lattice demo
hnp-lattice demo --bound-bits 128 --sigs 6 --seed 42
```

Make a synthetic biased-signature fixture, then attack it:

```bash
hnp-lattice generate --priv 0x1234... --bound-bits 64 --count 4 --out sigs.json --seed 64
hnp-lattice recover --in sigs.json --bound-bits 64
hnp-lattice recover --in sigs.json --bound-bits 64 --json
```

Time the attack at small bounds:

```bash
hnp-lattice bench
```

`recover` exits 0 when a key is found and verified against
every signature, 1 when no key is found. A wrong key is
never reported: every candidate is checked against all
signatures before it is printed.

## How the attack works

- Each signature gives `k_i = t_i * d + u_i (mod n)` with
  `0 <= k_i < B`. The lattice has one modulus row per
  signature (`n^2 * e_i`), a coefficient row
  `(n t_1..n t_m, B, 0)`, and a constant row
  `(n u_1..n u_m, 0, B*n)`. The target combination
  `(n k_1..n k_m, d*B, B*n)` is short because every
  `k_i < B`, far below `n`.
- Reduction is an exact LLL over `Fraction` arithmetic,
  the textbook version: correct, not fast. Gram-Schmidt is
  recomputed from scratch after every size reduction and
  swap. Production HNP work uses fpylll or SageMath with
  BKZ; the mechanism is identical.
- Extraction tries every reduced row (and its negation) as
  the target vector, derives `d` from the first nonce, and
  keeps it only when it reproduces every nonce exactly.
  Near-miss short vectors are rejected, never reported.

## Measured results

The lab measured these configurations on its own signer
(pure Python, same code shape as this tool):

- Nonces below 2^128, 6 signatures, dimension 8: key
  recovered, LLL 29.0 s
- Nonces below 2^160, 5 signatures (regression config):
  key recovered, LLL 13.5 s

On this machine the small-scale ladder measures:

- Nonces below 2^64, 4 signatures: key recovered, LLL 3.3 s
- Nonces below 2^80, 4 signatures: key recovered, LLL 3.4 s
- Nonces below 2^96, 5 signatures: key recovered, LLL 8.1 s

Bias is cumulative evidence. Six signatures at 128 leaked
bits each carry 768 bits of constraint on a 256-bit secret,
which is why the attack works at all, and why reducing the
bias (smaller known part of each nonce) needs more
signatures and BKZ. Removing the bias entirely (RFC 6979
deterministic nonces, or a proper RNG) leaves the attack
with nothing to stand on.

## Limits

- Pure Python exact-fraction LLL is slow: this tool is for
  audit-size cases (a handful of signatures, nonces below
  about 2^160), not for the dozens to hundreds of signatures
  and smaller biases that real nonce-bias research uses.
  Those need fpylll or SageMath with BKZ.
- The attack needs biased nonces. Uniformly random nonces
  give no short vector, and the tool reports that honestly
  as exit code 1.
- The demo and generate commands work on synthetic keys
  you create for the audit. This tool recovers YOUR OWN key
  from YOUR OWN signatures only. It never accepts or
  processes anyone else's keys, never checks balances,
  never touches a network, and cannot help with a key
  whose signatures you do not hold.
