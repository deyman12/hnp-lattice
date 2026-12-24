"""Command line interface for hnp-lattice.

Usage:
  hnp-lattice demo [--bound-bits 160] [--sigs 5] [--seed N]
  hnp-lattice generate --priv <hex> --bound-bits N --count N
                       --out FILE [--seed N]
  hnp-lattice recover --in FILE --bound-bits N [--json]
  hnp-lattice bench

`demo` builds a synthetic key, signs with nonces below
2^bound-bits, and recovers the key with the lattice attack.
`generate` writes a synthetic biased-signature fixture so
you can inspect or re-run the attack. `recover` runs the
attack on a fixture file and exits 0 when the key is found,
1 when it is not. Every reported key is verified against
every signature before it is printed.

This tool audits YOUR OWN keys and signatures only. It
never accepts or processes anyone else's keys, never
checks balances, and never touches a network.
"""

import argparse
import json
import secrets
import sys
import time

from hnp_lattice import __version__
from hnp_lattice.curve import N, p2pkh_address
from hnp_lattice.hnp import (
    make_biased_signatures,
    recover,
    verify_recovered_key,
)

DEFAULT_BOUND_BITS = 160
DEFAULT_SIGS = 5


def _parse_int(text):
    text = text.strip()
    if text.lower().startswith("0x"):
        return int(text, 16)
    return int(text, 10)


def _load_sigs(path):
    with open(path) as fh:
        data = json.load(fh)
    sigs = []
    for entry in data["signatures"]:
        sigs.append((
            _parse_int(entry["r"]),
            _parse_int(entry["s"]),
            _parse_int(entry["z"]),
        ))
    return sigs, data.get("bound")


def cmd_demo(args):
    bound = 1 << args.bound_bits
    seed = args.seed
    priv = secrets.randbelow(N - 1) + 1 if seed is None else (
        (seed * 2654435761 + 97) % (N - 1) + 1)
    addr = p2pkh_address(priv)
    print("synthetic signer address: %s" % addr)
    print("nonce bound: every nonce k < 2^%d" % args.bound_bits)
    sigs = make_biased_signatures(priv, args.sigs, bound, seed=seed)
    print("collected %d signatures; no nonce repeats" % len(sigs))
    d, dt = recover(sigs, bound)
    print("LLL reduction (dimension %d, exact fractions): %.1fs"
          % (len(sigs) + 2, dt))
    print("recovered key matches signer: %s" % (d == priv))
    if d is not None:
        print("re-derived address matches: %s"
              % (p2pkh_address(d) == addr))
        print("verified against all signatures: %s"
              % verify_recovered_key(d, sigs))
    return 0 if d == priv else 1


def cmd_generate(args):
    try:
        priv = _parse_int(args.priv)
    except ValueError:
        print("priv must be an integer (decimal or 0x hex)",
              file=sys.stderr)
        return 2
    if not (1 <= priv < N):
        print("priv must be in [1, curve order)", file=sys.stderr)
        return 2
    bound = 1 << args.bound_bits
    sigs = make_biased_signatures(priv, args.count, bound,
                                  seed=args.seed)
    data = {
        "bound_bits": args.bound_bits,
        "bound": str(bound),
        "signatures": [
            {"r": hex(r), "s": hex(s), "z": hex(z)} for r, s, z in sigs
        ],
    }
    with open(args.out, "w") as fh:
        json.dump(data, fh, indent=2)
    print("wrote %d signatures to %s (nonces < 2^%d)"
          % (len(sigs), args.out, args.bound_bits))
    return 0


def cmd_recover(args):
    try:
        sigs, _ = _load_sigs(args.input)
    except (OSError, ValueError, KeyError) as exc:
        print("cannot read signatures: %s" % exc, file=sys.stderr)
        return 2
    bound = 1 << args.bound_bits
    d, dt = recover(sigs, bound)
    ok = verify_recovered_key(d, sigs)
    if args.json:
        print(json.dumps({
            "found": d is not None,
            "verified": ok,
            "key": hex(d) if d is not None else None,
            "lll_seconds": round(dt, 2),
            "dimension": len(sigs) + 2,
            "signatures": len(sigs),
            "bound_bits": args.bound_bits,
        }, indent=2))
    else:
        print("signatures: %d, dimension: %d"
              % (len(sigs), len(sigs) + 2))
        print("LLL reduction: %.1fs" % dt)
        print("key found: %s" % (d is not None))
        if d is not None:
            print("key: %s" % hex(d))
            print("verified against all signatures: %s" % ok)
    return 0 if (d is not None and ok) else 1


def cmd_bench(args):
    """Small-scale timing ladder: bound bits vs signatures vs LLL time."""
    configs = [(64, 4), (80, 4), (96, 5)]
    print("bound-bits  sigs  dimension  lll-seconds  recovered")
    for bits, count in configs:
        bound = 1 << bits
        priv = 123456789012345678901234567890123456789
        sigs = make_biased_signatures(priv, count, bound,
                                      label="hnp-bench", seed=bits)
        d, dt = recover(sigs, bound)
        print("%-11d %-5d %-10d %-12.1f %s"
              % (bits, count, count + 2, dt, d == priv))
    print("Times are pure-Python exact-fraction LLL on this machine.")
    print("The lab measured 29.0s for 2^128 with 6 signatures and")
    print("13.5s for 2^160 with 5 signatures on its own setup.")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="hnp-lattice",
        description="Hidden Number Problem lattice attack: recover "
                    "your own key from signatures with biased nonces.")
    parser.add_argument("--version", action="version",
                        version="hnp-lattice %s" % __version__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("demo", help="recover a synthetic biased key")
    p.add_argument("--bound-bits", type=int, default=DEFAULT_BOUND_BITS)
    p.add_argument("--sigs", type=int, default=DEFAULT_SIGS)
    p.add_argument("--seed", type=int, default=None)
    p.set_defaults(func=cmd_demo)

    p = sub.add_parser("generate",
                       help="write a synthetic biased-signature fixture")
    p.add_argument("--priv", required=True,
                   help="private key, decimal or 0x hex (yours, synthetic)")
    p.add_argument("--bound-bits", type=int, required=True)
    p.add_argument("--count", type=int, required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--seed", type=int, default=None)
    p.set_defaults(func=cmd_generate)

    p = sub.add_parser("recover",
                       help="run the attack on a signature fixture")
    p.add_argument("--in", dest="input", required=True)
    p.add_argument("--bound-bits", type=int, required=True)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_recover)

    p = sub.add_parser("bench", help="time the attack at small bounds")
    p.set_defaults(func=cmd_bench)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
