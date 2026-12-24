"""Exact LLL lattice reduction with Fraction arithmetic.

Teaching implementation, correct, not fast: Gram-Schmidt is
recomputed from scratch after every size reduction and swap.
That is deliberate. Production HNP work uses fpylll or SageMath
with BKZ and many more signatures; the mechanism is identical
and this implementation stays dependency free.
"""

from fractions import Fraction


def lll_reduce(basis, delta=Fraction(99, 100)):
    """Reduce a basis of integer rows. Returns a new reduced basis."""
    b = [row[:] for row in basis]
    n = len(b)

    def gram_schmidt():
        mu = [[Fraction(0)] * n for _ in range(n)]
        bstar = []
        norms = []
        for i in range(n):
            v = [Fraction(x) for x in b[i]]
            for j in range(i):
                num = sum(Fraction(b[i][k]) * bstar[j][k] for k in range(n))
                mu[i][j] = num / norms[j]
                v = [v[k] - mu[i][j] * bstar[j][k] for k in range(n)]
            bstar.append(v)
            norms.append(sum(x * x for x in v))
        return mu, norms

    mu, norms = gram_schmidt()
    k = 1
    while k < n:
        for j in range(k - 1, -1, -1):
            if abs(mu[k][j]) > Fraction(1, 2):
                q = round(mu[k][j])
                b[k] = [b[k][t] - q * b[j][t] for t in range(n)]
                mu, norms = gram_schmidt()
        if norms[k] >= (delta - mu[k][k - 1] ** 2) * norms[k - 1]:
            k += 1
        else:
            b[k], b[k - 1] = b[k - 1], b[k]
            mu, norms = gram_schmidt()
            k = max(k - 1, 1)
    return b
