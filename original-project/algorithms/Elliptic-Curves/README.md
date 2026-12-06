# Elliptic curves

Point addition on elliptic curves, over the rationals (GMP `mpq_t`) and over a finite field.

| File | Run it |
|---|---|
| [`ecc_rational_addition.c`](ecc_rational_addition.c) | `gcc ecc_rational_addition.c -lgmp -o program && ./program   # needs GMP` |
| [`ecc_finite.c`](ecc_finite.c) | `gcc ecc_finite.c -lgmp -o program && ./program   # needs GMP` |

**In the messenger:** the curve arithmetic behind ECDH and EC-ElGamal (secp256k1 and the report's toy curve).

**In the report:** chapter 2.4–2.7 of the [end-term report](../../report/Encrypting_equations_report.pdf).

These are the original project files, unchanged. The repository's [README](../../../README.md#changes-from-the-project-templates)
lists what the messenger changed and the bugs found in the templates.
