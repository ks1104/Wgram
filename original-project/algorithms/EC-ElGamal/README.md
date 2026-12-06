# Elliptic-curve ElGamal

ElGamal encryption on an elliptic curve, with messages mapped to curve points.

| File | Run it |
|---|---|
| [`elgamal.c`](elgamal.c) | `gcc elgamal.c -lgmp -o program && ./program   # needs GMP` |

**In the messenger:** EC-ElGamal + AES-128, and the deliberately weak report-curve EC-ElGamal.

**In the report:** chapter 5 of the [end-term report](../../report/Encrypting_equations_report.pdf).

These are the original project files, unchanged. The repository's [README](../../../README.md#changes-from-the-project-templates)
lists what the messenger changed and the bugs found in the templates.
