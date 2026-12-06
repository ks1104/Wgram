# Elliptic-curve Diffie–Hellman (ECDH)

Diffie–Hellman on an elliptic curve over a finite field.

| File | Run it |
|---|---|
| [`ECDH.c`](ECDH.c) | `gcc ECDH.c -lgmp -o program && ./program   # needs GMP` |

**In the messenger:** ECDH + AES-128 (the default scheme), and the deliberately weak report-curve ECDH.

**In the report:** chapter 4.2 of the [end-term report](../../report/Encrypting_equations_report.pdf).

These are the original project files, unchanged. The repository's [README](../../../README.md#changes-from-the-project-templates)
lists what the messenger changed and the bugs found in the templates.
