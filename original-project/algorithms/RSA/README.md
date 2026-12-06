# RSA

RSA key generation, encryption and decryption: one version with GMP, one with numbers held as decimal strings.

| File | Run it |
|---|---|
| [`RSA-GMP.c`](RSA-GMP.c) | `gcc RSA-GMP.c -lgmp -o program && ./program   # needs GMP` |
| [`String_RSA.cpp`](String_RSA.cpp) | `g++ String_RSA.cpp -o program && ./program` |

**In the messenger:** RSA + AES-128 scheme (RSA wraps each message key).

**In the report:** chapter 3 of the [end-term report](../../report/Encrypting_equations_report.pdf).

These are the original project files, unchanged. The repository's [README](../../../README.md#changes-from-the-project-templates)
lists what the messenger changed and the bugs found in the templates.
