# Encrypting Equations: original project

The algorithm templates and the end-term report of the SciMathSoc (IIT Kanpur) group project
*Encrypting Equations*. The messenger in this repository is built on them: it re-implements each
algorithm in the browser, in [`static/js/crypto/`](../static/js/crypto). The repository's
[README](../README.md#changes-from-the-project-templates) lists what changed and the bugs found in
the templates.

The files are the originals, unchanged. The project's own repository is
[Bing-Chilling-07/SciMathSoc-Encrypting-Eqns](https://github.com/Bing-Chilling-07/SciMathSoc-Encrypting-Eqns)
(fork: [ks1104/SciMathSoc-Encrypting-Eqns](https://github.com/ks1104/SciMathSoc-Encrypting-Eqns)).

## End-term report

[**Encrypting_equations_report.pdf**](report/Encrypting_equations_report.pdf) (34 pages, September 2025):

1. Introduction
2. Mathematical prerequisites: Galois field multiplication, binary exponentiation, the discrete
   logarithm problem, elliptic curves, Miller–Rabin
3. RSA encryption
4. Diffie–Hellman key exchange, including ECDH
5. ElGamal encryption, including elliptic-curve ElGamal
6. AES encryption
7. Lattice cryptography

## Algorithms

All the templates are in [`algorithms/`](algorithms):

| Algorithm | Files | In the messenger |
|---|---|---|
| RSA | [`RSA-GMP.c`](algorithms/RSA-GMP.c), [`String_RSA.cpp`](algorithms/String_RSA.cpp) | RSA + AES-128 scheme (RSA wraps each message key) |
| Chinese Remainder Theorem | [`String_CRT.cpp`](algorithms/String_CRT.cpp) | RSA decryption, which uses the CRT to work mod p and mod q separately |
| Diffie–Hellman key exchange | [`String_Difflie-Hellmam_Key_Exchange.cpp`](algorithms/String_Difflie-Hellmam_Key_Exchange.cpp) | DH-2048 + AES-128 scheme |
| Elliptic curves | [`ecc_rational_addition.c`](algorithms/ecc_rational_addition.c), [`ecc_finite.c`](algorithms/ecc_finite.c) | The curve arithmetic behind ECDH and EC-ElGamal (secp256k1 and the report's toy curve) |
| Elliptic-curve Diffie–Hellman (ECDH) | [`ECDH.c`](algorithms/ECDH.c) | ECDH + AES-128 (the default scheme), and the deliberately weak report-curve ECDH |
| Elliptic-curve ElGamal | [`elgamal.c`](algorithms/elgamal.c) | EC-ElGamal + AES-128, and the deliberately weak report-curve EC-ElGamal |
| AES-128 | [`AES_128bit_encryption.ipynb`](algorithms/AES_128bit_encryption.ipynb) | Every scheme: message bodies, photos and the password vault are encrypted with AES-128 |
| Rabin cryptosystem | [`Rabin_Cryptosystem.ipynb`](algorithms/Rabin_Cryptosystem.ipynb) | Rabin + AES-128 scheme |
| Paillier cryptosystem | [`Pallier_CyrptoSystem.ipynb`](algorithms/Pallier_CyrptoSystem.ipynb) | Paillier + AES-128 scheme, and the secret-sum polls |
| Affine cipher | [`Affine_encryption.cpp`](algorithms/Affine_encryption.cpp) | Affine scheme (one-to-one chats, text only), which Eve breaks by brute force |
| Hill cipher | [`Hill_Cipher _algorithm.py`](algorithms/Hill_Cipher%20_algorithm.py) | Hill scheme (one-to-one chats, text only) |
| Big-number arithmetic on strings | [`String_Functions_Snippet.cpp`](algorithms/String_Functions_Snippet.cpp) | The BigInt helpers in `static/js/crypto/bigint.js` |

## Running them

- C files use GMP: `gcc ECDH.c -lgmp -o ecdh && ./ecdh`.
- C++ files need only the standard library: `g++ String_RSA.cpp -o rsa && ./rsa`.
- The Hill cipher needs numpy: `python "Hill_Cipher _algorithm.py"`.
- The notebooks (AES-128, Rabin, Paillier) open in Jupyter or Google Colab, and GitHub shows them
  with their saved outputs.
