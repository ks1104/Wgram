# Encrypting Equations: original project

The algorithm templates and the end-term report of the SciMathSoc (IIT Kanpur) group project
*Encrypting Equations*. The messenger in this repository is built on them: it re-implements each
algorithm in the browser, in [`static/js/crypto/`](../static/js/crypto). The repository's
[README](../README.md#changes-from-the-project-templates) lists what changed and the bugs found in
the templates.

The files are the originals, unchanged.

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

One folder per algorithm:

| Algorithm | Files | In the messenger |
|---|---|---|
| [RSA](algorithms/RSA) | [`RSA-GMP.c`](algorithms/RSA/RSA-GMP.c), [`String_RSA.cpp`](algorithms/RSA/String_RSA.cpp) | RSA + AES-128 scheme (RSA wraps each message key) |
| [Chinese Remainder Theorem](algorithms/CRT) | [`String_CRT.cpp`](algorithms/CRT/String_CRT.cpp) | RSA decryption, which uses the CRT to work mod p and mod q separately |
| [Diffie–Hellman key exchange](algorithms/Diffie-Hellman) | [`String_Difflie-Hellmam_Key_Exchange.cpp`](algorithms/Diffie-Hellman/String_Difflie-Hellmam_Key_Exchange.cpp) | DH-2048 + AES-128 scheme |
| [Elliptic curves](algorithms/Elliptic-Curves) | [`ecc_rational_addition.c`](algorithms/Elliptic-Curves/ecc_rational_addition.c), [`ecc_finite.c`](algorithms/Elliptic-Curves/ecc_finite.c) | The curve arithmetic behind ECDH and EC-ElGamal (secp256k1 and the report's toy curve) |
| [Elliptic-curve Diffie–Hellman (ECDH)](algorithms/ECDH) | [`ECDH.c`](algorithms/ECDH/ECDH.c) | ECDH + AES-128 (the default scheme), and the deliberately weak report-curve ECDH |
| [Elliptic-curve ElGamal](algorithms/EC-ElGamal) | [`elgamal.c`](algorithms/EC-ElGamal/elgamal.c) | EC-ElGamal + AES-128, and the deliberately weak report-curve EC-ElGamal |
| [AES-128](algorithms/AES-128) | [`AES_128bit_encryption.ipynb`](algorithms/AES-128/AES_128bit_encryption.ipynb) | Every scheme: message bodies, photos and the password vault are encrypted with AES-128 |
| [Rabin cryptosystem](algorithms/Rabin) | [`Rabin_Cryptosystem.ipynb`](algorithms/Rabin/Rabin_Cryptosystem.ipynb) | Rabin + AES-128 scheme |
| [Paillier cryptosystem](algorithms/Paillier) | [`Pallier_CyrptoSystem.ipynb`](algorithms/Paillier/Pallier_CyrptoSystem.ipynb) | Paillier + AES-128 scheme, and the secret-sum polls |
| [Affine cipher](algorithms/Affine-Cipher) | [`Affine_encryption.cpp`](algorithms/Affine-Cipher/Affine_encryption.cpp) | Affine scheme (one-to-one chats, text only), which Eve breaks by brute force |
| [Hill cipher](algorithms/Hill-Cipher) | [`Hill_Cipher _algorithm.py`](algorithms/Hill-Cipher/Hill_Cipher%20_algorithm.py) | Hill scheme (one-to-one chats, text only) |
| [Big-number arithmetic on strings](algorithms/String-Arithmetic) | [`String_Functions_Snippet.cpp`](algorithms/String-Arithmetic/String_Functions_Snippet.cpp) | The BigInt helpers in `static/js/crypto/bigint.js` |

## Running them

- C files use GMP: `gcc ECDH.c -lgmp -o ecdh && ./ecdh`.
- C++ files need only the standard library: `g++ String_RSA.cpp -o rsa && ./rsa`.
- The Hill cipher needs numpy: `python "Hill_Cipher _algorithm.py"`.
- The notebooks (AES-128, Rabin, Paillier) open in Jupyter or Google Colab, and GitHub shows them
  with their saved outputs.
