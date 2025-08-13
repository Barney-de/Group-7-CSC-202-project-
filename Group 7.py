#!/usr/bin/env python3
"""
Crypto & Number Theory CLI Toolkit
----------------------------------
This CLI application provides:
- Prime number algorithms (Sieve of Eratosthenes, primality testing)
- Modular arithmetic operations (addition, multiplication, modular inverse)
- GCD and LCM using Euclidean algorithm
- Cryptographic ciphers (Caesar, Vigenère, RSA)
- Number patterns and sequences analysis
- Cryptographic reports with security assessments
- Object-oriented design with error handling and file operations

Author: Group 7 Project
Language: Python 3.8+ (Standard Libraries Only)
"""

import math
import itertools
import random
import sys
from datetime import datetime


# =========================================================
#                  UTILITY FUNCTIONS
# =========================================================
def input_int(prompt, min_val=None, max_val=None):
    """
    Safely take integer input from the user.
    Ensures value is within optional min_val and max_val.
    """
    while True:
        try:
            val = int(input(prompt))
            if (min_val is not None and val < min_val) or (max_val is not None and val > max_val):
                print(f"Value must be between {min_val} and {max_val}. Try again.")
                continue
            return val
        except ValueError:
            print("Invalid input. Please enter an integer.")


def save_to_file(filename, content):
    """
    Appends content to a text file for logging or reporting.
    """
    try:
        with open(filename, 'a') as f:
            f.write(content + "\n")
        print(f"[INFO] Report saved to {filename}")
    except Exception as e:
        print(f"Error saving to file: {e}")


# =========================================================
#                  PRIME TOOLS CLASS
# =========================================================
class PrimeTools:
    """Provides prime number algorithms."""

    @staticmethod
    def sieve_of_eratosthenes(n):
        """
        Generate all prime numbers up to n using the Sieve of Eratosthenes.
        Time Complexity: O(n log log n)
        """
        if n < 2:
            return []
        sieve = [True] * (n + 1)
        sieve[0] = sieve[1] = False
        for i in range(2, int(n**0.5) + 1):
            if sieve[i]:
                for j in range(i * i, n + 1, i):
                    sieve[j] = False
        return [i for i, is_prime in enumerate(sieve) if is_prime]

    @staticmethod
    def is_prime(num):
        """
        Check if a number is prime.
        Optimized for numbers > 3 by skipping even numbers and multiples of 3.
        """
        if num <= 1:
            return False
        if num <= 3:
            return True
        if num % 2 == 0 or num % 3 == 0:
            return False
        i = 5
        while i * i <= num:
            if num % i == 0 or num % (i + 2) == 0:
                return False
            i += 6
        return True


# =========================================================
#                  MODULAR ARITHMETIC CLASS
# =========================================================
class ModularArithmetic:
    """Implements modular operations like addition, multiplication, and inverses."""

    @staticmethod
    def mod_add(a, b, m):
        """(a + b) mod m"""
        return (a + b) % m

    @staticmethod
    def mod_mul(a, b, m):
        """(a * b) mod m"""
        return (a * b) % m

    @staticmethod
    def mod_inverse(a, m):
        """
        Find modular inverse of a under modulo m using Extended Euclidean Algorithm.
        Returns x such that (a*x) % m = 1.
        """
        g, x, _ = ModularArithmetic.ext_gcd(a, m)
        if g != 1:
            raise ValueError("Inverse does not exist because gcd(a, m) != 1.")
        return x % m

    @staticmethod
    def ext_gcd(a, b):
        """
        Extended Euclidean Algorithm.
        Returns gcd, x, y such that ax + by = gcd(a, b).
        """
        if a == 0:
            return b, 0, 1
        g, x1, y1 = ModularArithmetic.ext_gcd(b % a, a)
        x = y1 - (b // a) * x1
        y = x1
        return g, x, y

    @staticmethod
    def gcd(a, b):
        """Greatest Common Divisor using Python's built-in gcd."""
        return math.gcd(a, b)

    @staticmethod
    def lcm(a, b):
        """Least Common Multiple."""
        return abs(a * b) // math.gcd(a, b)


# =========================================================
#                  CIPHER CLASSES
# =========================================================
class CaesarCipher:
    """Caesar Cipher implementation."""

    @staticmethod
    def encrypt(text, shift):
        """
        Encrypt text by shifting letters by 'shift'.
        Non-letter characters remain unchanged.
        """
        result = []
        for ch in text:
            if ch.isalpha():
                base = 'A' if ch.isupper() else 'a'
                result.append(chr((ord(ch) - ord(base) + shift) % 26 + ord(base)))
            else:
                result.append(ch)
        return ''.join(result)

    @staticmethod
    def decrypt(cipher, shift):
        """Decrypt Caesar Cipher by reversing the shift."""
        return CaesarCipher.encrypt(cipher, -shift)


class VigenereCipher:
    """Vigenère Cipher implementation."""

    @staticmethod
    def encrypt(text, key):
        """
        Encrypt text using the Vigenère Cipher with key.
        Each letter shift depends on key's letter.
        """
        result = []
        key = key.lower()
        ki = 0
        for ch in text:
            if ch.isalpha():
                shift = ord(key[ki % len(key)]) - ord('a')
                base = 'A' if ch.isupper() else 'a'
                result.append(chr((ord(ch) - ord(base) + shift) % 26 + ord(base)))
                ki += 1
            else:
                result.append(ch)
        return ''.join(result)

    @staticmethod
    def decrypt(cipher, key):
        """Decrypt Vigenère Cipher."""
        result = []
        key = key.lower()
        ki = 0
        for ch in cipher:
            if ch.isalpha():
                shift = ord(key[ki % len(key)]) - ord('a')
                base = 'A' if ch.isupper() else 'a'
                result.append(chr((ord(ch) - ord(base) - shift) % 26 + ord(base)))
                ki += 1
            else:
                result.append(ch)
        return ''.join(result)


class RSA:
    """RSA encryption and decryption."""

    @staticmethod
    def generate_keys(p, q):
        """
        Generate RSA public and private keys.
        Requires p and q to be prime.
        """
        if not PrimeTools.is_prime(p) or not PrimeTools.is_prime(q):
            raise ValueError("Both numbers must be prime.")
        n = p * q
        phi = (p - 1) * (q - 1)
        e = 65537
        if math.gcd(e, phi) != 1:
            e = 3
        d = ModularArithmetic.mod_inverse(e, phi)
        return (e, n), (d, n)

    @staticmethod
    def encrypt(message, public_key):
        """Encrypt a string message using the public key."""
        e, n = public_key
        return [pow(ord(char), e, n) for char in message]

    @staticmethod
    def decrypt(cipher, private_key):
        """Decrypt a list of integers using the private key."""
        d, n = private_key
        return ''.join([chr(pow(c, d, n)) for c in cipher])


# =========================================================
#                  NUMBER PATTERNS
# =========================================================
class NumberPatterns:
    """Analyze and generate number sequences and patterns."""

    @staticmethod
    def arithmetic_sequence(a1, d, n):
        """Generate an arithmetic sequence of n terms."""
        return [a1 + i * d for i in range(n)]

    @staticmethod
    def geometric_sequence(a1, r, n):
        """Generate a geometric sequence of n terms."""
        return [a1 * (r ** i) for i in range(n)]

    @staticmethod
    def prime_gaps(limit):
        """Compute gaps between consecutive primes up to 'limit'."""
        primes = PrimeTools.sieve_of_eratosthenes(limit)
        return [primes[i + 1] - primes[i] for i in range(len(primes) - 1)]


# =========================================================
#                  REPORT MANAGER
# =========================================================
class ReportManager:
    """Handles saving logs and reports."""

    @staticmethod
    def log_operation(description, result):
        """
        Save operation results to crypto_report.txt with a timestamp.
        """
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        content = f"[{timestamp}] {description}: {result}"
        save_to_file("crypto_report.txt", content)


# =========================================================
#                  CLI MENUS
# =========================================================
def main_menu():
    """
    Main CLI menu loop.
    """
    while True:
        print("\n==== CLI Crypto & Number Theory Toolkit ====")
        print("1. Prime Number Tools")
        print("2. Modular Arithmetic")
        print("3. Cryptographic Ciphers")
        print("4. Number Patterns")
        print("5. Exit")
        choice = input("Select an option: ")

        if choice == "1":
            prime_menu()
        elif choice == "2":
            modular_menu()
        elif choice == "3":
            crypto_menu()
        elif choice == "4":
            pattern_menu()
        elif choice == "5":
            print("Exiting application. Goodbye!")
            sys.exit()
        else:
            print("Invalid option. Try again.")


# ------------------- Submenus -------------------
def prime_menu():
    """Menu for prime number tools."""
    print("\n-- Prime Tools --")
    n = input_int("Generate primes up to: ", 2)
    primes = PrimeTools.sieve_of_eratosthenes(n)
    print(f"Primes up to {n}: {primes}")
    ReportManager.log_operation(f"Primes up to {n}", str(primes))


def modular_menu():
    """Menu for modular arithmetic operations."""
    print("\n-- Modular Arithmetic --")
    a = input_int("Enter a: ")
    b = input_int("Enter b: ")
    m = input_int("Enter modulus: ", 1)
    print(f"(a + b) mod m = {ModularArithmetic.mod_add(a, b, m)}")
    print(f"(a * b) mod m = {ModularArithmetic.mod_mul(a, b, m)}")
    try:
        inv = ModularArithmetic.mod_inverse(a, m)
        print(f"Inverse of a mod m = {inv}")
    except ValueError as e:
        print(e)


def crypto_menu():
    """Menu for cryptographic ciphers."""
    print("\n-- Cryptographic Ciphers --")
    print("1. Caesar Cipher")
    print("2. Vigenère Cipher")
    print("3. RSA")
    ch = input("Choose cipher: ")
    if ch == "1":
        text = input("Enter text: ")
        shift = input_int("Enter shift: ")
        enc = CaesarCipher.encrypt(text, shift)
        dec = CaesarCipher.decrypt(enc, shift)
        print(f"Encrypted: {enc}, Decrypted: {dec}")
        ReportManager.log_operation("Caesar Cipher", f"Encrypted: {enc}")
    elif ch == "2":
        text = input("Enter text: ")
        key = input("Enter key: ")
        enc = VigenereCipher.encrypt(text, key)
        dec = VigenereCipher.decrypt(enc, key)
        print(f"Encrypted: {enc}, Decrypted: {dec}")
        ReportManager.log_operation("Vigenère Cipher", f"Encrypted: {enc}")
    elif ch == "3":
        p = input_int("Enter prime p: ")
        q = input_int("Enter prime q: ")
        try:
            pub, priv = RSA.generate_keys(p, q)
            msg = input("Enter message: ")
            enc = RSA.encrypt(msg, pub)
            dec = RSA.decrypt(enc, priv)
            print(f"Encrypted: {enc}, Decrypted: {dec}")
            ReportManager.log_operation("RSA Cipher", f"Encrypted: {enc}")
        except ValueError as e:
            print(e)


def pattern_menu():
    """Menu for number patterns and sequences."""
    print("\n-- Number Patterns --")
    a1 = input_int("Enter first term: ")
    d = input_int("Enter difference (for arithmetic): ")
    n = input_int("Enter number of terms: ", 1)
    arith = NumberPatterns.arithmetic_sequence(a1, d, n)
    print(f"Arithmetic sequence: {arith}")
    ReportManager.log_operation("Arithmetic Sequence", str(arith))


# =========================================================
#                  UNIT TESTS
# =========================================================
def run_tests():
    """
    Basic unit tests for critical functions.
    """
    assert PrimeTools.is_prime(7)
    assert not PrimeTools.is_prime(8)
    assert ModularArithmetic.gcd(54, 24) == 6
    assert ModularArithmetic.lcm(4, 5) == 20
    assert CaesarCipher.decrypt(CaesarCipher.encrypt("ABC", 3), 3) == "ABC"
    assert VigenereCipher.decrypt(VigenereCipher.encrypt("HELLO", "KEY"), "KEY") == "HELLO"
    print("[TESTS PASSED]")


# =========================================================
#                  ENTRY POINT
# =========================================================
if __name__ == "__main__":
    run_tests()  # Run tests before starting the CLI
    main_menu()

# Placeholder for the crypto_toolkit.py code
# (Insert the fully commented Python code here)
