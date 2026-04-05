"""Unit tests for cipher implementations."""

from backend import ciphers, ciphers_vigener


def test_simple_substitution_roundtrip():
    """Ensure simple substitution encrypt/decrypt roundtrips."""
    alphabet = "abc"
    key = "bca"
    text = "ab cab"
    cipher = ciphers.simple_substitution_encrypt(text, alphabet, key)
    assert cipher == "bc abc"
    plain = ciphers.simple_substitution_decrypt(cipher, alphabet, key)
    assert plain == text


def test_affine_roundtrip():
    """Ensure affine cipher invertibility with valid key."""
    alphabet = "abcdefghijklmnopqrstuvwxyz"
    a, b = 5, 8
    text = "attack at dawn"
    cipher = ciphers.affine_encrypt(text, alphabet, a, b)
    assert cipher != text
    plain = ciphers.affine_decrypt(cipher, alphabet, a, b)
    assert plain == text


def test_affine_recurrent_roundtrip():
    """Ensure affine recurrent roundtrip with cycling keys."""
    alphabet = "abcdefghijklmnopqrstuvwxyz"
    a_seq = [5, 7]
    b_seq = [8, 3]
    text = "defend the east wall"
    cipher = ciphers.affine_recurrent_encrypt(text, alphabet, a_seq, b_seq)
    assert cipher != text
    plain = ciphers.affine_recurrent_decrypt(cipher, alphabet, a_seq, b_seq)
    assert plain == text


def test_affine_invalid_key_raises():
    """Raise when affine key not coprime with alphabet size."""
    alphabet = "abcd"
    try:
        ciphers.affine_encrypt("test", alphabet, 2, 1)
    except ciphers.CipherInputError:
        return
    raise AssertionError("Expected CipherInputError for non-coprime key.")


def test_vigenere_repeating_roundtrip():
    alphabet = "abcdefghijklmnopqrstuvwxyz"
    text = "attack at dawn"
    key = "lemon"
    c = ciphers_vigener.vigenere_encrypt(text, alphabet, key, "repeating")
    p = ciphers_vigener.vigenere_decrypt(c, alphabet, key, "repeating")
    assert p == text


def test_vigenere_autokey_plain_roundtrip():
    alphabet = "abcdefghijklmnopqrstuvwxyz"
    text = "hello"
    key = "k"
    c = ciphers_vigener.vigenere_encrypt(text, alphabet, key, "autokey_plaintext")
    p = ciphers_vigener.vigenere_decrypt(c, alphabet, key, "autokey_plaintext")
    assert p == text


def test_vigenere_autokey_cipher_roundtrip():
    alphabet = "abcdefghijklmnopqrstuvwxyz"
    text = "abc"
    key = "x"
    c = ciphers_vigener.vigenere_encrypt(text, alphabet, key, "autokey_ciphertext")
    p = ciphers_vigener.vigenere_decrypt(c, alphabet, key, "autokey_ciphertext")
    assert p == text


def test_vigenere_repeating_known_vector():
    """Hand check: a,b,c + key ab -> a,c,c for m=3 (0+0,1+1,2+0 mod 3)."""
    alphabet = "abc"
    plain = "abc"
    key = "ab"
    c = ciphers_vigener.vigenere_encrypt(plain, alphabet, key, "repeating")
    assert c == "acc"
    assert ciphers_vigener.vigenere_decrypt(c, alphabet, key, "repeating") == plain


def test_vigenere_empty_keyword_raises():
    try:
        ciphers_vigener.vigenere_encrypt("a", "ab", "", "repeating")
    except ciphers.CipherInputError:
        return
    raise AssertionError("Expected CipherInputError for empty keyword.")
