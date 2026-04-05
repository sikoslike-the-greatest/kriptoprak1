"""Unit tests for cipher implementations."""

from backend import ciphers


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
