"""Шифр Виженера и варианты гаммы (практическая работа 3).

Три способа выработки гаммы: повтор лозунга, самоключ по открытому тексту,
самоключ по шифртексту. Арифметика в Z_m, m = |алфавит|.
"""

from __future__ import annotations

from typing import Literal

from .ciphers import CipherInputError, _assert_non_empty_alphabet, _build_index

GammaMode = Literal["repeating", "autokey_plaintext", "autokey_ciphertext"]


def _validate_repeating_key(key: str, alphabet: str, index: dict[str, int]) -> None:
    if not key:
        raise CipherInputError("Лозунг не должен быть пустым.")
    for ch in key:
        if ch not in index:
            raise CipherInputError(
                f"Символ лозунга «{ch}» отсутствует в алфавите."
            )


def _validate_autokey_seed(key: str, alphabet: str, index: dict[str, int]) -> int:
    if len(key) != 1:
        raise CipherInputError(
            "Для самоключа Виженера ключ — ровно один символ алфавита."
        )
    ch = key[0]
    if ch not in index:
        raise CipherInputError(f"Символ ключа «{ch}» отсутствует в алфавите.")
    return index[ch]


def vigenere_encrypt(
    text: str, alphabet: str, key: str, gamma_mode: GammaMode,
) -> str:
    """Зашифровать текст шифром Виженера.

    Символы вне алфавита переносятся без изменений.
    """
    alphabet = _assert_non_empty_alphabet(alphabet)
    m = len(alphabet)
    index = _build_index(alphabet)

    if gamma_mode == "repeating":
        _validate_repeating_key(key, alphabet, index)
        g = [index[c] for c in key]
        r = len(g)
        ki = 0
        out: list[str] = []
        for ch in text:
            if ch not in index:
                out.append(ch)
                continue
            gamma = g[ki % r]
            y = (index[ch] + gamma) % m
            out.append(alphabet[y])
            ki += 1
        return "".join(out)

    if gamma_mode == "autokey_plaintext":
        k0 = _validate_autokey_seed(key, alphabet, index)
        out = []
        prev_x: int | None = None
        for ch in text:
            if ch not in index:
                out.append(ch)
                continue
            x = index[ch]
            gamma = k0 if prev_x is None else prev_x
            y = (x + gamma) % m
            out.append(alphabet[y])
            prev_x = x
        return "".join(out)

    if gamma_mode == "autokey_ciphertext":
        k0 = _validate_autokey_seed(key, alphabet, index)
        out = []
        prev_y: int | None = None
        for ch in text:
            if ch not in index:
                out.append(ch)
                continue
            x = index[ch]
            gamma = k0 if prev_y is None else prev_y
            y = (x + gamma) % m
            out.append(alphabet[y])
            prev_y = y
        return "".join(out)

    raise CipherInputError(f"Неизвестный режим гаммы: {gamma_mode!r}.")  # pragma: no cover


def vigenere_decrypt(
    text: str, alphabet: str, key: str, gamma_mode: GammaMode,
) -> str:
    """Расшифровать шифр Виженера."""
    alphabet = _assert_non_empty_alphabet(alphabet)
    m = len(alphabet)
    index = _build_index(alphabet)

    if gamma_mode == "repeating":
        _validate_repeating_key(key, alphabet, index)
        g = [index[c] for c in key]
        r = len(g)
        ki = 0
        out: list[str] = []
        for ch in text:
            if ch not in index:
                out.append(ch)
                continue
            gamma = g[ki % r]
            x = (index[ch] - gamma) % m
            out.append(alphabet[x])
            ki += 1
        return "".join(out)

    if gamma_mode == "autokey_plaintext":
        k0 = _validate_autokey_seed(key, alphabet, index)
        out = []
        prev_x: int | None = None
        for ch in text:
            if ch not in index:
                out.append(ch)
                continue
            y = index[ch]
            gamma = k0 if prev_x is None else prev_x
            x = (y - gamma) % m
            out.append(alphabet[x])
            prev_x = x
        return "".join(out)

    if gamma_mode == "autokey_ciphertext":
        k0 = _validate_autokey_seed(key, alphabet, index)
        out = []
        prev_y: int | None = None
        for ch in text:
            if ch not in index:
                out.append(ch)
                continue
            y = index[ch]
            gamma = k0 if prev_y is None else prev_y
            x = (y - gamma) % m
            out.append(alphabet[x])
            prev_y = y
        return "".join(out)

    raise CipherInputError(f"Неизвестный режим гаммы: {gamma_mode!r}.")  # pragma: no cover
