"""Базовые реализации шифров для крипто-лаборатории.

Все функции чистые, валидируют входные данные и выполняют проверки
на уникальность алфавита и корректность ключей.
"""

from __future__ import annotations

from typing import Dict, Iterable, List, Sequence, Tuple


class CipherInputError(ValueError):
    """Исключение для неверных параметров шифров."""


def _assert_non_empty_alphabet(alphabet: str) -> str:
    """Проверить, что алфавит непустой и без повторов.

    :param alphabet: Строка символов алфавита.
    :raises CipherInputError: Если алфавит пуст или содержит дубликаты.
    :returns: Валидированный алфавит.
    """
    if not alphabet:
        raise CipherInputError("Алфавит не должен быть пустым.")
    if len(set(alphabet)) != len(alphabet):
        raise CipherInputError("Символы алфавита должны быть уникальны.")
    return alphabet


def _build_index(alphabet: str) -> Dict[str, int]:
    """Создать отображение символ -> индекс."""
    return {ch: idx for idx, ch in enumerate(alphabet)}


def _mod_inverse(a: int, m: int) -> int:
    """Вычислить обратный по модулю с помощью расширенного алгоритма Евклида.

    :param a: Коэффициент ``a`` из аффинного шифра.
    :param m: Модуль, равный длине алфавита.
    :raises CipherInputError: Если обратного элемента не существует.
    :returns: ``x`` такое, что ``(a * x) % m == 1``.
    """
    t, new_t = 0, 1
    r, new_r = m, a % m
    while new_r:
        quotient = r // new_r
        t, new_t = new_t, t - quotient * new_t
        r, new_r = new_r, r - quotient * new_r
    if r != 1:
        raise CipherInputError(f"a={a} и m={m} не взаимно просты — обратного нет")
    return t % m


# ---------- Simple substitution ----------
def validate_substitution_key(key: str, alphabet: str) -> None:
    """Проверить ключ как перестановку алфавита.

    :param key: Перестановка символов.
    :param alphabet: Алфавит, задающий допустимые символы.
    :raises CipherInputError: Если ключ некорректен.
    """
    _assert_non_empty_alphabet(alphabet)
    if len(key) != len(alphabet):
        raise CipherInputError("Длина ключа должна совпадать с длиной алфавита.")
    if set(key) != set(alphabet):
        raise CipherInputError("Ключ должен быть перестановкой алфавита.")


def simple_substitution_encrypt(text: str, alphabet: str, key: str) -> str:
    """Зашифровать текст простой подстановкой.

    :param text: Открытый текст.
    :param alphabet: Алфавит подстановки.
    :param key: Перестановка по позициям.
    :raises CipherInputError: При ошибках алфавита или ключа.
    :returns: Шифртекст.
    """
    _assert_non_empty_alphabet(alphabet)
    validate_substitution_key(key, alphabet)
    index = _build_index(alphabet)
    result = []
    for ch in text:
        if ch in index:
            result.append(key[index[ch]])
        else:
            result.append(ch)
    return "".join(result)


def simple_substitution_decrypt(text: str, alphabet: str, key: str) -> str:
    """Расшифровать текст простой подстановки.

    :param text: Шифртекст.
    :param alphabet: Алфавит подстановки.
    :param key: Перестановка по позициям.
    :raises CipherInputError: При ошибках алфавита или ключа.
    :returns: Открытый текст.
    """
    _assert_non_empty_alphabet(alphabet)
    validate_substitution_key(key, alphabet)
    inverse_index = _build_index(key)
    result = []
    for ch in text:
        if ch in inverse_index:
            result.append(alphabet[inverse_index[ch]])
        else:
            result.append(ch)
    return "".join(result)


# ---------- Affine cipher ----------
def _validate_affine_params(a: int, b: int, m: int) -> None:
    """Проверить ключи аффинного шифра."""
    if m <= 1:
        raise CipherInputError("Длина алфавита должна быть больше 1.")
    if a % m == 0:
        raise CipherInputError("Ключ 'a' не должен делиться на размер алфавита.")
    # will raise if gcd != 1
    _mod_inverse(a, m)
    if not isinstance(b, int):
        raise CipherInputError("Ключ 'b' должен быть целым числом.")


def affine_encrypt(text: str, alphabet: str, a: int, b: int) -> str:
    """Зашифровать текст аффинным шифром ``E(x) = (a*x + b) mod m``.

    :param text: Открытый текст.
    :param alphabet: Алфавит в порядке символов.
    :param a: Мультипликативный ключ, взаимно простой с ``m``.
    :param b: Аддитивный ключ.
    :raises CipherInputError: При некорректных параметрах.
    :returns: Шифртекст.
    """
    alphabet = _assert_non_empty_alphabet(alphabet)
    m = len(alphabet)
    _validate_affine_params(a, b, m)
    index = _build_index(alphabet)
    result = []
    for ch in text:
        if ch in index:
            x = index[ch]
            y = (a * x + b) % m
            result.append(alphabet[y])
        else:
            result.append(ch)
    return "".join(result)


def affine_decrypt(text: str, alphabet: str, a: int, b: int) -> str:
    """Расшифровать аффинный шифр с использованием обратного к ``a``.

    :param text: Шифртекст.
    :param alphabet: Алфавит в порядке символов.
    :param a: Мультипликативный ключ, взаимно простой с ``m``.
    :param b: Аддитивный ключ.
    :raises CipherInputError: При некорректных параметрах.
    :returns: Открытый текст.
    """
    alphabet = _assert_non_empty_alphabet(alphabet)
    m = len(alphabet)
    _validate_affine_params(a, b, m)
    a_inv = _mod_inverse(a, m)
    index = _build_index(alphabet)
    result = []
    for ch in text:
        if ch in index:
            y = index[ch]
            x = (a_inv * (y - b)) % m
            result.append(alphabet[x])
        else:
            result.append(ch)
    return "".join(result)


# ---------- Affine recurrent cipher ----------
def _validate_affine_sequences(
    a_seq: Sequence[int], b_seq: Sequence[int], m: int
) -> None:
    """Убедиться, что начальные ключи для рекуррентного шифра корректны."""
    if not a_seq or not b_seq:
        raise CipherInputError("Последовательности a_seq и b_seq не должны быть пустыми.")
    if len(a_seq) != 2 or len(b_seq) != 2:
        raise CipherInputError("Последовательности a_seq и b_seq должны содержать ровно 2 значения.")
    for idx, a_val in enumerate(a_seq):
        _validate_affine_params(a_val, b_seq[idx], m)


def _generate_affine_keys(
    a_seq: Sequence[int], b_seq: Sequence[int], m: int, length: int,
) -> Tuple[List[int], List[int]]:
    """Развернуть начальные ключи в полную последовательность.

    ``a_n = (a_{n-2} * a_{n-1}) mod m``
    ``b_n = (b_{n-1} + b_{n-2}) mod m``
    """
    a_keys = [a_seq[0], a_seq[1]]
    b_keys = [b_seq[0], b_seq[1]]
    for i in range(2, length):
        a_keys.append((a_keys[i - 2] * a_keys[i - 1]) % m)
        b_keys.append((b_keys[i - 1] + b_keys[i - 2]) % m)
    return a_keys, b_keys


def affine_recurrent_encrypt(
    text: str, alphabet: str, a_seq: Sequence[int], b_seq: Sequence[int]
) -> str:
    """Зашифровать текст рекуррентным аффинным шифром.

    Начальные ключи ``(a_0, b_0), (a_1, b_1)`` задают рекуррентную
    последовательность, которая используется для шифрования каждого символа.

    :param text: Открытый текст.
    :param alphabet: Алфавит в порядке символов.
    :param a_seq: Начальные значения ``a``.
    :param b_seq: Начальные значения ``b``.
    :raises CipherInputError: При некорректных параметрах.
    :returns: Шифртекст.
    """
    alphabet = _assert_non_empty_alphabet(alphabet)
    m = len(alphabet)
    _validate_affine_sequences(a_seq, b_seq, m)
    index = _build_index(alphabet)
    a_keys, b_keys = _generate_affine_keys(a_seq, b_seq, m, len(text))
    result: List[str] = []
    key_pos = 0
    for ch in text:
        if ch in index:
            a = a_keys[key_pos % len(a_keys)]
            b = b_keys[key_pos % len(b_keys)]
            y = (a * index[ch] + b) % m
            result.append(alphabet[y])
            key_pos += 1
        else:
            result.append(ch)
    return "".join(result)


def affine_recurrent_decrypt(
    text: str, alphabet: str, a_seq: Sequence[int], b_seq: Sequence[int]
) -> str:
    """Расшифровать рекуррентный аффинный шифр.

    :param text: Шифртекст.
    :param alphabet: Алфавит в порядке символов.
    :param a_seq: Начальные значения ``a``.
    :param b_seq: Начальные значения ``b``.
    :raises CipherInputError: При некорректных параметрах.
    :returns: Открытый текст.
    """
    alphabet = _assert_non_empty_alphabet(alphabet)
    m = len(alphabet)
    _validate_affine_sequences(a_seq, b_seq, m)
    index = _build_index(alphabet)
    a_keys, b_keys = _generate_affine_keys(a_seq, b_seq, m, len(text))
    result: List[str] = []
    key_pos = 0
    for ch in text:
        if ch in index:
            a_inv = _mod_inverse(a_keys[key_pos % len(a_keys)], m)
            b = b_keys[key_pos % len(b_keys)]
            x = (a_inv * (index[ch] - b)) % m
            result.append(alphabet[x])
            key_pos += 1
        else:
            result.append(ch)
    return "".join(result)
