"""Шифр Хилла и рекуррентный шифр Хилла (практическая работа 2).

Блочные шифры на основе матричных преобразований в Z_m.
"""

from __future__ import annotations

from typing import List

from .ciphers import (
    CipherInputError,
    _assert_non_empty_alphabet,
    _build_index,
    _mod_inverse,
)

Matrix = List[List[int]]


# ---------- Matrix operations ----------
def _mat_determinant(matrix: Matrix, m: int) -> int:
    """Вычислить определитель матрицы по модулю *m* (рекурсивно по первой строке)."""
    n = len(matrix)
    if n == 1:
        return matrix[0][0] % m
    if n == 2:
        return (matrix[0][0] * matrix[1][1] - matrix[0][1] * matrix[1][0]) % m
    det = 0
    for j in range(n):
        minor = [row[:j] + row[j + 1 :] for row in matrix[1:]]
        det += ((-1) ** j) * matrix[0][j] * _mat_determinant(minor, m)
    return det % m


def _mat_multiply(a: Matrix, b: Matrix, m: int) -> Matrix:
    """Перемножить две квадратные матрицы по модулю *m*."""
    n = len(a)
    return [
        [sum(a[i][k] * b[k][j] for k in range(n)) % m for j in range(n)]
        for i in range(n)
    ]


def _mat_vec_multiply(matrix: Matrix, vec: List[int], m: int) -> List[int]:
    """Умножить матрицу на вектор-столбец по модулю *m*."""
    n = len(matrix)
    return [sum(matrix[i][j] * vec[j] for j in range(n)) % m for i in range(n)]


def _mat_inverse(matrix: Matrix, m: int) -> Matrix:
    """Найти обратную матрицу по модулю *m* через присоединённую матрицу."""
    n = len(matrix)
    det = _mat_determinant(matrix, m)
    if det == 0:
        raise CipherInputError(
            "Определитель матрицы ≡ 0 (mod m) — обратная не существует."
        )
    det_inv = _mod_inverse(det, m)
    if n == 1:
        return [[det_inv]]
    adj: Matrix = [[0] * n for _ in range(n)]
    for i in range(n):
        for j in range(n):
            minor = [
                [matrix[r][c] for c in range(n) if c != j]
                for r in range(n)
                if r != i
            ]
            cofactor = ((-1) ** (i + j)) * _mat_determinant(minor, m)
            adj[j][i] = (det_inv * cofactor) % m
    return adj


def _validate_hill_key(matrix: Matrix, m: int) -> None:
    """Проверить, что матрица-ключ квадратная и обратима в Z_m."""
    if not matrix or not matrix[0]:
        raise CipherInputError("Ключевая матрица не может быть пустой.")
    n = len(matrix)
    for row in matrix:
        if len(row) != n:
            raise CipherInputError("Ключевая матрица должна быть квадратной.")
    _mat_inverse(matrix, m)


# ---------- Hill cipher ----------
def hill_encrypt(text: str, alphabet: str, key_matrix: Matrix) -> str:
    """Зашифровать текст шифром Хилла.

    Открытый текст разбивается на блоки длины *n* (размер матрицы-ключа),
    каждый блок умножается на ключевую матрицу по модулю ``|алфавит|``.
    Если длина текста не кратна *n*, добивается первым символом алфавита.

    :param text: Открытый текст.
    :param alphabet: Алфавит в порядке символов.
    :param key_matrix: Квадратная обратимая матрица n×n.
    :returns: Шифртекст.
    """
    alphabet = _assert_non_empty_alphabet(alphabet)
    m = len(alphabet)
    _validate_hill_key(key_matrix, m)
    n = len(key_matrix)
    index = _build_index(alphabet)

    alpha_indices = [index[ch] for ch in text if ch in index]
    while len(alpha_indices) % n != 0:
        alpha_indices.append(0)

    encrypted: List[int] = []
    for i in range(0, len(alpha_indices), n):
        encrypted.extend(_mat_vec_multiply(key_matrix, alpha_indices[i : i + n], m))

    result: List[str] = []
    enc_idx = 0
    for ch in text:
        if ch in index:
            result.append(alphabet[encrypted[enc_idx]])
            enc_idx += 1
        else:
            result.append(ch)
    while enc_idx < len(encrypted):
        result.append(alphabet[encrypted[enc_idx]])
        enc_idx += 1
    return "".join(result)


def hill_decrypt(text: str, alphabet: str, key_matrix: Matrix) -> str:
    """Расшифровать шифр Хилла с помощью обратной матрицы.

    :param text: Шифртекст.
    :param alphabet: Алфавит в порядке символов.
    :param key_matrix: Квадратная обратимая матрица n×n.
    :returns: Открытый текст.
    """
    alphabet = _assert_non_empty_alphabet(alphabet)
    m = len(alphabet)
    _validate_hill_key(key_matrix, m)
    inv_matrix = _mat_inverse(key_matrix, m)
    n = len(key_matrix)
    index = _build_index(alphabet)

    alpha_indices = [index[ch] for ch in text if ch in index]
    while len(alpha_indices) % n != 0:
        alpha_indices.append(0)

    decrypted: List[int] = []
    for i in range(0, len(alpha_indices), n):
        decrypted.extend(_mat_vec_multiply(inv_matrix, alpha_indices[i : i + n], m))

    result: List[str] = []
    dec_idx = 0
    for ch in text:
        if ch in index:
            result.append(alphabet[decrypted[dec_idx]])
            dec_idx += 1
        else:
            result.append(ch)
    return "".join(result)


# ---------- Hill recurrent cipher ----------
def _validate_hill_recurrent_keys(key1: Matrix, key2: Matrix, m: int) -> None:
    """Проверить пару начальных матриц для рекуррентного шифра Хилла."""
    _validate_hill_key(key1, m)
    _validate_hill_key(key2, m)
    if len(key1) != len(key2):
        raise CipherInputError("Размеры ключевых матриц должны совпадать.")


def hill_recurrent_encrypt(
    text: str, alphabet: str, key1: Matrix, key2: Matrix,
) -> str:
    """Зашифровать текст рекуррентным шифром Хилла.

    K_n = K_{n-1} · K_{n-2} (mod m). Каждый блок открытого текста
    шифруется своей ключевой матрицей.

    :param text: Открытый текст.
    :param alphabet: Алфавит в порядке символов.
    :param key1: Первая ключевая матрица.
    :param key2: Вторая ключевая матрица.
    :returns: Шифртекст.
    """
    alphabet = _assert_non_empty_alphabet(alphabet)
    m = len(alphabet)
    _validate_hill_recurrent_keys(key1, key2, m)
    n = len(key1)
    index = _build_index(alphabet)

    alpha_indices = [index[ch] for ch in text if ch in index]
    while len(alpha_indices) % n != 0:
        alpha_indices.append(0)

    num_blocks = len(alpha_indices) // n
    keys: List[Matrix] = [key1, key2]
    for i in range(2, num_blocks):
        keys.append(_mat_multiply(keys[i - 1], keys[i - 2], m))

    encrypted: List[int] = []
    for bi in range(num_blocks):
        block = alpha_indices[bi * n : bi * n + n]
        encrypted.extend(_mat_vec_multiply(keys[bi], block, m))

    result: List[str] = []
    enc_idx = 0
    for ch in text:
        if ch in index:
            result.append(alphabet[encrypted[enc_idx]])
            enc_idx += 1
        else:
            result.append(ch)
    while enc_idx < len(encrypted):
        result.append(alphabet[encrypted[enc_idx]])
        enc_idx += 1
    return "".join(result)


def hill_recurrent_decrypt(
    text: str, alphabet: str, key1: Matrix, key2: Matrix,
) -> str:
    """Расшифровать рекуррентный шифр Хилла.

    K_n^{-1} = K_{n-2}^{-1} · K_{n-1}^{-1}.

    :param text: Шифртекст.
    :param alphabet: Алфавит в порядке символов.
    :param key1: Первая ключевая матрица.
    :param key2: Вторая ключевая матрица.
    :returns: Открытый текст.
    """
    alphabet = _assert_non_empty_alphabet(alphabet)
    m = len(alphabet)
    _validate_hill_recurrent_keys(key1, key2, m)
    n = len(key1)
    index = _build_index(alphabet)

    alpha_indices = [index[ch] for ch in text if ch in index]
    while len(alpha_indices) % n != 0:
        alpha_indices.append(0)

    num_blocks = len(alpha_indices) // n
    inv_keys: List[Matrix] = [_mat_inverse(key1, m), _mat_inverse(key2, m)]
    for i in range(2, num_blocks):
        inv_keys.append(_mat_multiply(inv_keys[i - 2], inv_keys[i - 1], m))

    decrypted: List[int] = []
    for bi in range(num_blocks):
        block = alpha_indices[bi * n : bi * n + n]
        decrypted.extend(_mat_vec_multiply(inv_keys[bi], block, m))

    result: List[str] = []
    dec_idx = 0
    for ch in text:
        if ch in index:
            result.append(alphabet[decrypted[dec_idx]])
            dec_idx += 1
        else:
            result.append(ch)
    return "".join(result)
