"""Утилиты для базового криптоанализа моноалфавитных шифров."""

from __future__ import annotations

from collections import Counter
from typing import Dict, Iterable, List, Tuple


def letter_frequency(text: str, alphabet: str) -> List[Tuple[str, float]]:
    """Посчитать относительные частоты символов алфавита в тексте.

    :param text: Анализируемый текст.
    :param alphabet: Алфавит для подсчёта.
    :returns: Список кортежей ``(символ, частота)`` по убыванию частоты.
    """
    filtered = [ch for ch in text if ch in set(alphabet)]
    counts = Counter(filtered)
    total = len(filtered) or 1
    frequencies = [(ch, counts.get(ch, 0) / total) for ch in alphabet]
    return sorted(frequencies, key=lambda item: item[1], reverse=True)


def index_of_coincidence(text: str, alphabet: str) -> float:
    """Вычислить индекс совпадений (Index of Coincidence).

    :param text: Анализируемый текст.
    :param alphabet: Алфавит для подсчёта.
    :returns: Значение IoC в диапазоне ``[0, 1]``.
    """
    filtered = [ch for ch in text if ch in set(alphabet)]
    n = len(filtered)
    if n <= 1:
        return 0.0
    counts = Counter(filtered)
    numerator = sum(freq * (freq - 1) for freq in counts.values())
    return numerator / (n * (n - 1))
