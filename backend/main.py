"""FastAPI-приложение, предоставляющее операции шифрования для лаборатории."""

from __future__ import annotations

from typing import List

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, ValidationError

from . import analysis, ciphers, ciphers_hill


DEFAULT_ALPHABET = "abcdefghijklmnopqrstuvwxyz"

app = FastAPI(title="Crypto Workbench API")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class BasePayload(BaseModel):
    """Базовая схема запроса с общими параметрами."""

    text: str = Field(..., description="Входной текст (открытый или шифртекст).")
    alphabet: str = Field(
        default=DEFAULT_ALPHABET, description="Алфавит как упорядоченная строка."
    )


class SubstitutionPayload(BasePayload):
    """Запрос для шифра простой замены."""

    key: str = Field(..., description="Перестановка символов алфавита.")


class AffinePayload(BasePayload):
    """Запрос для аффинного шифра."""

    a: int = Field(..., description="Мультипликативный ключ, взаимно простой с |алф|.")
    b: int = Field(..., description="Аддитивный ключ.")


class AffineRecurrentPayload(BasePayload):
    """Запрос для рекуррентного аффинного шифра."""

    a_seq: List[int] = Field(..., description="Последовательность 'a', циклически.")
    b_seq: List[int] = Field(..., description="Последовательность 'b', циклически.")


class HillPayload(BasePayload):
    """Запрос для шифра Хилла."""

    key_matrix: List[List[int]] = Field(..., description="Ключевая матрица n×n.")


class HillRecurrentPayload(BasePayload):
    """Запрос для рекуррентного шифра Хилла."""

    key_matrix_1: List[List[int]] = Field(..., description="Первая ключевая матрица n×n.")
    key_matrix_2: List[List[int]] = Field(..., description="Вторая ключевая матрица n×n.")


class CryptoResult(BaseModel):
    """Ответ с результатом операции шифрования/дешифрования."""

    result: str


class FrequencyResult(BaseModel):
    """Ответ с результатами частотного анализа."""

    frequencies: List[tuple]


def _wrap_crypto(fn, *args, **kwargs) -> CryptoResult:
    """Выполнить функцию шифра и преобразовать ошибки в HTTP 400."""
    try:
        output = fn(*args, **kwargs)
        return CryptoResult(result=output)
    except (ciphers.CipherInputError, ciphers_hill.CipherInputError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/cipher/simple-substitution/encrypt", response_model=CryptoResult)
def encrypt_simple_substitution(payload: SubstitutionPayload) -> CryptoResult:
    """Шифрование простой заменой."""
    return _wrap_crypto(
        ciphers.simple_substitution_encrypt,
        payload.text,
        payload.alphabet,
        payload.key,
    )


@app.post("/cipher/simple-substitution/decrypt", response_model=CryptoResult)
def decrypt_simple_substitution(payload: SubstitutionPayload) -> CryptoResult:
    """Расшифрование простой замены."""
    return _wrap_crypto(
        ciphers.simple_substitution_decrypt,
        payload.text,
        payload.alphabet,
        payload.key,
    )


@app.post("/cipher/affine/encrypt", response_model=CryptoResult)
def encrypt_affine(payload: AffinePayload) -> CryptoResult:
    """Шифрование аффинным шифром."""
    return _wrap_crypto(
        ciphers.affine_encrypt, payload.text, payload.alphabet, payload.a, payload.b
    )


@app.post("/cipher/affine/decrypt", response_model=CryptoResult)
def decrypt_affine(payload: AffinePayload) -> CryptoResult:
    """Расшифрование аффинного шифра."""
    return _wrap_crypto(
        ciphers.affine_decrypt, payload.text, payload.alphabet, payload.a, payload.b
    )


@app.post("/cipher/affine-recurrent/encrypt", response_model=CryptoResult)
def encrypt_affine_recurrent(payload: AffineRecurrentPayload) -> CryptoResult:
    """Шифрование рекуррентным аффинным шифром."""
    return _wrap_crypto(
        ciphers.affine_recurrent_encrypt,
        payload.text,
        payload.alphabet,
        payload.a_seq,
        payload.b_seq,
    )


@app.post("/cipher/affine-recurrent/decrypt", response_model=CryptoResult)
def decrypt_affine_recurrent(payload: AffineRecurrentPayload) -> CryptoResult:
    """Расшифрование рекуррентного аффинного шифра."""
    return _wrap_crypto(
        ciphers.affine_recurrent_decrypt,
        payload.text,
        payload.alphabet,
        payload.a_seq,
        payload.b_seq,
    )


@app.post("/cipher/hill/encrypt", response_model=CryptoResult)
def encrypt_hill(payload: HillPayload) -> CryptoResult:
    """Шифрование шифром Хилла."""
    return _wrap_crypto(
        ciphers_hill.hill_encrypt, payload.text, payload.alphabet, payload.key_matrix
    )


@app.post("/cipher/hill/decrypt", response_model=CryptoResult)
def decrypt_hill(payload: HillPayload) -> CryptoResult:
    """Расшифрование шифра Хилла."""
    return _wrap_crypto(
        ciphers_hill.hill_decrypt, payload.text, payload.alphabet, payload.key_matrix
    )


@app.post("/cipher/hill-recurrent/encrypt", response_model=CryptoResult)
def encrypt_hill_recurrent(payload: HillRecurrentPayload) -> CryptoResult:
    """Шифрование рекуррентным шифром Хилла."""
    return _wrap_crypto(
        ciphers_hill.hill_recurrent_encrypt,
        payload.text,
        payload.alphabet,
        payload.key_matrix_1,
        payload.key_matrix_2,
    )


@app.post("/cipher/hill-recurrent/decrypt", response_model=CryptoResult)
def decrypt_hill_recurrent(payload: HillRecurrentPayload) -> CryptoResult:
    """Расшифрование рекуррентного шифра Хилла."""
    return _wrap_crypto(
        ciphers_hill.hill_recurrent_decrypt,
        payload.text,
        payload.alphabet,
        payload.key_matrix_1,
        payload.key_matrix_2,
    )


class AnalysisPayload(BasePayload):
    """Запрос для базового анализа."""


@app.post("/analysis/frequency", response_model=FrequencyResult)
def analyze_frequency(payload: AnalysisPayload) -> FrequencyResult:
    """Вычислить частоты букв."""
    frequencies = analysis.letter_frequency(payload.text, payload.alphabet)
    return FrequencyResult(frequencies=frequencies)
