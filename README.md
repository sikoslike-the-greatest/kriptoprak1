# Crypto Workbench

Веб-панель в стиле CyberChef для трёх моноалфавитных шифров: простая замена, аффинный, аффинный рекуррентный. Бэкенд на FastAPI, фронтенд на React + Vite. Все алгоритмы реализованы вручную без готовых библиотек.

## Быстрый старт

### Бэкенд (API)
1. Создать и активировать окружение:
   ```bash
   py -m venv .venv
   source .venv/bin/activate
   ```
2. Установить зависимости:
   ```bash
   pip install -r requirements.txt
   ```
3. Запустить API:
   ```bash
   uvicorn backend.main:app --reload --port 8000
   ```

### Фронтенд
1. Установить зависимости:
   ```bash
   cd frontend
   npm install
   ```
2. (Опционально) задать свой адрес API:
   ```bash
   echo "VITE_API_URL=http://localhost:8000" > .env.local
   ```
3. Запустить dev-сервер:
   ```bash
   npm run dev -- --host --port 5173
   ```

## Функциональность
- Перетаскиваемые операции слева (Encrypt/Decrypt для трёх шифров) + добавление кликом.
- Рецепт по центру с сортировкой шагов и параметрами (алфавит, ключи).
- Справа ввод/вывод текста, кнопка частотного анализа (частоты + Index of Coincidence).
- Валидация ключей на стороне UI и API (взаимная простота, уникальные алфавиты, перестановки).

## Тесты
```bash
./.venv/bin/pytest backend/tests
```

## Структура
- `backend/ciphers.py` — алгоритмы (простая замена, аффинный, аффинный рекуррентный).
- `backend/analysis.py` — частоты и индекс совпадений.
- `backend/main.py` — FastAPI с эндпоинтами `/cipher/...` и `/analysis/frequency`.
- `frontend/` — Vite + React UI с drag&drop рецептом, вызовы к API.
