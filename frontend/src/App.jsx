import { useEffect, useMemo, useState } from 'react'
import {
  DndContext,
  PointerSensor,
  closestCenter,
  useDraggable,
  useDroppable,
  useSensor,
  useSensors,
} from '@dnd-kit/core'
import {
  SortableContext,
  arrayMove,
  useSortable,
  verticalListSortingStrategy,
} from '@dnd-kit/sortable'
import { CSS } from '@dnd-kit/utilities'
import './App.css'

const DEFAULT_ALPHABET = 'abcdefghijklmnopqrstuvwxyz'
const RUSSIAN_ALPHABET = 'абвгдеёжзийклмнопрстуфхцчшщъыьэюя'
const ALPHABETS = [
  { id: 'latin', label: 'Латиница a-z', value: DEFAULT_ALPHABET },
  { id: 'cyrillic', label: 'Русский а-я (с ё)', value: RUSSIAN_ALPHABET },
]
const API_URL = import.meta.env.VITE_API_URL || 'http://localhost:8000'

const defaultSubKey = (alphabet) => alphabet.split('').reverse().join('')

const operationTemplates = [
  {
    id: 'op-simple-encrypt',
    label: 'Простая замена — шифрование',
    type: 'simple-substitution',
    mode: 'encrypt',
    defaults: { alphabet: DEFAULT_ALPHABET, key: DEFAULT_ALPHABET.split('').reverse().join('') },
  },
  {
    id: 'op-simple-decrypt',
    label: 'Простая замена — расшифровка',
    type: 'simple-substitution',
    mode: 'decrypt',
    defaults: { alphabet: DEFAULT_ALPHABET, key: DEFAULT_ALPHABET.split('').reverse().join('') },
  },
  {
    id: 'op-affine-encrypt',
    label: 'Аффинный — шифрование',
    type: 'affine',
    mode: 'encrypt',
    defaults: { alphabet: DEFAULT_ALPHABET, a: 5, b: 8 },
  },
  {
    id: 'op-affine-decrypt',
    label: 'Аффинный — расшифровка',
    type: 'affine',
    mode: 'decrypt',
    defaults: { alphabet: DEFAULT_ALPHABET, a: 5, b: 8 },
  },
  {
    id: 'op-affine-rec-encrypt',
    label: 'Аффинный рекуррентный — шифрование',
    type: 'affine-recurrent',
    mode: 'encrypt',
    defaults: { alphabet: DEFAULT_ALPHABET, a_seq: '5,7', b_seq: '8,3' },
  },
  {
    id: 'op-affine-rec-decrypt',
    label: 'Аффинный рекуррентный — расшифровка',
    type: 'affine-recurrent',
    mode: 'decrypt',
    defaults: { alphabet: DEFAULT_ALPHABET, a_seq: '5,7', b_seq: '8,3' },
  },
  {
    id: 'op-hill-encrypt',
    label: 'Хилл — шифрование',
    type: 'hill',
    mode: 'encrypt',
    defaults: { alphabet: DEFAULT_ALPHABET, key_matrix: '3,3;2,5' },
  },
  {
    id: 'op-hill-decrypt',
    label: 'Хилл — расшифровка',
    type: 'hill',
    mode: 'decrypt',
    defaults: { alphabet: DEFAULT_ALPHABET, key_matrix: '3,3;2,5' },
  },
  {
    id: 'op-hill-rec-encrypt',
    label: 'Хилл рекуррентный — шифрование',
    type: 'hill-recurrent',
    mode: 'encrypt',
    defaults: { alphabet: DEFAULT_ALPHABET, key_matrix_1: '3,3;2,5', key_matrix_2: '7,2;3,9' },
  },
  {
    id: 'op-hill-rec-decrypt',
    label: 'Хилл рекуррентный — расшифровка',
    type: 'hill-recurrent',
    mode: 'decrypt',
    defaults: { alphabet: DEFAULT_ALPHABET, key_matrix_1: '3,3;2,5', key_matrix_2: '7,2;3,9' },
  },
  {
    id: 'op-vig-repeat-enc',
    label: 'Виженер — лозунг — шифрование',
    type: 'vigenere',
    mode: 'encrypt',
    defaults: {
      alphabet: DEFAULT_ALPHABET,
      key: 'key',
      vigenere_gamma: 'repeating',
    },
  },
  {
    id: 'op-vig-repeat-dec',
    label: 'Виженер — лозунг — расшифровка',
    type: 'vigenere',
    mode: 'decrypt',
    defaults: {
      alphabet: DEFAULT_ALPHABET,
      key: 'key',
      vigenere_gamma: 'repeating',
    },
  },
  {
    id: 'op-vig-ap-enc',
    label: 'Виженер — самоключ (откр. текст) — шифрование',
    type: 'vigenere',
    mode: 'encrypt',
    defaults: {
      alphabet: DEFAULT_ALPHABET,
      key: 'k',
      vigenere_gamma: 'autokey_plaintext',
    },
  },
  {
    id: 'op-vig-ap-dec',
    label: 'Виженер — самоключ (откр. текст) — расшифровка',
    type: 'vigenere',
    mode: 'decrypt',
    defaults: {
      alphabet: DEFAULT_ALPHABET,
      key: 'k',
      vigenere_gamma: 'autokey_plaintext',
    },
  },
  {
    id: 'op-vig-ac-enc',
    label: 'Виженер — самоключ (шифртекст) — шифрование',
    type: 'vigenere',
    mode: 'encrypt',
    defaults: {
      alphabet: DEFAULT_ALPHABET,
      key: 'k',
      vigenere_gamma: 'autokey_ciphertext',
    },
  },
  {
    id: 'op-vig-ac-dec',
    label: 'Виженер — самоключ (шифртекст) — расшифровка',
    type: 'vigenere',
    mode: 'decrypt',
    defaults: {
      alphabet: DEFAULT_ALPHABET,
      key: 'k',
      vigenere_gamma: 'autokey_ciphertext',
    },
  },
]

function gcd(a, b) {
  let x = Math.abs(a)
  let y = Math.abs(b)
  while (y) {
    ;[x, y] = [y, x % y]
  }
  return x
}

function parseSequence(value) {
  return value
    .split(/[,\\s]+/)
    .map((item) => item.trim())
    .filter(Boolean)
    .map((item) => Number(item))
}

/** Нормализует типографские/Unicode разделители к ASCII (часто ломают вставку из PDF). */
function normalizeMatrixSeparators(value) {
  return value
    .replace(/\u037E/g, ';') // «;» из PDF — Greek question mark
    .replace(/\uFF1B/g, ';') // fullwidth ;
    .replace(/\u061B/g, ';') // Arabic ;
    .replace(/\uFF0C/g, ',') // fullwidth ,
    .replace(/\u2013|\u2014/g, '-') // en/em dash в числах
}

function parseMatrix(value) {
  const normalized = normalizeMatrixSeparators(value)
  return normalized
    .split(/[;\n]+/)
    .map((row) =>
      row
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
        .map((s) => Number(s))
        .filter((n) => !Number.isNaN(n)),
    )
    .filter((row) => row.length > 0)
}

function OperationItem({ operation, onAdd }) {
  const { attributes, listeners, setNodeRef, transform, isDragging } = useDraggable({
    id: operation.id,
    data: { kind: 'operation', operation },
  })

  const style = {
    transform: CSS.Translate.toString(transform),
    opacity: isDragging ? 0.5 : 1,
  }

  return (
    <div
      ref={setNodeRef}
      style={style}
      className="operation-card"
      onClick={onAdd}
      {...attributes}
      {...listeners}
    >
      {operation.label}
    </div>
  )
}

function RecipeStep({ step, onChange, onRemove }) {
  const { attributes, listeners, setNodeRef, transform, transition } = useSortable({
    id: step.id,
    data: { kind: 'step' },
  })

  const style = {
    transform: CSS.Transform.toString(transform),
    transition,
  }

  const update = (field, value) => onChange(step.id, field, value)
  const preset = ALPHABETS.find((opt) => opt.value === step.alphabet)
  const selectedAlphabetId = preset ? preset.id : 'custom'

  return (
    <div ref={setNodeRef} style={style} className="step-card" {...attributes} {...listeners}>
      <div className="step-header">
        <div>
          <div className="step-label">{step.label}</div>
          <div className="step-subtitle">
            {step.type} · {step.mode}
          </div>
        </div>
        <button className="ghost-btn" onClick={() => onRemove(step.id)}>
          ✕
        </button>
      </div>
      <div className="field">
        <label>Алфавит</label>
        <div className="alphabet-row">
          <select
            value={selectedAlphabetId}
            onChange={(e) => {
              const nextId = e.target.value
              if (nextId === 'custom') return
              const opt = ALPHABETS.find((item) => item.id === nextId)
              if (opt) {
                update('alphabet', opt.value)
                if (step.type === 'simple-substitution') {
                  update('key', defaultSubKey(opt.value))
                }
              }
            }}
          >
            {ALPHABETS.map((opt) => (
              <option key={opt.id} value={opt.id}>
                {opt.label}
              </option>
            ))}
            <option value="custom">Свой</option>
          </select>
          <input
            value={step.alphabet}
            onChange={(e) => update('alphabet', e.target.value)}
            placeholder="abcdefghijklmnopqrstuvwxyz"
          />
        </div>
      </div>
      {step.type === 'simple-substitution' && (
        <div className="field">
          <label>Ключ (перестановка)</label>
          <input
            value={step.key}
            onChange={(e) => update('key', e.target.value)}
            placeholder="перестановка той же длины"
          />
        </div>
      )}
      {step.type === 'affine' && (
        <div className="field-grid">
          <div className="field">
            <label>a (взаимно просто с |алф|)</label>
            <input
              type="number"
              value={step.a}
              onChange={(e) => update('a', e.target.value)}
            />
          </div>
          <div className="field">
            <label>b</label>
            <input
              type="number"
              value={step.b}
              onChange={(e) => update('b', e.target.value)}
            />
          </div>
        </div>
      )}
      {step.type === 'affine-recurrent' && (
        <div className="field-grid">
          <div className="field">
            <label>a_seq (через запятую)</label>
            <input
              value={step.a_seq}
              onChange={(e) => update('a_seq', e.target.value)}
              placeholder="например 5,7"
            />
          </div>
          <div className="field">
            <label>b_seq (через запятую)</label>
            <input
              value={step.b_seq}
              onChange={(e) => update('b_seq', e.target.value)}
              placeholder="например 8,3"
            />
          </div>
        </div>
      )}
      {step.type === 'hill' && (
        <div className="field">
          <label>Ключевая матрица (строки через ;)</label>
          <input
            value={step.key_matrix}
            onChange={(e) => update('key_matrix', e.target.value)}
            placeholder="3,3;2,5"
          />
        </div>
      )}
      {step.type === 'hill-recurrent' && (
        <div className="field-grid">
          <div className="field">
            <label>Матрица K₁ (строки через ;)</label>
            <input
              value={step.key_matrix_1}
              onChange={(e) => update('key_matrix_1', e.target.value)}
              placeholder="3,3;2,5"
            />
          </div>
          <div className="field">
            <label>Матрица K₂ (строки через ;)</label>
            <input
              value={step.key_matrix_2}
              onChange={(e) => update('key_matrix_2', e.target.value)}
              placeholder="7,2;3,9"
            />
          </div>
        </div>
      )}
      {step.type === 'vigenere' && (
        <div className="field">
          <label>
            {step.vigenere_gamma === 'repeating'
              ? 'Лозунг (циклически повторяется)'
              : 'Начальный символ самоключа'}
          </label>
          <input
            value={step.key}
            onChange={(e) => update('key', e.target.value)}
            placeholder={step.vigenere_gamma === 'repeating' ? 'key' : 'k'}
          />
        </div>
      )}
    </div>
  )
}

function RecipeArea({ steps, onChange, onRemove }) {
  const { setNodeRef, isOver } = useDroppable({ id: 'recipe-drop' })

  return (
    <div ref={setNodeRef} className={`recipe-area ${isOver ? 'recipe-area-over' : ''}`}>
      {steps.length === 0 && (
        <div className="recipe-placeholder">Перетащите операции сюда или добавьте кликом</div>
      )}
      <SortableContext items={steps.map((s) => s.id)} strategy={verticalListSortingStrategy}>
        {steps.map((step) => (
          <RecipeStep key={step.id} step={step} onChange={onChange} onRemove={onRemove} />
        ))}
      </SortableContext>
    </div>
  )
}

function App() {
  const sensors = useSensors(
    useSensor(PointerSensor, {
      activationConstraint: { distance: 5 },
    }),
  )

  const templateMap = useMemo(
    () => Object.fromEntries(operationTemplates.map((op) => [op.id, op])),
    [],
  )

  const [operationSearch, setOperationSearch] = useState('')
  const filteredOperations = useMemo(() => {
    const q = operationSearch.toLowerCase().trim()
    if (!q) return operationTemplates
    return operationTemplates.filter((op) => op.label.toLowerCase().includes(q))
  }, [operationSearch])

  const [recipe, setRecipe] = useState([])
  const [inputText, setInputText] = useState('')
  const [outputText, setOutputText] = useState('')
  const [statusText, setStatusText] = useState('')
  const [statusTone, setStatusTone] = useState('info')
  const [analysisData, setAnalysisData] = useState(null)
  const [analysisAlphabet, setAnalysisAlphabet] = useState(ALPHABETS[0].value)
  const [loading, setLoading] = useState(false)

  const showStatus = (text, tone = 'info') => {
    setStatusText(text)
    setStatusTone(tone)
  }

  useEffect(() => {
    if (!statusText) return
    const timer = setTimeout(() => setStatusText(''), 4000)
    return () => clearTimeout(timer)
  }, [statusText])

  const addStepFromTemplate = (templateId) => {
    const tpl = templateMap[templateId]
    if (!tpl) return
    const idPart =
      typeof crypto !== 'undefined' && crypto.randomUUID
        ? crypto.randomUUID()
        : Math.random().toString(36).slice(2)
    const id = `step-${idPart}`
    const defaults = tpl.defaults
    setRecipe((prev) => [
      ...prev,
      {
        id,
        type: tpl.type,
        mode: tpl.mode,
        label: tpl.label,
        alphabet: defaults.alphabet ?? DEFAULT_ALPHABET,
        key:
          tpl.type === 'simple-substitution'
            ? defaults.key ?? defaultSubKey(defaults.alphabet ?? DEFAULT_ALPHABET)
            : defaults.key ?? '',
        a: defaults.a ?? 5,
        b: defaults.b ?? 8,
        a_seq: defaults.a_seq ?? '',
        b_seq: defaults.b_seq ?? '',
        key_matrix: defaults.key_matrix ?? '',
        key_matrix_1: defaults.key_matrix_1 ?? '',
        key_matrix_2: defaults.key_matrix_2 ?? '',
        vigenere_gamma: defaults.vigenere_gamma ?? 'repeating',
      },
    ])
  }

  const validateStep = (step) => {
    if (!step.alphabet) return 'Алфавит не должен быть пустым'
    const alphabetSet = new Set(step.alphabet)
    if (alphabetSet.size !== step.alphabet.length) return 'Алфавит содержит дубликаты'
    const m = step.alphabet.length

    if (step.type === 'simple-substitution') {
      if (step.key.length !== step.alphabet.length) return 'Длина ключа должна совпадать с длиной алфавита'
      const keySet = new Set(step.key)
      if (keySet.size !== step.key.length) return 'Ключ содержит дубликаты'
      if (
        [...keySet].sort().join('') !== [...alphabetSet].sort().join('')
      )
        return 'Ключ должен быть перестановкой алфавита'
    }

    if (step.type === 'affine') {
      const a = Number(step.a)
      const b = Number(step.b)
      if (!Number.isInteger(a) || !Number.isInteger(b)) return 'Ключи a и b должны быть целыми'
      if (gcd(a, m) !== 1) return 'a должно быть взаимно просто с |алф|'
    }

    if (step.type === 'affine-recurrent') {
      const aSeq = parseSequence(step.a_seq)
      const bSeq = parseSequence(step.b_seq)
      if (aSeq.length === 0 || bSeq.length === 0) return 'Последовательности не должны быть пустыми'
      if (aSeq.length !== bSeq.length) return 'a_seq и b_seq должны совпадать по длине'
      if (!aSeq.every(Number.isInteger) || !bSeq.every(Number.isInteger)) return 'Последовательности должны содержать числа'
      if (aSeq.some((a) => gcd(a, m) !== 1)) return 'Каждое a_i должно быть взаимно просто с |алф|'
    }

    if (step.type === 'hill') {
      const mat = parseMatrix(step.key_matrix)
      if (mat.length === 0) return 'Матрица не может быть пустой'
      const n = mat.length
      if (mat.some((row) => row.length !== n)) return 'Матрица должна быть квадратной'
      if (!mat.flat().every(Number.isInteger)) return 'Элементы матрицы должны быть целыми числами'
    }

    if (step.type === 'hill-recurrent') {
      const m1 = parseMatrix(step.key_matrix_1)
      const m2 = parseMatrix(step.key_matrix_2)
      if (m1.length === 0 || m2.length === 0) return 'Матрицы не могут быть пустыми'
      const n1 = m1.length
      const n2 = m2.length
      if (n1 !== n2) return 'Размеры матриц должны совпадать'
      if (m1.some((row) => row.length !== n1) || m2.some((row) => row.length !== n2))
        return 'Матрицы должны быть квадратными'
      if (!m1.flat().every(Number.isInteger) || !m2.flat().every(Number.isInteger))
        return 'Элементы матриц должны быть целыми числами'
    }

    if (step.type === 'vigenere') {
      const g = step.vigenere_gamma ?? 'repeating'
      if (g === 'repeating') {
        if (!step.key) return 'Лозунг не должен быть пустым'
        for (const ch of step.key) {
          if (!alphabetSet.has(ch)) return `Символ лозунга «${ch}» должен входить в алфавит`
        }
      } else {
        if (step.key.length !== 1) return 'Для самоключа укажите ровно один символ алфавита'
        if (!alphabetSet.has(step.key[0])) return 'Символ ключа должен входить в алфавит'
      }
    }

    return null
  }

  const buildPayload = (step, text) => {
    if (step.type === 'simple-substitution') {
      return {
        url: `/cipher/simple-substitution/${step.mode}`,
        body: { text, alphabet: step.alphabet, key: step.key },
      }
    }
    if (step.type === 'affine') {
      return {
        url: `/cipher/affine/${step.mode}`,
        body: {
          text,
          alphabet: step.alphabet,
          a: Number(step.a),
          b: Number(step.b),
        },
      }
    }
    if (step.type === 'affine-recurrent') {
      return {
        url: `/cipher/affine-recurrent/${step.mode}`,
        body: {
          text,
          alphabet: step.alphabet,
          a_seq: parseSequence(step.a_seq),
          b_seq: parseSequence(step.b_seq),
        },
      }
    }
    if (step.type === 'hill') {
      return {
        url: `/cipher/hill/${step.mode}`,
        body: {
          text,
          alphabet: step.alphabet,
          key_matrix: parseMatrix(step.key_matrix),
        },
      }
    }
    if (step.type === 'vigenere') {
      return {
        url: `/cipher/vigenere/${step.mode}`,
        body: {
          text,
          alphabet: step.alphabet,
          key: step.key,
          gamma_mode: step.vigenere_gamma ?? 'repeating',
        },
      }
    }
    return {
      url: `/cipher/hill-recurrent/${step.mode}`,
      body: {
        text,
        alphabet: step.alphabet,
        key_matrix_1: parseMatrix(step.key_matrix_1),
        key_matrix_2: parseMatrix(step.key_matrix_2),
      },
    }
  }

  const runRecipe = async () => {
    if (recipe.length === 0) {
      showStatus('Добавьте хотя бы одну операцию.', 'error')
      return
    }
    for (const step of recipe) {
      const err = validateStep(step)
      if (err) {
        showStatus(err, 'error')
        return
      }
    }
    setStatusText('')
    setLoading(true)
    let current = inputText
    try {
      for (const step of recipe) {
        const { url, body } = buildPayload(step, current)
        const res = await fetch(`${API_URL}${url}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
        })
        if (!res.ok) {
          const errorBody = await res.json().catch(() => ({}))
          throw new Error(errorBody.detail || `Ошибка: ${res.status}`)
        }
        const data = await res.json()
        current = data.result
      }
      setOutputText(current)
      showStatus('Готово', 'success')
    } catch (err) {
      showStatus(err.message, 'error')
    } finally {
      setLoading(false)
    }
  }

  const analyzeInput = async () => {
    setStatusText('')
    setAnalysisData(null)
    if (!inputText) {
      showStatus('Введите текст для анализа.', 'error')
      return
    }
    try {
      const res = await fetch(`${API_URL}/analysis/frequency`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text: inputText, alphabet: analysisAlphabet }),
      })
      if (!res.ok) {
        const body = await res.json().catch(() => ({}))
        throw new Error(body.detail || 'Не удалось выполнить анализ')
      }
      const data = await res.json()
      setAnalysisData(data)
      showStatus('Анализ выполнен', 'success')
    } catch (err) {
      showStatus(err.message, 'error')
    }
  }

  const handleDragEnd = (event) => {
    const { active, over } = event
    if (!over) return
    if (active.data.current?.kind === 'operation' && over.id === 'recipe-drop') {
      addStepFromTemplate(active.id)
      return
    }
    if (active.data.current?.kind === 'step' && over.id) {
      const oldIndex = recipe.findIndex((s) => s.id === active.id)
      const newIndex = recipe.findIndex((s) => s.id === over.id)
      if (oldIndex !== -1 && newIndex !== -1 && oldIndex !== newIndex) {
        setRecipe((prev) => arrayMove(prev, oldIndex, newIndex))
      }
    }
  }

  const changeStep = (id, field, value) => {
    setRecipe((prev) =>
      prev.map((step) => (step.id === id ? { ...step, [field]: value } : step)),
    )
  }

  const removeStep = (id) => {
    setRecipe((prev) => prev.filter((step) => step.id !== id))
  }

  const clearAll = () => {
    setRecipe([])
    setOutputText('')
    setStatusText('')
    setAnalysisData(null)
  }

  return (
    <div className="page">
      {statusText && <div className={`toast toast-${statusTone}`}>{statusText}</div>}
      <header className="header">
        <div>
          <div className="title">Crypto Workbench</div>
          <div className="subtitle">Конструктор рецептов шифрования</div>
        </div>
        <div className="header-actions">
          <button className="ghost-btn" onClick={clearAll}>
            Очистить
          </button>
          <button className="primary-btn" onClick={runRecipe} disabled={loading}>
            {loading ? 'Выполняется…' : 'Запустить рецепт'}
          </button>
        </div>
      </header>

      <DndContext sensors={sensors} collisionDetection={closestCenter} onDragEnd={handleDragEnd}>
        <div className="layout">
          <section className="panel operations">
            <div className="panel-title">Операции</div>
            <input
              className="operations-search"
              type="text"
              placeholder="Поиск операции…"
              value={operationSearch}
              onChange={(e) => setOperationSearch(e.target.value)}
            />
            <div className="operations-list">
              {filteredOperations.map((op) => (
                <OperationItem
                  key={op.id}
                  operation={op}
                  onAdd={() => addStepFromTemplate(op.id)}
                />
              ))}
            </div>
          </section>

          <section className="panel recipe">
            <div className="panel-title">Рецепт</div>
            <RecipeArea steps={recipe} onChange={changeStep} onRemove={removeStep} />
          </section>

          <section className="panel io">
            <div className="panel-title">Ввод / вывод</div>
            <div className="io-columns">
              <div className="field">
                <label>Входной текст</label>
                <textarea
                  rows={6}
                  value={inputText}
                  onChange={(e) => setInputText(e.target.value)}
                  placeholder="Введите открытый текст или шифртекст"
                />
              <div className="field">
                <label>Алфавит для анализа</label>
                <select
                  value={analysisAlphabet}
                  onChange={(e) => setAnalysisAlphabet(e.target.value)}
                >
                  {ALPHABETS.map((opt) => (
                    <option key={opt.id} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </div>
                <div className="io-actions">
                  <button className="ghost-btn" onClick={analyzeInput}>
                    Частотный анализ
                  </button>
                </div>
              </div>
              <div className="field">
                <label>Вывод</label>
                <textarea rows={6} value={outputText} readOnly placeholder="Результат" />
              </div>
            </div>
            {analysisData && (
              <div className="analysis">
                <div className="analysis-title">Частоты (вход)</div>
                <div className="analysis-grid">
                  {analysisData.frequencies.map(([ch, freq]) => (
                    <div key={ch} className="analysis-item">
                      <div className="analysis-char">{ch}</div>
                      <div className="analysis-bar">
                        <div
                          className="analysis-fill"
                          style={{ width: `${(freq * 100).toFixed(1)}%` }}
                        />
                      </div>
                      <div className="analysis-value">{(freq * 100).toFixed(1)}%</div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </section>
        </div>
      </DndContext>
    </div>
  )
}

export default App
