# Подписание документов УКЭП

Десктопное приложение для пакетного подписания файлов (PDF, XML) усиленной квалифицированной электронной подписью (УКЭП) через КриптоПро CSP.

## Возможности

- **Пакетное подписание** — выбрали файлы или папку, нажали одну кнопку
- **Три метода подписания** — CAdESCOM, cryptcp, .NET CMS (автоматический выбор)
- **Совместимость** — КриптоПро CSP 4.0 и 5.0, Windows 7–11
- **Проверка подписей** — единичная и массовая (рекурсивно по папке)
- **История подписаний** — журнал с экспортом в CSV
- **Диагностика** — проверка ОС, CSP, сертификатов одной кнопкой
- **Drag & Drop** — перетаскивание файлов в окно (с библиотекой `windnd`)
- **Горячие клавиши** — Ctrl+O, Ctrl+Enter, Delete, F5

## Требования

### Обязательные

- **Python 3.8+** (с tkinter, входит в стандартную поставку)
- **КриптоПро CSP 4.0 R4+** или **5.0** — [cryptopro.ru](https://www.cryptopro.ru/)
- **Один из компонентов подписания:**
  - КриптоПро ЭЦП runtime (cadescom) — бесплатный, рекомендуется
  - КриптоПро ЭЦП SDK (cryptcp) — платный
  - Базовая установка CSP (.NET CMS) — запасной вариант
- USB-токен с сертификатом УКЭП

### Опциональные

- `windnd` — Drag & Drop (`pip install windnd`)

## Запуск

```bash
# Клонировать репозиторий
git clone https://github.com/YOUR_USER/signing_app.git
cd signing_app

# Опционально — установить windnd для Drag & Drop
pip install windnd

# Запуск
python app.py
```

## Структура проекта

```
signing_app/
├── app.py              # Главное окно и точка входа
├── config.py           # Конфигурация, константы, утилиты
├── crypto.py           # CryptoProSigner — подписание и проверка
├── history.py          # Журнал подписаний
├── dialogs.py          # Диалоговые окна (сертификаты, проверка, диагностика)
├── widgets.py          # Clipboard-хелперы для Tkinter
├── config.example.json # Пример конфигурации
├── requirements.txt    # Зависимости
├── .gitignore
└── README.md
```

## Настройка

При первом запуске создаётся `config.json`. Можно настроить:

| Параметр | Описание |
|---|---|
| `org_name` | Название организации (отображается в шапке и подвале) |
| `support_contacts` | Контакты техподдержки (email, телефон) |
| `cryptopro_custom_path` | Путь к папке с cryptcp.exe (если не в PATH) |
| `filter_private_key_only` | Показывать только сертификаты с приватным ключом |
| `filter_valid_only` | Скрывать истёкшие сертификаты |

Также можно задать через переменные окружения:

```bash
set SIGN_APP_ORG=Название организации
set SIGN_APP_SUPPORT=support@example.com
```

## Сборка в .exe (PyInstaller)

```bash
pip install pyinstaller
pyinstaller --onefile --windowed --name "Подписание" --icon=icon.ico app.py
```

Готовый `.exe` будет в папке `dist/`.

## Совместимость с КриптоПро CSP 4.0

Приложение использует каскадный fallback для обеспечения совместимости:

**Подписание (CAdESCOM):**
1. CSP 5.0 API — `ContentEncoding` + `SignCades` с 4 параметрами
2. CSP 4.0 API — `SignCades` с 3 параметрами (без `ContentEncoding`)
3. Fallback — `SignCades` с 2 параметрами

**Подписание (cryptcp):**
1. `-signf -detached -der -nochain` (CSP 5.0)
2. `-signf -detach -der` (CSP 4.0)
3. `-sign -detach -der` (CSP 4.0 альтернативный)
4. Минимальные варианты без `-der`

**Проверка подписи:**
- Аналогичный каскадный fallback для `VerifyCades`

**Поиск сертификатов:**
- PowerShell (`Get-ChildItem Cert:\`) — основной метод
- certmgr / cryptcp CLI — запасной метод
- Перебор всех хранилищ (My, Root, CA, TrustedPeople × CurrentUser + LocalMachine)

## Лицензия

MIT
