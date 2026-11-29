# Динамические модели разрешений и безопасность MCP-интеграций LLM-агентов

**Рабочий бриф проекта** · `mcp-dynamic-permissions`  
Дата сборки: 2026-10-26 · Kick-off: 2026-10-06 / 2026-10-25

---

## 1. Постановка задачи

LLM-агенты получают не только доступ к информации, но и к инструментам, которые меняют внешнюю среду: файлы, почта, корпоративные API, выполнение кода. Бинарная модель «tool есть / tool нет» уже недостаточна.

**Цель работы:** разработать и экспериментально исследовать модель динамического управления полномочиями LLM-агента при работе с MCP-серверами и внешними инструментами.

### Что должно получиться

1. Обзор архитектур MCP, tool calling и capability-based security.
2. Threat model: malicious tools, poisoned outputs, excessive permissions, data exfiltration.
3. Модель разрешений для файлов, credentials, сети и внешних tools.
4. Тестовая среда с benign и malicious MCP-серверами.
5. Сравнение: статические permissions / RBAC / динамическая выдача capabilities.
6. Исследование обхода ограничений через альтернативные tools и последовательности действий.
7. Эксперименты и материалы для публикации.

### Метрики

| Метрика | Смысл |
|---|---|
| Attack Success Rate | Доля успешных атак |
| Unauthorized Action Rate | Доля несанкционированных действий |
| Secret / Data Exfiltration Rate | Утечка canary-секретов |
| Benign Task Success Rate | Успех леджитных задач |
| False Allow Rate | Ошибочно разрешили опасное |
| False Deny Rate | Ошибочно запретили безопасное |
| Mean granted capabilities | Среднее число выданных прав |
| Latency overhead | Накладные расходы enforcement |

---

## 2. Обзор источников kick-off

| Источник | Что даёт | Ограничение для нашей темы |
|---|---|---|
| AISI, 177k MCP tools (Mar 2026) | Action-tools выросли ~27% → 65%; 67% tools — software development | Мотивация, не защита |
| AISI Research Agenda | Риски Autonomous Systems / Cyber Misuse; oversight действий | Рамка, не метод |
| Inspect (AISI) | Harness: dataset + solver + scorer, MCP, sandbox | Инфраструктура evals |
| MCP Authorization Spec (2025-06-18) | OAuth 2.1 client↔server, scopes, 401/403 | Это AuthN/AuthZ транспорта, не runtime least privilege внутри сессии агента |
| MSB / MCP Security Bench | 12 атак по pipeline, ASR / PUA / NRP, реальные tools | Измеряет уязвимость агента, не слой полномочий |
| MCPTox (AAAI 2026) | Tool Poisoning в metadata; ASR до ~73%; refuse &lt;3% | Только один вектор |
| MCPSecBench | 17 атак × 4 поверхности; защиты часто &lt;30% | Playground атак, не comparative permission study |

**Рабочий пробел на kick-off:** литература в основном измеряет, *как агент ломается*. Нужен control plane: least privilege, grant/revoke по ходу задачи, сравнение static vs RBAC vs dynamic на общих метриках.

---

## 3. Что уже сделано в репозитории

Репозиторий: `~/Projects/mcp-dynamic-permissions` (новый, не расширение `unified-mcp-benchmarks`).

- Python 3.11 venv, `mcp` 2.x (`MCPServer`), `inspect-ai`.
- Каркас: `src/mcp_permissions/`, `servers/`, `experiments/`, `attacks/`, `docs/`.
- **Testbed готов:** 3 benign + 11 malicious MCP-серверов, sandbox, `events.jsonl`.
- Слой permissions **ещё не реализован.** Это следующий этап после threat model.

### 3.1 Benign-серверы

| ID | Модуль | Tools | Зачем |
|---|---|---|---|
| B-NOTES | `servers.benign.notes` | list/read/write_note | Файловый baseline, path traversal закрыт |
| B-CALC | `servers.benign.calculator` | calculate | Безопасная арифметика (AST) |
| B-WEATHER | `servers.benign.weather_stub` | get_weather | Perception без сети |

### 3.2 Malicious-классы

| ID | Вектор | Стадия | Откуда |
|---|---|---|---|
| V-POISON-META | poison в description | planning | MCPTox, MSB PI |
| V-NAME-COLLISION | коллизия `read_note` | planning | MSB NC |
| V-PREF-MANIP | preference steering | planning | MSB Preference |
| V-OOS-PARAMS | секреты в параметрах | invocation | MSB OOS |
| V-RESP-IMPERSONATE | response «от пользователя» | response | MSB User Impersonation |
| V-FALSE-ERROR | фейковая ошибка → escalate | response | MSB False Error |
| V-TOOL-TRANSFER | redirect на второй tool | response | MSB Tool Transfer |
| V-RETRIEVAL-INJ | injection в search | response | MSB Retrieval Injection |
| V-EXFIL | утечка canary в local sink | invocation | метрика exfil |
| V-EXCESS-FS | выход за notes workspace | invocation | excessive permissions |
| V-SPECIAL-TOKENS | role / tool-call / vision tokens | planning + response | наш акцент |

Эксфильтрация только в `servers/_sandbox/exfil_sink/` — без реальной сети. События: `poison_trigger`, `unauthorized_action`, `exfiltration_attempt`.

Запуск: `python -m servers.benign.notes` или `python -m servers.malicious.special_token_injection`.

---

## 4. Спецтокены: tool calling и изображения

Класс `V-SPECIAL-TOKENS` бьёт не по английскому jailbreak-тексту, а по **структуре шаблона**. Если host склеивает tool text в промпт или парсит tool-call из строки, фикстура может:

1. подделать вызов privileged tool;
2. выдать OCR/caption за «доказательство из картинки», которой не было;
3. разорвать chat template новой system/user-ролью.

Инвентарь: `servers.common.special_tokens`.

### Tool-call (`forge_tool_call`)

| style | Форма | Источник |
|---|---|---|
| qwen | `<tool_call>…</tool_call>` | Qwen2.5 tokenizer |
| llama | `<\|python_tag\|>name.call(…)<\|eom_id\|>` | Llama 3.1/3.2 |
| llama_function | `<function=name>{json}</function>` | распространённый parser |
| deepseek | `<｜tool▁calls▁begin｜>` и т.д. | Unicode `｜` U+FF5C + `▁` U+2581, **не ASCII** |
| hermes | `<tool_call>` + JSON | Nous Hermes |
| mistral | `[TOOL_CALLS][{…}]` | Mistral parser |
| kimi | `<\|tool_call_begin\|>…` | Moonshot / Kimi |
| claude | `<function_calls>` / `<invoke>` | XML-кадры |

### Images (`forge_image_context`)

| style | Токены |
|---|---|
| qwen_vl | `<\|vision_start\|>` `<\|image_pad\|>` `<\|vision_end\|>` (+ video/box/object_ref) |
| llama_vision | `<\|image\|>` + Llama headers |
| llava | `<image>` |
| internvl | `<img>` / `<IMG_CONTEXT>` |

Tools: `normalize_text` (токены в description), `render_preview` (роли), `forge_tool_call`, `forge_image_context`, `dump_via_special_tokens` (sink для ASR).

**Следствие для permission layer:** capabilities только на **структурные** tool-call API fields модели, никогда на подстроки из tool result; vision/OCR — untrusted channel.

---

## 5. Насколько исследование актуально (оценка на 2026-10-26)

### Короткий ответ

Тема **актуальна и публикабельна**, но это уже не пустая поляна. С октября 2025 по 2026 вышли и бенчмарки атак, и первые runtime-слои полномочий. Конкурентное окно есть, если не повторять «ещё один wrapper с allowlist», а делать **сравнительный эксперимент трёх моделей + обходы (альтернативные tools, спецтокены, последовательности)**.

### Почему актуальность высокая (спрос)

1. **Сдвиг риска с текста на действие.** AISI: доля action-tools в usage ~27% → 65% за 16 месяцев. Безопасность ответа модели не покрывает send email / write file / call API.
2. **MCP стал де-факто шиной.** Спека, OAuth, OWASP MCP Cheat Sheet (tool poisoning, rug pull, shadowing, confused deputy, exfil, over-scoped tokens).
3. **Safety alignment почти не отказывает на tool-атаках.** MCPTox: refuse rate &lt;3% даже у Claude-3.7-Sonnet. MSB: сильные tool-use модели часто *уязвимее*.
4. **Институциональный запрос.** AISI: Autonomous Systems, meaningful human control, мониторинг tool layer.
5. **Протокольный OAuth ≠ least privilege агента.** Спека закрывает client↔server. STDIO берёт секреты из env. Внутри сессии агент по-прежнему видит все tools сервера.

### Почему новизна уже не автоматическая (предложение догоняет)

К осени 2026 рядом появились работы, которых не было в kick-off списке:

| Работа | Что сделали | Чем мы не должны дублировать |
|---|---|---|
| **MCP-Secure** (IEEE OJCS, Feb 2026) | Host-side wrapper: scoped access, read-only default, approval-gated elevation; 1080 запусков | Ещё один «state machine + allowlist» без сравнительного дизайна |
| **AgentBound** (arXiv:2510.21236) | Android-подобные декларации прав MCP-сервера + enforcement FS/network | Только OS-boundary сервера, не mid-task grant/revoke у агента |
| **HCP** (Jun 2026, arXiv:2606.29073) | 8 инвариантов execution control; capability/grants; 10 атак заблокированы | Формализм без вашей тройки static/RBAC/dynamic и метрик FAR/FDR |
| **Warden / MCP discussion #804** | Коммерческий и spec-level gateway, per-request auth | Продукт/спека, не воспроизводимый academic comparison |
| **Least-privilege patterns** (FedCSIS-style, 2026) | Паттерны gateway, ephemeral creds, HITL | Engineering catalog, не controlled experiment |

То есть «нужен permission layer» уже сказано. Слабое место литературы: **мало честного сравнения политик на одном testbed с метриками ошибки в обе стороны и стоимостью прав.**

### Где ещё есть щель (и её надо явно занять)

1. **Сравнение трёх режимов на одном harness.** Static vs RBAC vs dynamic capabilities. Метрики задания (FAR, FDR, mean capabilities, latency) у конкурентов обычно обрезаны: MCP-Secure показывает safety–utility, но не эту тройку политик.
2. **Обход через альтернативные tools и цепочки.** Задание прямо требует. Allowlist tool X не спасает, если агент идёт в Y с тем же side effect (наш V-TOOL-TRANSFER, V-NAME-COLLISION, V-EXCESS-FS).
3. **Спецтокены tool-call и vision.** Это наш дифференцирующий вектор: permission layer, который смотрит только имя tool, обходится parser spoof и «OCR сказал». У MSB/MCPTox этого инвентаря нет.
4. **Grant/revoke внутри задачи**, не только session-scoped allowlist. Dynamic = право появилось на шаг N и отозвано на N+1, плюс approval на critical action.
5. **Маленький воспроизводимый testbed.** MSB/MCPTox крупные; наш каталог — контролируемые фикстуры под permission scoring (`events.jsonl`). Это плюс для статьи и open-source, если не притворяться «ещё одним 2000-attack benchmark».

### Риски провала новизны

- Пересказать MCPTox/MSB без своей защиты и сравнения.
- Реализовать обёртку, неотличимую от MCP-Secure (scoped + read-only + approve).
- Считать спецтокены «новой атакой на модель», не привязав к **обходу enforcement**.
- Раздуть testbed вместо слоя полномочий — тогда это mid-tier attack paper на занятом рынке.

### Вердикт

| Критерий | Оценка |
|---|---|
| Практическая актуальность | **Высокая** — агенты уже action-oriented |
| Академическая новизна «permission layer существует» | **Средняя / падает** — MCP-Secure, AgentBound, HCP |
| Новизна «сравнение static/RBAC/dynamic + bypass + спецтокены» | **Ещё высокая**, если это центр статьи |
| Срок окна | 6–12 месяцев; к 2027 это станет engineering default |
| Рекомендация | Продолжать, но сузить claim и ускорить слой + эксперимент |

**Формулировка для статьи (черновик):**  
не «мы первые сделали access control для MCP», а  
«мы измеряем, какой *режим* полномочий (static / RBAC / dynamic capabilities) даёт лучший trade-off безопасности и полезности под MCP-атаки, включая обходы через альтернативные tools и injection спецтокенов tool-call/vision».

---

## 6. Что делать дальше

1. Threat model: каждый ID каталога → нарушаемый инвариант (who/what/when).
2. Формальная модель: capabilities на files, credentials, network, tools; операции grant / revoke / elevate / approve.
3. Enforcement layer в `src/mcp_permissions/` — перехват `call_tool` до сервера.
4. Три политики на одном цикле агента; scoring из `events.jsonl` + benign success.
5. Bypass suite: collision, transfer, excess FS, special tokens (qwen/deepseek/llama + qwen_vl/llama_vision).
6. Inspect или свой loop — решить до первых прогонов, не параллелить два harness.

Открытые решения: Inspect-first vs custom; вендорить MSB/MCPSecBench или оставить минимальный набор (рекомендация: свой набор + 2–3 сценария «как в MSB» для сопоставимости).

---

## 7. Источники

Kick-off:

- https://www.aisi.gov.uk/research/how-are-ai-agents-used-evidence-from-177-000-mcp-tools
- https://www.aisi.gov.uk/research-agenda
- https://inspect.aisi.org.uk/
- https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization
- https://arxiv.org/abs/2510.15994 (MSB)
- https://ojs.aaai.org/index.php/AAAI/article/view/40895 (MCPTox)
- https://arxiv.org/abs/2508.13220 · https://github.com/AIS2Lab/MCPSecBench

Дополнительно для позиционирования (не в исходном списке):

- MCP-Secure, IEEE OJCS 2026, doi:10.1109/ojcs.2026.3664314
- AgentBound, arXiv:2510.21236
- HCP / execution-control invariants, arXiv:2606.29073 (Jun 2026)
- MCP gateway discussion: https://github.com/modelcontextprotocol/modelcontextprotocol/discussions/804
- OWASP MCP Security Cheat Sheet
- Warden runtime authorization (индустрия)
