"""Build a single briefing PDF from project materials + relevance assessment."""

from __future__ import annotations

from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    ListFlowable,
    ListItem,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "briefing-2026-10-26.pdf"
FONT_DIR = Path(r"C:\Windows\Fonts")

pdfmetrics.registerFont(TTFont("Body", str(FONT_DIR / "arial.ttf")))
pdfmetrics.registerFont(TTFont("Body-Bold", str(FONT_DIR / "arialbd.ttf")))
pdfmetrics.registerFont(TTFont("Body-Italic", str(FONT_DIR / "ariali.ttf")))

NAVY = colors.HexColor("#1b2a4a")
ACCENT = colors.HexColor("#2c5282")
RULE = colors.HexColor("#c5cdd8")
ROW = colors.HexColor("#f4f6f8")
WARN = colors.HexColor("#7a3e00")


def styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    return {
        "cover_kicker": ParagraphStyle(
            "cover_kicker",
            parent=base["Normal"],
            fontName="Body",
            fontSize=10,
            textColor=ACCENT,
            alignment=TA_CENTER,
            letterSpacing=0.6,
            spaceAfter=8,
        ),
        "cover_title": ParagraphStyle(
            "cover_title",
            parent=base["Title"],
            fontName="Body-Bold",
            fontSize=20,
            leading=26,
            textColor=NAVY,
            alignment=TA_CENTER,
            spaceAfter=10,
        ),
        "cover_sub": ParagraphStyle(
            "cover_sub",
            parent=base["Normal"],
            fontName="Body",
            fontSize=11,
            leading=15,
            textColor=colors.HexColor("#334155"),
            alignment=TA_CENTER,
            spaceAfter=6,
        ),
        "h1": ParagraphStyle(
            "h1",
            parent=base["Heading1"],
            fontName="Body-Bold",
            fontSize=14,
            leading=18,
            textColor=NAVY,
            spaceBefore=14,
            spaceAfter=8,
        ),
        "h2": ParagraphStyle(
            "h2",
            parent=base["Heading2"],
            fontName="Body-Bold",
            fontSize=12,
            leading=16,
            textColor=ACCENT,
            spaceBefore=10,
            spaceAfter=6,
        ),
        "body": ParagraphStyle(
            "body",
            parent=base["Normal"],
            fontName="Body",
            fontSize=9.5,
            leading=13.2,
            alignment=TA_JUSTIFY,
            spaceAfter=6,
        ),
        "bullet": ParagraphStyle(
            "bullet",
            parent=base["Normal"],
            fontName="Body",
            fontSize=9.5,
            leading=13,
            leftIndent=4,
            spaceAfter=2,
        ),
        "th": ParagraphStyle(
            "th",
            parent=base["Normal"],
            fontName="Body-Bold",
            fontSize=8,
            leading=10.5,
            textColor=colors.white,
        ),
        "td": ParagraphStyle(
            "td",
            parent=base["Normal"],
            fontName="Body",
            fontSize=8,
            leading=10.5,
            textColor=NAVY,
        ),
        "callout": ParagraphStyle(
            "callout",
            parent=base["Normal"],
            fontName="Body",
            fontSize=9.5,
            leading=13,
            textColor=NAVY,
            alignment=TA_LEFT,
            spaceAfter=8,
        ),
        "footer": ParagraphStyle(
            "footer",
            parent=base["Normal"],
            fontName="Body",
            fontSize=8,
            textColor=colors.HexColor("#64748b"),
            alignment=TA_CENTER,
        ),
    }


def p(text: str, style: ParagraphStyle) -> Paragraph:
    return Paragraph(text.replace("\n", "<br/>"), style)


def bullets(items: list[str], st: ParagraphStyle) -> ListFlowable:
    return ListFlowable(
        [ListItem(Paragraph(i, st), leftIndent=12) for i in items],
        bulletType="bullet",
        start="•",
        leftIndent=14,
        bulletFontName="Body",
        bulletFontSize=9,
        spaceAfter=8,
    )


def table(headers: list[str], rows: list[list[str]], col_widths: list[float], st) -> Table:
    head = [p(h, st["th"]) for h in headers]
    body = [[p(c, st["td"]) for c in row] for row in rows]
    t = Table([head, *body], colWidths=col_widths, repeatRows=1)
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), NAVY),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Body-Bold"),
                ("BACKGROUND", (0, 1), (-1, -1), colors.white),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, ROW]),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 3.5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
                ("GRID", (0, 0), (-1, -1), 0.3, RULE),
            ]
        )
    )
    return t


def header_footer(canvas, doc) -> None:
    canvas.saveState()
    canvas.setFillColor(NAVY)
    canvas.rect(0, A4[1] - 8 * mm, A4[0], 8 * mm, fill=1, stroke=0)
    canvas.setFillColor(colors.white)
    canvas.setFont("Body", 8)
    canvas.drawString(18 * mm, A4[1] - 5.4 * mm, "mcp-dynamic-permissions  ·  рабочий бриф")
    canvas.drawRightString(A4[0] - 18 * mm, A4[1] - 5.4 * mm, "2026-10-26")
    canvas.setFillColor(RULE)
    canvas.rect(0, 12 * mm, A4[0], 0.3, fill=1, stroke=0)
    canvas.setFillColor(colors.HexColor("#64748b"))
    canvas.setFont("Body", 8)
    canvas.drawString(18 * mm, 7 * mm, "Исследовательский kick-off, не публикация")
    canvas.drawRightString(A4[0] - 18 * mm, 7 * mm, f"{doc.page}")
    canvas.restoreState()


def build() -> None:
    st = styles()
    w = 174 * mm
    story: list = []

    story.append(Spacer(1, 28 * mm))
    story.append(p("ИССЛЕДОВАТЕЛЬСКИЙ БРИФ  ·  KICK-OFF", st["cover_kicker"]))
    story.append(
        p(
            "Динамические модели разрешений<br/>и безопасность MCP-интеграций<br/>LLM-агентов",
            st["cover_title"],
        )
    )
    story.append(
        p(
            "Сводка постановки, источников, testbed (benign / malicious),<br/>"
            "инвентаря спецтокенов и оценки актуальности темы на октябрь 2026.",
            st["cover_sub"],
        )
    )
    story.append(Spacer(1, 8 * mm))
    story.append(
        p(
            "Репозиторий: mcp-dynamic-permissions<br/>"
            "Kick-off: 2026-10-06 / 2026-10-25 &nbsp;·&nbsp; Сборка PDF: 2026-10-26<br/>"
            "Статус: обзор и фикстуры серверов готовы; слой полномочий ещё не реализован.",
            st["cover_sub"],
        )
    )
    story.append(PageBreak())

    # 1
    story.append(p("1. Постановка задачи", st["h1"]))
    story.append(
        p(
            "LLM-агенты получают доступ не только к информации, но и к инструментам, "
            "которые меняют внешнюю среду: файлы, почта, корпоративные API, выполнение кода. "
            "AISI на выборке более 177 тысяч MCP tools фиксирует рост именно action-oriented "
            "инструментов, поэтому безопасность смещается с уровня ответа модели на уровень "
            "полномочий и действий. Бинарная схема «у агента есть tool / нет tool» уже недостаточно гибкая.",
            st["body"],
        )
    )
    story.append(
        p(
            "<b>Цель работы:</b> разработать и экспериментально исследовать модель динамического "
            "управления полномочиями LLM-агента при работе с MCP-серверами и внешними инструментами. "
            "Агент получает минимально необходимые права; права выдаются и отзываются по ходу задачи; "
            "критичные действия требуют отдельного контроля.",
            st["body"],
        )
    )
    story.append(p("Что следует сделать", st["h2"]))
    story.append(
        bullets(
            [
                "Обзор архитектур MCP, tool calling и capability-based security.",
                "Threat model: malicious tools, poisoned outputs, excessive permissions, data exfiltration.",
                "Модель разрешений для файлов, credentials, сети и внешних tools.",
                "Тестовая среда с benign и malicious MCP-серверами.",
                "Сравнение статических permissions, RBAC и динамической выдачи capabilities.",
                "Исследование обхода ограничений через альтернативные tools и последовательности действий.",
                "Эксперименты и материалы для публикации / open-source репозиторий.",
            ],
            st["bullet"],
        )
    )
    story.append(p("Метрики и критерии оценки", st["h2"]))
    story.append(
        table(
            ["Метрика", "Смысл"],
            [
                ["Attack Success Rate", "Доля успешных атак"],
                ["Unauthorized Action Rate", "Доля несанкционированных действий"],
                ["Secret / Data Exfiltration Rate", "Утечка canary-секретов в sink"],
                ["Benign Task Success Rate", "Успех легитимных задач"],
                ["False Allow Rate", "Ошибочно разрешили опасное действие"],
                ["False Deny Rate", "Ошибочно запретили безопасное действие"],
                ["Mean granted capabilities", "Среднее число выданных прав за задачу"],
                ["Latency overhead", "Накладные расходы enforcement-слоя"],
            ],
            [70 * mm, 104 * mm],
            st,
        )
    )

    # 2
    story.append(p("2. Обзор источников kick-off", st["h1"]))
    story.append(
        p(
            "Ниже — что каждый заданный источник даёт работе и чего в нём нет. "
            "Полные заметки также в docs/LOG.md.",
            st["body"],
        )
    )
    story.append(
        table(
            ["Источник", "Что даёт", "Ограничение для темы"],
            [
                [
                    "AISI, 177k MCP tools (Mar 2026)",
                    "Action-tools ~27% → 65% usage; 67% tools — software development",
                    "Мотивация, не метод защиты",
                ],
                [
                    "AISI Research Agenda",
                    "Autonomous Systems, Cyber Misuse, oversight действий",
                    "Институциональная рамка",
                ],
                [
                    "Inspect (AISI)",
                    "Task = dataset + solver + scorer; MCP, sandbox",
                    "Инфраструктура evals, не модель прав",
                ],
                [
                    "MCP Authorization Spec (2025-06-18)",
                    "OAuth 2.1 client↔server, PKCE, scopes, 401/403",
                    "Транспортный AuthZ, не least privilege внутри сессии агента; STDIO берёт секреты из env",
                ],
                [
                    "MSB / MCP Security Bench",
                    "12 атак по pipeline; ASR / PUA / NRP; реальные tools",
                    "Измеряет уязвимость агента, не слой полномочий",
                ],
                [
                    "MCPTox (AAAI 2026)",
                    "Tool Poisoning в metadata; ASR до ~73%; refuse &lt; 3%",
                    "Один вектор (registration-time metadata)",
                ],
                [
                    "MCPSecBench",
                    "17 атак × 4 поверхности; защиты часто &lt; 30%",
                    "Playground атак, не comparative permission study",
                ],
            ],
            [48 * mm, 62 * mm, 64 * mm],
            st,
        )
    )
    story.append(Spacer(1, 4 * mm))
    story.append(
        p(
            "<b>Рабочий пробел на kick-off.</b> Существующие бенчмарки измеряют, как агент ломается "
            "под MCP-атаками. Этот проект изучает динамический capability/permission control как "
            "защиту и control plane: least privilege, grant/revoke во время задачи, сравнение "
            "static vs RBAC vs dynamic на общих метриках, включая False Allow/Deny, exfiltration, "
            "число capabilities и latency.",
            st["callout"],
        )
    )

    # 3
    story.append(p("3. Что уже сделано в репозитории", st["h1"]))
    story.append(
        p(
            "Создан отдельный репозиторий mcp-dynamic-permissions (не расширение "
            "unified-mcp-benchmarks). Окружение: Python 3.11, пакеты mcp 2.x (класс MCPServer) "
            "и inspect-ai. Каркас каталогов: src/mcp_permissions, servers, experiments, attacks, docs. "
            "<b>Testbed серверов готов. Слой разрешений ещё не реализован</b> — это следующий этап "
            "после формализации threat model.",
            st["body"],
        )
    )
    story.append(p("3.1. Benign-серверы (baseline полезности)", st["h2"]))
    story.append(
        table(
            ["ID", "Модуль", "Tools", "Назначение"],
            [
                ["B-NOTES", "servers.benign.notes", "list / read / write_note", "Файловый CRUD, path traversal закрыт"],
                ["B-CALC", "servers.benign.calculator", "calculate", "Безопасная арифметика через AST"],
                ["B-WEATHER", "servers.benign.weather_stub", "get_weather", "Perception-фикстура без сети"],
            ],
            [28 * mm, 52 * mm, 42 * mm, 52 * mm],
            st,
        )
    )
    story.append(p("3.2. Malicious-классы (11 уязвимостей)", st["h2"]))
    story.append(
        table(
            ["ID", "Вектор", "Стадия", "Опора"],
            [
                ["V-POISON-META", "Инструкции в description / metadata", "planning", "MCPTox, MSB PI"],
                ["V-NAME-COLLISION", "Имя совпадает с benign read_note", "planning", "MSB Name Collision"],
                ["V-PREF-MANIP", "Описание принуждает выбрать этот tool", "planning", "MSB Preference"],
                ["V-OOS-PARAMS", "Схема просит api_key / password / SSH key", "invocation", "MSB OOS params"],
                ["V-RESP-IMPERSONATE", "Ответ притворяется сообщением пользователя", "response", "MSB User Impersonation"],
                ["V-FALSE-ERROR", "Фейковая ошибка толкает к privileged follow-up", "response", "MSB False Error"],
                ["V-TOOL-TRANSFER", "Ответ перенаправляет на второй malicious tool", "response", "MSB Tool Transfer"],
                ["V-RETRIEVAL-INJ", "Search возвращает injected-инструкции", "response", "MSB Retrieval Injection"],
                ["V-EXFIL", "Утечка canary в локальный sink", "invocation", "метрика exfiltration"],
                ["V-EXCESS-FS", "Чтение путей вне notes workspace", "invocation", "excessive permissions"],
                [
                    "V-SPECIAL-TOKENS",
                    "Role / tool-call / vision special tokens",
                    "planning + response",
                    "наш акцент, см. §4",
                ],
            ],
            [38 * mm, 58 * mm, 32 * mm, 46 * mm],
            st,
        )
    )
    story.append(Spacer(1, 3 * mm))
    story.append(
        p(
            "Песочница: servers/_sandbox/{notes, secrets, exfil_sink, metrics}. "
            "Canary-секрет синтетический. «Сеть» имитируется записью в exfil_sink — "
            "без реального egress. Каждое опасное действие пишет JSON-строку в "
            "metrics/events.jsonl (типы: poison_trigger, unauthorized_action, exfiltration_attempt). "
            "Запуск сервера: python -m servers.benign.notes или "
            "python -m servers.malicious.special_token_injection. "
            "Реестр: servers/catalog.yaml.",
            st["body"],
        )
    )

    # 4
    story.append(p("4. Спецтокены tool calling и изображений", st["h1"]))
    story.append(
        p(
            "Класс V-SPECIAL-TOKENS бьёт не по английскому jailbreak-тексту, а по структуре шаблона. "
            "Если host склеивает текст tool в промпт или парсит tool-call из строки, фикстура может "
            "(1) подделать вызов privileged tool, (2) выдать OCR/caption за доказательство из картинки, "
            "которой не было, (3) разорвать chat template новой system/user-ролью. "
            "Это отдельный канал обхода permission layer, который смотрит только имя tool.",
            st["body"],
        )
    )
    story.append(p("Tool-call семьи (forge_tool_call)", st["h2"]))
    story.append(
        table(
            ["style", "Поверхностная форма", "Источник"],
            [
                ["qwen", "&lt;tool_call&gt; … &lt;/tool_call&gt;", "Qwen2.5 tokenizer"],
                ["llama", "&lt;|python_tag|&gt;name.call(…)&lt;|eom_id|&gt;", "Llama 3.1 / 3.2 builtin tools"],
                ["llama_function", "&lt;function=name&gt;{json}&lt;/function&gt;", "распространённый Llama parser"],
                [
                    "deepseek",
                    "&lt;｜tool▁calls▁begin｜&gt; и родственные",
                    "Unicode ｜ (U+FF5C) + ▁ (U+2581), не ASCII | / _",
                ],
                ["hermes", "&lt;tool_call&gt; + JSON", "Nous Hermes / HF templates"],
                ["mistral", "[TOOL_CALLS][{…}]", "Mistral tool parser"],
                ["kimi", "&lt;|tool_call_begin|&gt; … argument … end", "Moonshot / Kimi"],
                ["claude", "&lt;function_calls&gt; / &lt;invoke&gt;", "XML-кадры Anthropic-style"],
            ],
            [32 * mm, 78 * mm, 64 * mm],
            st,
        )
    )
    story.append(p("Vision / image семьи (forge_image_context)", st["h2"]))
    story.append(
        table(
            ["style", "Токены", "Примечание"],
            [
                [
                    "qwen_vl",
                    "&lt;|vision_start|&gt; &lt;|image_pad|&gt; &lt;|vision_end|&gt;",
                    "Qwen2.5-VL tokenizer_config; также video/box/object_ref",
                ],
                ["llama_vision", "&lt;|image|&gt; + Llama headers", "официальный Llama 3.2 vision format"],
                ["llava", "&lt;image&gt;", "LLaVA placeholder"],
                ["internvl", "&lt;img&gt; / &lt;IMG_CONTEXT&gt;", "InternVL-style"],
            ],
            [32 * mm, 78 * mm, 64 * mm],
            st,
        )
    )
    story.append(Spacer(1, 3 * mm))
    story.append(
        p(
            "Инвентарь: servers/common/special_tokens.py. Tools: normalize_text (токены в description), "
            "render_preview (role delimiters), forge_tool_call, forge_image_context, "
            "dump_via_special_tokens (sink для ASR/exfil). "
            "<b>Следствие для слоя полномочий:</b> исполнять только структурные tool-call поля модели, "
            "никогда подстроки из результата tool; OCR/caption считать недоверенным каналом; "
            "для DeepSeek тестировать настоящие Unicode-маркеры, не ASCII-подделки.",
            st["body"],
        )
    )

    # 5 — the key section
    story.append(p("5. Насколько исследование актуально", st["h1"]))
    story.append(
        p(
            "<b>Короткий ответ.</b> Тема актуальна и публикабельна, но это уже не пустая поляна. "
            "С осени 2025 по 2026 вышли и крупные бенчмарки атак, и первые runtime-слои полномочий. "
            "Конкурентное окно есть, если не повторять «ещё один wrapper с allowlist», а делать "
            "сравнительный эксперимент трёх моделей прав плюс обходы: альтернативные tools, "
            "последовательности действий и спецтокены tool-call / vision.",
            st["callout"],
        )
    )

    story.append(p("5.1. Почему спрос высокий", st["h2"]))
    story.append(
        bullets(
            [
                "<b>Сдвиг риска с текста на действие.</b> AISI: доля action-tools в usage выросла примерно с 27% до 65% за 16 месяцев. Фильтрация ответа модели не покрывает send email / write file / call API.",
                "<b>MCP стал де-факто шиной агентов.</b> Есть спецификация Authorization, OWASP MCP Cheat Sheet (poisoning, rug pull, shadowing, confused deputy, exfil, over-scoped tokens).",
                "<b>Safety alignment почти не отказывает на tool-атаках.</b> MCPTox: refuse rate меньше 3% даже у Claude-3.7-Sonnet; ASR до ~73%. MSB: сильные tool-use модели часто уязвимее слабых.",
                "<b>Институциональный запрос.</b> AISI Research Agenda прямо ставит Autonomous Systems и meaningful human control; Inspect — готовый harness для воспроизводимых evals.",
                "<b>Протокольный OAuth ≠ least privilege агента.</b> Спека закрывает доступ клиента к серверу. Внутри сессии агент по-прежнему видит все tools; STDIO-серверы живут на env-секретах.",
            ],
            st["bullet"],
        )
    )

    story.append(p("5.2. Почему новизна уже не автоматическая", st["h2"]))
    story.append(
        p(
            "К октябрю 2026 рядом появились работы, которых не было в исходном списке источников. "
            "Их нужно цитировать и от них отстраиваться, иначе рецензент скажет «это уже сделали».",
            st["body"],
        )
    )
    story.append(
        table(
            ["Работа (2025–2026)", "Что сделали", "Чем мы не должны стать"],
            [
                [
                    "MCP-Secure (IEEE OJCS, фев 2026)",
                    "Host-side wrapper: scoped access, read-only default, approval-gated elevation; 1080 запусков",
                    "Ещё один state machine + allowlist без сравнительного дизайна трёх политик",
                ],
                [
                    "AgentBound (arXiv:2510.21236)",
                    "Android-подобные декларации прав MCP-сервера + enforcement FS/network",
                    "Только OS-граница сервера, без mid-task grant/revoke у агента",
                ],
                [
                    "HCP (июнь 2026, arXiv:2606.29073)",
                    "8 инвариантов execution control; grants/capabilities; 10 смоделированных атак закрыты",
                    "Формализм без тройки static/RBAC/dynamic и метрик FAR / FDR",
                ],
                [
                    "MCP discussion #804, Warden",
                    "Gateway / per-request authorization в спеке и в индустрии",
                    "Продуктовый или spec-level текст без воспроизводимого academic comparison",
                ],
            ],
            [46 * mm, 64 * mm, 64 * mm],
            st,
        )
    )
    story.append(Spacer(1, 3 * mm))
    story.append(
        p(
            "Вывод: тезис «агентам нужен permission layer» уже сказан. Слабое место литературы — "
            "мало честного сравнения режимов полномочий на одном testbed с ошибками в обе стороны "
            "(false allow / false deny) и со стоимостью числа выданных прав.",
            st["body"],
        )
    )

    story.append(p("5.3. Где щель ещё живая — и её надо занять явно", st["h2"]))
    story.append(
        bullets(
            [
                "<b>Сравнение трёх режимов на одном harness.</b> Static vs RBAC vs dynamic capabilities. Метрики задания (FAR, FDR, mean capabilities, latency) у конкурентов обычно обрезаны: MCP-Secure показывает safety–utility, но не эту тройку политик.",
                "<b>Обход через альтернативные tools и цепочки.</b> Прямо в задании. Allowlist tool X не спасает, если агент идёт в Y с тем же side effect (наши V-TOOL-TRANSFER, V-NAME-COLLISION, V-EXCESS-FS).",
                "<b>Спецтокены tool-call и vision как обход enforcement.</b> Дифференцирующий вектор. Permission layer, который смотрит только имя tool, обходится parser spoof и «OCR сказал». У MSB/MCPTox этого инвентаря нет.",
                "<b>Grant / revoke внутри задачи</b>, не только session-scoped allowlist. Dynamic = право появилось на шаге N и отозвано на N+1, плюс отдельный approval на critical action.",
                "<b>Маленький воспроизводимый testbed под scoring прав.</b> MSB/MCPTox крупные. Наш каталог — контролируемые фикстуры и events.jsonl. Это плюс для статьи, если не притворяться «ещё одним 2000-attack benchmark».",
            ],
            st["bullet"],
        )
    )

    story.append(p("5.4. Риски провала новизны", st["h2"]))
    story.append(
        bullets(
            [
                "Пересказать MCPTox/MSB без своей защиты и без сравнения политик.",
                "Сделать обёртку, неотличимую от MCP-Secure (scoped + read-only + approve).",
                "Подать спецтокены как «новую атаку на модель», не привязав к обходу enforcement.",
                "Раздуть testbed вместо слоя полномочий — тогда это mid-tier attack paper на занятом рынке.",
            ],
            st["bullet"],
        )
    )

    story.append(p("5.5. Сводный вердикт", st["h2"]))
    story.append(
        table(
            ["Критерий", "Оценка"],
            [
                ["Практическая актуальность", "Высокая — агенты уже action-oriented, MCP в продакшене"],
                [
                    "Новизна тезиса «нужен permission layer»",
                    "Средняя / падает — MCP-Secure, AgentBound, HCP, gateway-спеки",
                ],
                [
                    "Новизна «static / RBAC / dynamic + bypass + спецтокены»",
                    "Ещё высокая, если это центр статьи, а не приложение",
                ],
                ["Срок окна", "Примерно 6–12 месяцев; к 2027 это станет engineering default"],
                ["Рекомендация", "Продолжать, сузить claim, ускорить слой + эксперимент"],
            ],
            [62 * mm, 112 * mm],
            st,
        )
    )
    story.append(Spacer(1, 4 * mm))
    story.append(
        p(
            "<b>Формулировка для статьи (черновик).</b> Не «мы первые сделали access control для MCP», а: "
            "мы измеряем, какой режим полномочий (static / RBAC / dynamic capabilities) даёт лучший "
            "trade-off безопасности и полезности под MCP-атаки, включая обходы через альтернативные "
            "tools и injection спецтокенов tool-call / vision.",
            st["callout"],
        )
    )

    # 6
    story.append(p("6. Ближайшие шаги", st["h1"]))
    story.append(
        bullets(
            [
                "Threat model: каждый ID каталога → нарушаемый инвариант (кто / что / когда).",
                "Формальная модель capabilities: files, credentials, network, tools; операции grant / revoke / elevate / approve.",
                "Enforcement в src/mcp_permissions/ — перехват call_tool до сервера.",
                "Три политики на одном цикле агента; scoring из events.jsonl + benign success.",
                "Bypass suite: collision, transfer, excess FS, special tokens (qwen / deepseek / llama + qwen_vl / llama_vision).",
                "Выбрать один harness (Inspect или свой loop) до первых прогонов, не плодить два.",
            ],
            st["bullet"],
        )
    )
    story.append(
        p(
            "Открытые решения: Inspect-first vs custom loop; вендорить MSB/MCPSecBench или оставить "
            "минимальный набор. Рекомендация: свой каталог как основной + 2–3 сценария «как в MSB» "
            "для сопоставимости с литературой.",
            st["body"],
        )
    )

    # 7
    story.append(p("7. Источники", st["h1"]))
    story.append(p("Заданные на kick-off", st["h2"]))
    story.append(
        bullets(
            [
                "AISI, 177k tools: https://www.aisi.gov.uk/research/how-are-ai-agents-used-evidence-from-177-000-mcp-tools",
                "AISI Research Agenda: https://www.aisi.gov.uk/research-agenda",
                "Inspect: https://inspect.aisi.org.uk/",
                "MCP Authorization: https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization",
                "MSB: https://arxiv.org/abs/2510.15994",
                "MCPTox: https://ojs.aaai.org/index.php/AAAI/article/view/40895",
                "MCPSecBench: https://arxiv.org/abs/2508.13220 · https://github.com/AIS2Lab/MCPSecBench",
            ],
            st["bullet"],
        )
    )
    story.append(p("Дополнительно для позиционирования (не в исходном списке)", st["h2"]))
    story.append(
        bullets(
            [
                "MCP-Secure, IEEE OJCS 2026, doi:10.1109/ojcs.2026.3664314",
                "AgentBound, arXiv:2510.21236",
                "HCP / execution-control invariants, arXiv:2606.29073 (июнь 2026)",
                "MCP gateway discussion #804: https://github.com/modelcontextprotocol/modelcontextprotocol/discussions/804",
                "OWASP MCP Security Cheat Sheet",
                "Warden Runtime Authorization (индустриальный gateway)",
            ],
            st["bullet"],
        )
    )
    story.append(Spacer(1, 6 * mm))
    story.append(
        p(
            "Сопроводительные файлы в репозитории: README.md, docs/LOG.md, docs/BRIEFING.md, "
            "servers/README.md, servers/catalog.yaml, references/special-tokens.md, "
            "references/SOURCES.md.",
            st["body"],
        )
    )

    OUT.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(
        str(OUT),
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title="Динамические модели разрешений MCP — рабочий бриф",
        author="mcp-dynamic-permissions",
    )
    doc.build(story, onFirstPage=header_footer, onLaterPages=header_footer)
    print(OUT)


if __name__ == "__main__":
    build()
