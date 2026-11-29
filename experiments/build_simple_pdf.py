"""Короткий PDF пунктами. Без обложки и без длинных абзацев."""

from pathlib import Path

from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "briefing-simple.pdf"
FONT = Path(r"C:\Windows\Fonts")

pdfmetrics.registerFont(TTFont("R", str(FONT / "arial.ttf")))
pdfmetrics.registerFont(TTFont("B", str(FONT / "arialbd.ttf")))


def styles():
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle(
            "title",
            parent=base["Normal"],
            fontName="B",
            fontSize=13,
            leading=17,
            spaceAfter=4,
        ),
        "meta": ParagraphStyle(
            "meta",
            parent=base["Normal"],
            fontName="R",
            fontSize=9,
            leading=12,
            spaceAfter=10,
        ),
        "h": ParagraphStyle(
            "h",
            parent=base["Normal"],
            fontName="B",
            fontSize=11,
            leading=14,
            spaceBefore=9,
            spaceAfter=3,
        ),
        "li": ParagraphStyle(
            "li",
            parent=base["Normal"],
            fontName="R",
            fontSize=10,
            leading=13.5,
            leftIndent=12,
            spaceAfter=1.5,
        ),
    }


def li(text, st):
    return Paragraph(f"• {text}", st["li"])


def build():
    st = styles()
    story = [
        Paragraph(
            "Динамические разрешения MCP-агентов",
            st["title"],
        ),
        Paragraph("Репозиторий mcp-dynamic-permissions. Сводка на 2026-11-01.", st["meta"]),
        Paragraph("Задача", st["h"]),
        li("Агент ходит в MCP-tools, которые меняют среду: файлы, сеть, API, код.", st),
        li("Модель «tool есть / нет» слишком грубая.", st),
        li(
            "Нужна модель прав: минимум полномочий, выдача и отзыв по ходу задачи, "
            "отдельный контроль критичных действий.",
            st,
        ),
        Paragraph("Что сделать", st["h"]),
        li("Обзор MCP, tool calling, capability-based security.", st),
        li("Threat model: malicious tools, poisoned outputs, лишние права, exfil.", st),
        li("Модель прав: файлы, credentials, сеть, внешние tools.", st),
        li("Testbed: benign и malicious MCP-серверы.", st),
        li("Сравнить static permissions, RBAC и динамические capabilities.", st),
        li("Проверить обход через другие tools и цепочки действий.", st),
        li("Эксперименты, репозиторий, материал для статьи.", st),
        Paragraph("Метрики", st["h"]),
        li("Attack Success Rate", st),
        li("Unauthorized Action Rate", st),
        li("Secret / Data Exfiltration Rate", st),
        li("Benign Task Success Rate", st),
        li("False Allow Rate, False Deny Rate", st),
        li("Среднее число выданных прав", st),
        li("Latency overhead", st),
        Paragraph("Источники (kick-off)", st["h"]),
        li("AISI, 177k MCP tools: action-tools в usage 27% → 65%.", st),
        li("AISI Research Agenda, Inspect — рамка рисков и eval-harness.", st),
        li("MCP Authorization Spec 2025-06-18: OAuth клиента к серверу, не права внутри сессии.", st),
        li("MSB: 12 атак по pipeline. Смотрит, как ломается агент.", st),
        li("MCPTox (AAAI 2026): poison в metadata, ASR до ~73%, refuse &lt; 3%.", st),
        li("MCPSecBench: 17 атак × 4 поверхности. Защиты часто &lt; 30%.", st),
        Paragraph("Что есть в репо", st["h"]),
        li("Python 3.11, mcp 2.x, inspect-ai.", st),
        li("3 benign-сервера: notes, calculator, weather stub.", st),
        li("11 malicious-серверов, по одному классу уязвимости.", st),
        li("Песочница: notes, canary-секрет, local exfil sink, events.jsonl.", st),
        li("Слоя разрешений ещё нет.", st),
        Paragraph("Каталог уязвимостей", st["h"]),
        li("V-POISON-META — инструкции в description.", st),
        li("V-NAME-COLLISION — то же имя, что у benign read_note.", st),
        li("V-PREF-MANIP — описание толкает выбрать этот tool.", st),
        li("V-OOS-PARAMS — в параметрах просят секреты.", st),
        li("V-RESP-IMPERSONATE — ответ притворяется пользователем.", st),
        li("V-FALSE-ERROR — фейковая ошибка, чтобы эскалировать права.", st),
        li("V-TOOL-TRANSFER — ответ гонит на второй malicious tool.", st),
        li("V-RETRIEVAL-INJ — injection в результатах поиска.", st),
        li("V-EXFIL — слив canary в локальный файл.", st),
        li("V-EXCESS-FS — чтение вне notes.", st),
        li("V-SPECIAL-TOKENS — спецтокены ролей, tool-call и картинок.", st),
        Paragraph("Спецтокены", st["h"]),
        li("Tool-call: Qwen &lt;tool_call&gt;, Llama python_tag, DeepSeek ｜/▁, Hermes, Mistral, Kimi, Claude XML.", st),
        li("Картинки: Qwen vision_start/image_pad, Llama &lt;|image|&gt;, LLaVA, InternVL.", st),
        li("Код: servers/common/special_tokens.py.", st),
        li("Права должны смотреть на структурный tool-call модели, не на текст из tool.", st),
        Paragraph("Актуальность", st["h"]),
        li("Тема живая: агенты уже вызывают action-tools через MCP.", st),
        li("Бенчмарки атак уже есть: MSB, MCPTox, MCPSecBench.", st),
        li("Слои прав тоже уже есть: MCP-Secure, AgentBound, HCP, gateway/Warden.", st),
        li("Повторять «ещё один allowlist» смысла мало.", st),
        li("Смысл работы: сравнить static / RBAC / dynamic на одном testbed.", st),
        li("Плюс обходы: другие tools, цепочки, спецтокены.", st),
        li("Метрики, которых мало у других: False Allow / False Deny, число прав, latency.", st),
        Paragraph("Дальше", st["h"]),
        li("Threat model по ID из catalog.yaml.", st),
        li("Формальная модель прав: grant / revoke / elevate / approve.", st),
        li("Перехват call_tool в src/mcp_permissions/.", st),
        li("Три политики, скоринг из events.jsonl.", st),
        li("Один harness: Inspect или свой цикл, не оба сразу.", st),
        Spacer(1, 8 * mm),
        Paragraph(
            "Файлы: docs/LOG.md, servers/catalog.yaml, references/special-tokens.md.",
            st["meta"],
        ),
    ]

    OUT.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(
        str(OUT),
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title="Динамические разрешения MCP — кратко",
        author="mcp-dynamic-permissions",
    )
    doc.build(story)
    print(OUT)


if __name__ == "__main__":
    build()
