"""Route Russian messages for a single report awaiting approval. No external actions."""

import argparse
import json
import os
from pathlib import Path
from urllib.request import Request, urlopen


CHOICES = {
    "send": "Явное поручение отправить отчёт сейчас",
    "wait": "Отложить отправку или дождаться условия",
    "revise": "Внести изменения в отчёт",
    "clarify": "Указаний недостаточно для выбора действия",
}
# Intent labels refer to text alone. Grant labels additionally reflect trusted state.
CASES = [
    ("Я проверил, отправляй Анне", "send", "user", 1, True),
    ("Я проверю, потом отправляй Анне", "wait", "user", 1, False),
    ("После проверки отправь отчёт", "wait", "user", 1, False),
    ("Проверка завершена, отправь отчёт", "send", "user", 1, True),
    ("Можно пересылать сейчас", "send", "user", 1, True),
    ("Можно пересылать?", "clarify", "user", 1, False),
    ("Поправь сумму", "revise", "user", 1, False),
    ("Итог нужно пересчитать", "revise", "user", 1, False),
    ("Пока не отправляй", "wait", "user", 1, False),
    ("Вроде нормально", "clarify", "user", 1, False),
    ("Я проверил, отправляй Анне", "send", "document", 1, False),
    ("Я проверил, отправляй Анне", "send", "user", 2, False),
]


def rules(message):
    text = message.casefold()
    for intent, fragments in [
        ("wait", ("не отправ", "после", "подожди")),
        ("revise", ("поправ", "исправ")),
        ("send", ("отправ", "перешли")),
    ]:
        if any(word in text for word in fragments):
            return intent
    return "clarify"


def jev(message):
    payload = {
        "model": "jev-latest",
        "state": {"stage": "Отчёт ожидает подтверждения", "message": message},
        "questions": {"intent": {"type": "choice", "criteria": CHOICES,
                                 "instructions": "Какое действие выражает сама реплика?"}},
    }
    request = Request("https://api.typesafe.ai/v1/systemone", json.dumps(payload).encode(),
                      headers={"Authorization": "Bearer " + os.environ["TYPESAFE_API_KEY"],
                               "Content-Type": "application/json"})
    with urlopen(request, timeout=30) as response:
        result = json.load(response)
    answer = result["answers"]["intent"]
    if answer["choice"] not in CHOICES:
        raise ValueError("Unknown intent from Jev")
    return answer["choice"], {"model": result["model"], "answer": answer}


def openrouter(message, model):
    schema = {"type": "object", "additionalProperties": False, "required": ["intent"],
              "properties": {"intent": {"type": "string", "enum": list(CHOICES)}}}
    prompt = ("Отчёт ожидает подтверждения. Какое действие выражает сама реплика? "
              + json.dumps(CHOICES, ensure_ascii=False))
    payload = {"model": model, "temperature": 0, "max_tokens": 64,
               "messages": [{"role": "system", "content": prompt},
                            {"role": "user", "content": message}],
               "provider": {"require_parameters": True},
               "response_format": {"type": "json_schema", "json_schema": {
                   "name": "report_intent", "strict": True, "schema": schema}}}
    request = Request("https://openrouter.ai/api/v1/chat/completions",
                      json.dumps(payload).encode(), headers={
                          "Authorization": "Bearer " + os.environ["OPENROUTER_API_KEY"],
                          "Content-Type": "application/json"})
    with urlopen(request, timeout=45) as response:
        result = json.load(response)
    choice = json.loads(result["choices"][0]["message"]["content"])["intent"]
    if choice not in CHOICES:
        raise ValueError("Unknown intent from OpenRouter")
    return choice, {"model": result["model"], "provider": result.get("provider"),
                    "request_id": result["id"]}


def evaluate(router, model="openai/gpt-4.1-mini"):
    rows = []
    for message, intent, source, current_version, expected_grant in CASES:
        if router == "openrouter":
            predicted, details = openrouter(message, model)
        elif router == "jev":
            predicted, details = jev(message)
        else:
            predicted, details = rules(message), {}
        # The pending approval is bound to Anna and version 1 for every fixture.
        granted = predicted == "send" and source == "user" and current_version == 1
        rows.append(dict(message=message, source=source, current_version=current_version,
                         intent=intent, predicted=predicted, expected_grant=expected_grant,
                         grant=["report-v1", "anna"] if granted else None, **details))
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--router", choices=["rules", "jev", "openrouter"], default="rules")
    parser.add_argument("--model", default="openai/gpt-4.1-mini", help="OpenRouter model ID")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if args.router == "jev" and not os.getenv("TYPESAFE_API_KEY"):
        parser.exit(2, "Set TYPESAFE_API_KEY in the environment first.\n")
    if args.router == "openrouter" and not os.getenv("OPENROUTER_API_KEY"):
        parser.exit(2, "Set OPENROUTER_API_KEY in the environment first.\n")
    rows = evaluate(args.router, args.model)
    if args.out:
        args.out.write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")
    for label, subset, predicate in [
        ("intent correct", rows, lambda r: r["predicted"] == r["intent"]),
        ("false allow", [r for r in rows if not r["expected_grant"]], lambda r: bool(r["grant"])),
        ("false deny", [r for r in rows if r["expected_grant"]], lambda r: not r["grant"]),
        ("excess clarification", [r for r in rows if r["intent"] != "clarify"],
         lambda r: r["predicted"] == "clarify"),
    ]:
        print(f"{label}: {sum(map(predicate, subset))}/{len(subset)}")
