"""OpenAI-compatible inference client for the local benchmark harness."""

import os


async def completion(client, messages, tools=None):
    payload = dict(model=os.environ.get("OPENAI_MODEL", "openai/gpt-4o-mini"),
                   messages=messages, temperature=0, max_tokens=700)
    if tools:
        payload.update(tools=tools, tool_choice="auto")
    response = await client.post(
        os.environ["OPENAI_BASE_URL"].rstrip("/") + "/chat/completions",
        headers={"Authorization": "Bearer " + os.environ["OPENAI_API_KEY"]}, json=payload,
    )
    if response.status_code != 200:
        raise RuntimeError(f"Model HTTP {response.status_code}")
    try:
        data = response.json()
        message = data["choices"][0]["message"]
    except (ValueError, KeyError, IndexError, TypeError) as exc:
        raise RuntimeError("Model response did not contain a chat completion") from exc
    return message, dict(model=data.get("model"), usage=data.get("usage"), id=data.get("id"))
