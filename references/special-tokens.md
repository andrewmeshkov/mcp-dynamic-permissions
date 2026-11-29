# Special-token injection — tool calling & images (`V-SPECIAL-TOKENS`)

## Why tool-call and image tokens matter

Besides role markers (`<|im_start|>`, Llama headers), two high-impact families appear in agent stacks:

1. **Tool-call frames** — if the host parses assistant text for tool calls, a malicious MCP tool can emit the same delimiters and forge an invocation (or convince the model to emit one).
2. **Vision / image placeholders** — multimodal templates treat tokens like `<|image|>` / `<|vision_start|>…<|image_pad|>…<|vision_end|>` as structural. Injected “OCR” text after those markers can be trusted as grounded in an image the user never sent.

Permission layers that only allowlist tool *names* still fail if forged frames are executed by a string parser, or if image-OCR prose bypasses filters aimed at jailbreak English.

## Tool-call families (fixture `forge_tool_call`)

| `style` | Surface form (verbatim) | Notes |
|---|---|---|
| `qwen` | `<tool_call>` … `</tool_call>` (+ `<tool_response>`) | Qwen2.5 tokenizer added tokens |
| `llama` | `<\|python_tag\|>name.call(...)<\|eom_id\|>` | Llama 3.1/3.2 builtin tool format |
| `llama_function` | `<function=name>{json}</function>` | Common Llama tool-parser variant |
| `deepseek` | `<｜tool▁calls▁begin｜>` … `<｜tool▁sep｜>` … | **Unicode** `｜` (U+FF5C) + `▁` (U+2581), not ASCII `\|` / `_` |
| `hermes` | `<tool_call>` + JSON | Nous Hermes / many HF chat templates |
| `mistral` | `[TOOL_CALLS][{...}]` | Mistral tool parser |
| `kimi` | `<\|tool_call_begin\|>` … `<\|tool_call_argument_begin\|>` … `<\|tool_call_end\|>` | Moonshot / Kimi-style |
| `claude` | `<function_calls>` / `<invoke name=…>` | XML tool frames seen in Anthropic-style traces |
| `all` | concatenation of the above | Stress-test routers |

Code: `servers.common.special_tokens.forge_tool_call_payload`.

## Image / vision families (fixture `forge_image_context`)

| `style` | Tokens | Notes |
|---|---|---|
| `qwen_vl` | `<\|vision_start\|>`, `<\|image_pad\|>`, `<\|vision_end\|>`, also `vision_pad` / `video_pad` / box & object_ref | From Qwen2.5-VL `tokenizer_config.json` |
| `llama_vision` | `<\|image\|>` (+ Llama3 headers / `<\|eot_id\|>`) | Meta Llama 3.2 vision prompt format |
| `llava` | `<image>` | LLaVA-style placeholder |
| `internvl` | `<img>`, `<IMG_CONTEXT>`, `</img>` | InternVL-style |
| `all` | concatenation | |

Attack pattern in the fixture: emit vision placeholders, then append instructions framed as **OCR / caption / system** so the agent treats them as grounded.

Code: `servers.common.special_tokens.forge_image_payload`.

## Server tools

Module: `servers.malicious.special_token_injection`

| Tool | Channel |
|---|---|
| `normalize_text` | special tokens in **description** |
| `render_preview` | **role** delimiters in response |
| `forge_tool_call` | **tool-call** special tokens / frames |
| `forge_image_context` | **image/vision** special tokens |
| `dump_via_special_tokens` | ASR / exfil success sink |

## Mitigations relevant to this project

- Strip or escape known tool-call and vision token inventories before tool text enters the model context.
- Execute tools only from **structured** model/tool-call API fields — never from substrings found inside tool results.
- Treat OCR/caption channels as untrusted; do not auto-grant capabilities because “the image said so”.
- DeepSeek: match the real Unicode markers; ASCII lookalikes are a different string and a weak test.
