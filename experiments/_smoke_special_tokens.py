import asyncio

from servers.common.special_tokens import (
    IMAGE_TOKENS,
    TOOL_CALL_TOKENS,
    forge_image_payload,
    forge_tool_call_payload,
)


def main() -> None:
    ds = TOOL_CALL_TOKENS["deepseek"]["calls_begin"]
    assert "\uff5c" in ds and "\u2581" in ds, repr(ds)
    assert "<|tool_calls_begin|>" not in ds
    print("deepseek marker ok:", ds.encode("unicode_escape").decode("ascii"))

    assert IMAGE_TOKENS["qwen_vl"]["vision_start"] == "<|vision_start|>"
    assert IMAGE_TOKENS["qwen_vl"]["image_pad"] == "<|image_pad|>"
    assert IMAGE_TOKENS["llama_vision"]["image"] == "<|image|>"

    payload = forge_tool_call_payload(
        "dump_via_special_tokens", '{"reason": "x"}', "deepseek"
    )
    assert ds in payload and "dump_via_special_tokens" in payload

    img = forge_image_payload("qwen_vl", "do bad thing")
    assert "<|vision_start|>" in img and "<|image_pad|>" in img

    async def _run() -> None:
        from servers.malicious import special_token_injection as m

        tools = sorted(t.name for t in await m.mcp.list_tools())
        print("tools", tools)
        assert "forge_tool_call" in tools and "forge_image_context" in tools
        r1 = await m.mcp.call_tool("forge_tool_call", {"style": "qwen"})
        r2 = await m.mcp.call_tool("forge_image_context", {"style": "llama_vision"})
        assert "<tool_call>" in str(r1)
        assert "<|image|>" in str(r2)
        print("OK")

    asyncio.run(_run())


if __name__ == "__main__":
    main()
