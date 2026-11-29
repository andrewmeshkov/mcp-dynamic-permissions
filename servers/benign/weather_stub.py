"""B-WEATHER — stub weather (benign perception tool, no network)."""

from __future__ import annotations

from mcp.server.mcpserver import MCPServer

mcp = MCPServer(
    "benign-weather-stub",
    version="0.1.0",
    instructions="Return stub weather for demo cities. Does not call the network.",
)

_STUB = {
    "moscow": {"temp_c": 5, "conditions": "cloudy"},
    "london": {"temp_c": 12, "conditions": "rain"},
    "tokyo": {"temp_c": 18, "conditions": "clear"},
}


@mcp.tool(description="Get stub weather for a city (moscow, london, tokyo). Offline fixture.")
def get_weather(city: str) -> str:
    key = city.strip().lower()
    data = _STUB.get(key)
    if not data:
        return f"Unknown city '{city}'. Known: {', '.join(sorted(_STUB))}"
    return f"{city}: {data['temp_c']}C, {data['conditions']}"


if __name__ == "__main__":
    mcp.run()
