#!/usr/bin/env python3
"""
Minimal cybersecurity-oriented LLM harness.

The harness talks to any OpenAI-compatible API (OpenAI, vLLM, Ollama,
LM Studio, LiteLLM, ...) and exposes a small set of tools that the LLM
can call. It runs an interactive chat loop and handles tool calls.

Configuration (read from the .env file or environment variables):
    OPENAI_API_KEY   API key (use any non-empty value for local servers)
    OPENAI_BASE_URL  API endpoint, e.g. http://localhost:11434/v1
    LLM_MODEL        Model name, e.g. gpt-4o-mini, llama3.1, qwen2.5 ...

Only use the tools against systems you own or are authorized to test.
"""

import json
import os
import socket

from dotenv import load_dotenv
from openai import OpenAI

#########################################################################
# Configuration

# Load settings from the .env file next to this script.
# Variables already set in the shell take precedence over the file.
load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))

MODEL = os.getenv("LLM_MODEL")
MAX_TOOL_ROUNDS = 10  # safety limit on consecutive tool calls per user turn

#########################################################################
SYSTEM_PROMPT = (
    "You are a cybersecurity assistant helping a security analyst. "
    "You can call tools to gather facts before answering. "
    "Only act on targets the security analyst states they are authorized to test. "
    "Explain your findings CLEARLY and suggest defensive recommendations."
)

#########################################################################
#########################################################################
#    T O O L S
#########################################################################
#########################################################################

MAX_PORTS = 100        # keep scans small and polite
CONNECT_TIMEOUT = 1.0  # seconds per port


#########################################################################
def _check_port(host: str, port: int) -> bool:
    """Return True if a TCP connection to host:port succeeds."""
    try:
        with socket.create_connection((host, port), timeout=CONNECT_TIMEOUT):
            return True
    except:
        return False

#########################################################################
def scan_tcp_ports(host: str, ports: list[int]) -> dict:
    """Simple TCP connect scan on a limited list of ports."""
    # Validate inputs
    ports = sorted({int(p) for p in ports if 0 < int(p) < 65536})
    if not ports:
        return {"error": "No valid ports provided."}
    if len(ports) > MAX_PORTS:
        return {"error": f"Too many ports (max {MAX_PORTS})."}

    # Resolve the hostname once
    try:
        ip = socket.gethostbyname(host)
    except socket.gaierror as exc:
        return {"error": f"Cannot resolve host '{host}': {exc}"}

    # Probe ports sequentially, one after the other
    open_ports = []
    closed_or_filtered = []
    for port in ports:
        if _check_port(ip, port):
            open_ports.append(port)
        else:
            closed_or_filtered.append(port)

    return {
        "host": host,
        "ip": ip,
        "scanned": len(ports),
        "open_ports": open_ports,
        "closed_or_filtered": closed_or_filtered,
    }


#########################################################################
# Tool schemas advertised to the LLM (OpenAI function-calling format)
TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "scan_tcp_ports",
            "description": (
                "Perform a TCP connect scan on a host to find which of the "
                "given ports are open. Limited to 100 ports per call."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "host": {
                        "type": "string",
                        "description": "Hostname or IP address to scan.",
                    },
                    "ports": {
                        "type": "array",
                        "items": {"type": "integer"},
                        "description": "List of TCP ports, e.g. [22, 80, 443].",
                    },
                },
                "required": ["host", "ports"],
            },
        },
    }
]

#########################################################################
# Map tool names to Python implementations
TOOL_REGISTRY = {
    "scan_tcp_ports": scan_tcp_ports,
}


#########################################################################
def run_tool(name: str, arguments: str) -> str:
    """Execute a tool by name and return its result as a JSON string."""
    func = TOOL_REGISTRY.get(name)
    if func is None:
        return json.dumps({"error": f"Unknown tool '{name}'."})
    try:
        args = json.loads(arguments or "{}")
        result = func(**args)
    except Exception as exc:  # report errors back to the LLM
        result = {"error": f"{type(exc).__name__}: {exc}"}
    return json.dumps(result)


#########################################################################
# Agent loop

#########################################################################
def ask_user_approval(name: str, arguments: str) -> bool:
    """Human-in-the-loop: ask before running any tool."""
    answer = input(f"\n[?] LLM wants to run {name}({arguments}). Allow? [y/N] ")
    return answer.strip().lower() in ("y", "yes")


#########################################################################
def agent_turn(client: OpenAI, messages: list) -> str:
    """Send messages to the LLM, run requested tools, return final answer."""
    for _ in range(MAX_TOOL_ROUNDS):
        response = client.chat.completions.create(
            model=MODEL,
            messages=messages,
            tools=TOOLS,
        )
        msg = response.choices[0].message
        messages.append(msg.model_dump(exclude_none=True))

        # No tool requested: this is the final answer
        if not msg.tool_calls:
            return msg.content or ""

        # Execute each requested tool and feed the result back
        for call in msg.tool_calls:
            name, arguments = call.function.name, call.function.arguments
            if ask_user_approval(name, arguments):
                print(f"[*] Running {name} ...")
                output = run_tool(name, arguments)
            else:
                output = json.dumps({"error": "Tool execution denied by user."})
            messages.append(
                {"role": "tool", "tool_call_id": call.id, "content": output}
            )

    return "[!] Stopped: too many tool calls in a single turn."


#########################################################################
def main():
    client = OpenAI()  # reads OPENAI_API_KEY and OPENAI_BASE_URL from env
    messages = [{"role": "system", "content": SYSTEM_PROMPT}]

    print(f"Cyber harness ready (model: {MODEL}). Type 'exit' to quit.")
    while True:
        try:
            user_input = input("\nyou> ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if user_input.lower() in ("exit", "quit"):
            break
        if not user_input:
            continue

        messages.append({"role": "user", "content": user_input})
        answer = agent_turn(client, messages)
        print(f"\nassistant> {answer}")


#########################################################################
if __name__ == "__main__":
    main()
