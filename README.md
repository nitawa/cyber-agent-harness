# Cybersecurity LLM Harness

Minimal Python harness that connects an LLM through an OpenAI-compatible API
(OpenAI, Ollama, vLLM, LM Studio, LiteLLM...) and exposes cybersecurity tools
to it. Every tool call must be approved by the user.

## Setup

### 1. Configure the `.env` file

Create (or edit) the `.env` file at the project root:

```ini
OPENAI_API_KEY=changeme                     # any value works for a local server
OPENAI_BASE_URL=http://localhost:11434/v1   # API endpoint
LLM_MODEL=qwen2.5                           # the model must support tool calling
```

### 2. Create the virtual environment

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install the requirements

```bash
pip install -r requirements.txt
```

### 4. Run the agent

```bash
python3 harness.py
```

Type `exit` or `quit` to leave.

## Implemented tools

| Tool             | Description                                                     |
|------------------|-----------------------------------------------------------------|
| `scan_tcp_ports` | TCP connect scan of a host on a list of ports (max 100 per call). |

