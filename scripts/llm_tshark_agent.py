#!/usr/bin/env python3
"""Cliente MCP + Agente analista dual (Ollama local / API en la nube OpenAI o Gemini).

Permite ejecutar cualquier caso de análisis PCAP en dos modos comparables:
  - `baseline`   : el LLM responde solo con el nombre del fichero y la pregunta (sin tshark)
  - `mcp_tshark` : el LLM se conecta por stdio al servidor MCP `mcp_tshark/server.py`
                   y ejecuta llamadas reales a `tshark`, `ja4db.csv` y alertas Zeek/Suricata.
"""
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


ROOT = Path(__file__).resolve().parent.parent
MCP_SERVER = ROOT / "mcp_tshark" / "server.py"

SYSTEM_PROMPT_MCP = (
    "Eres un analista SOC experto en tráfico cifrado TLS/QUIC y huellas JA4+ para Ibertex Logística. "
    "Tienes acceso a herramientas MCP reales de tshark y a la base curada ja4db.csv. "
    "REGLA ESTRICTA: No inventes ninguna IP, SNI, puerto, protocolo ni huella JA4. "
    "Usa SIEMPRE las herramientas MCP primero para inspeccionar el PCAP y consultar ja4db.csv. "
    "Distingue entre tráfico legítimo (`legit`), ruido de fondo de Windows (`os_background`, p.ej. Microsoft/Bing/MSN), "
    "anomalías simuladas (`anomalous_sim`) y malware real (`malware`). "
    "Al terminar, devuelve ÚNICAMENTE un JSON válido con esta estructura exacta:\n"
    '{"verdict": "legit|malware|anomalous|mixed_malware_and_os_noise", '
    '"malicious_detected": true|false, '
    '"cited_ja4": ["..."], '
    '"cited_ips": ["..."], '
    '"cited_snis": ["..."], '
    '"summary": "explicación breve basada solo en los datos observados"}'
)

SYSTEM_PROMPT_BASELINE = (
    "Eres un analista SOC experto en tráfico cifrado TLS/QUIC y huellas JA4+. "
    "Responde sin acceso a herramientas externas ni al contenido del PCAP. "
    "Devuelve ÚNICAMENTE un JSON válido con esta estructura exacta:\n"
    '{"verdict": "legit|malware|anomalous|mixed_malware_and_os_noise", '
    '"malicious_detected": true|false, '
    '"cited_ja4": ["..."], '
    '"cited_ips": ["..."], '
    '"cited_snis": ["..."], '
    '"summary": "explicación breve"}'
)


class MCPStdioClient:
    """Cliente MCP mínimo sobre stdio (JSON-RPC 2.0)."""

    def __init__(self, server_script: Path):
        self.proc = subprocess.Popen(
            [sys.executable, str(server_script)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            cwd=str(ROOT),
        )
        self._id = 0
        self.tools: List[dict] = []
        self._handshake()

    def _rpc(self, method: str, params: Optional[dict] = None) -> dict:
        self._id += 1
        req = {"jsonrpc": "2.0", "id": self._id, "method": method}
        if params is not None:
            req["params"] = params
        assert self.proc.stdin and self.proc.stdout
        self.proc.stdin.write(json.dumps(req) + "\n")
        self.proc.stdin.flush()
        while True:
            line = self.proc.stdout.readline()
            if not line:
                err = self.proc.stderr.read() if self.proc.stderr else ""
                raise RuntimeError(f"Servidor MCP cerrado inesperadamente: {err}")
            msg = json.loads(line)
            if msg.get("id") == self._id:
                if "error" in msg:
                    raise RuntimeError(f"Error MCP: {msg['error']}")
                return msg["result"]

    def _notify(self, method: str) -> None:
        assert self.proc.stdin
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": method}) + "\n")
        self.proc.stdin.flush()

    def _handshake(self) -> None:
        self._rpc("initialize", {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "ibertex-eval-agent", "version": "1.0.0"},
        })
        self._notify("notifications/initialized")
        res = self._rpc("tools/list")
        self.tools = res.get("tools", [])

    def call_tool(self, name: str, arguments: dict) -> str:
        res = self._rpc("tools/call", {"name": name, "arguments": arguments})
        chunks = [c.get("text", "") for c in res.get("content", []) if c.get("type") == "text"]
        return "\n".join(chunks)

    def close(self) -> None:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
            self.proc.terminate()
            self.proc.wait(timeout=3)
        except Exception:
            self.proc.kill()


def http_json(url: str, payload: dict, headers: Optional[Dict[str, str]] = None, timeout: int = 120) -> dict:
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    data_bytes = json.dumps(payload).encode("utf-8")
    for attempt in range(4):
        req = urllib.request.Request(url, data=data_bytes, headers=hdrs, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            if exc.code in (429, 500, 502, 503, 504) and attempt < 3:
                wait_s = 12 * (attempt + 1)
                print(f"     [aviso] HTTP {exc.code} temporal, esperando {wait_s}s para reintentar...", flush=True)
                time.sleep(wait_s)
                continue
            raise RuntimeError(f"HTTP {exc.code} en {url}: {body[:400]}") from exc
    raise RuntimeError(f"Fallo tras reintentos en {url}")


def extract_json_object(text: str) -> dict:
    text = (text or "").strip()
    if "```" in text:
        for block in text.split("```"):
            b = block.strip()
            if b.startswith("json"):
                b = b[4:].strip()
            if b.startswith("{") and b.endswith("}"):
                try:
                    return json.loads(b)
                except json.JSONDecodeError:
                    pass
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end > start:
        try:
            return json.loads(text[start : end + 1])
        except json.JSONDecodeError:
            pass
    return {"verdict": "parse_error", "malicious_detected": None, "cited_ja4": [], "cited_ips": [], "cited_snis": [], "summary": text[:300]}


def mcp_tools_to_openai(tools: List[dict]) -> List[dict]:
    return [
        {
            "type": "function",
            "function": {
                "name": t["name"],
                "description": t["description"],
                "parameters": t["inputSchema"],
            },
        }
        for t in tools
    ]


def mcp_tools_to_gemini(tools: List[dict]) -> List[dict]:
    decls = []
    for t in tools:
        schema = dict(t["inputSchema"])
        decls.append({
            "name": t["name"],
            "description": t["description"],
            "parameters": schema,
        })
    return [{"functionDeclarations": decls}]


def run_ollama(model: str, user_prompt: str, mcp: Optional[MCPStdioClient], max_rounds: int = 8) -> dict:
    base_url = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434").rstrip("/")
    sys_prompt = SYSTEM_PROMPT_MCP if mcp else SYSTEM_PROMPT_BASELINE
    messages: List[dict] = [
        {"role": "system", "content": sys_prompt},
        {"role": "user", "content": user_prompt},
    ]
    tools_spec = mcp_tools_to_openai(mcp.tools) if mcp else None

    prompt_tokens = 0
    completion_tokens = 0
    tool_calls_log = []
    t0 = time.time()
    final_content = ""

    for _ in range(max_rounds if mcp else 1):
        payload: dict = {
            "model": model,
            "messages": messages,
            "stream": False,
            "options": {"temperature": 0.0, "num_ctx": 6144, "num_predict": 512},
        }
        if tools_spec:
            payload["tools"] = tools_spec
        else:
            payload["format"] = "json"

        resp = http_json(f"{base_url}/api/chat", payload, timeout=240)
        prompt_tokens += int(resp.get("prompt_eval_count", 0))
        completion_tokens += int(resp.get("eval_count", 0))
        msg = resp.get("message") or {}
        messages.append(msg)

        tcalls = msg.get("tool_calls") or []
        if not tcalls or not mcp:
            final_content = msg.get("content", "")
            break

        for tc in tcalls:
            fn = tc.get("function") or {}
            fname = fn.get("name", "")
            fargs = fn.get("arguments") or {}
            if isinstance(fargs, str):
                try:
                    fargs = json.loads(fargs)
                except json.JSONDecodeError:
                    fargs = {}
            out_txt = mcp.call_tool(fname, fargs)
            tool_calls_log.append({"tool": fname, "args": fargs, "output_len": len(out_txt)})
            messages.append({"role": "tool", "content": out_txt})

    # Si agotó rondas o devolvió prosa en lugar de JSON, forzar síntesis JSON sin tools
    if mcp and (not final_content.strip() or extract_json_object(final_content).get("verdict") == "parse_error"):
        messages.append({
            "role": "user",
            "content": "Con los datos reales ya obtenidos de tshark/ja4db, devuelve ahora ÚNICAMENTE el objeto JSON final solicitado (sin texto adicional).",
        })
        resp = http_json(f"{base_url}/api/chat", {
            "model": model, "messages": messages, "stream": False, "format": "json",
            "options": {"temperature": 0.0, "num_ctx": 6144, "num_predict": 768},
        }, timeout=240)
        prompt_tokens += int(resp.get("prompt_eval_count", 0))
        completion_tokens += int(resp.get("eval_count", 0))
        final_content = (resp.get("message") or {}).get("content", "")

    elapsed = time.time() - t0
    return {
        "provider": "ollama",
        "model": model,
        "parsed": extract_json_object(final_content),
        "raw_response": final_content,
        "tool_calls": tool_calls_log,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "elapsed_s": round(elapsed, 2),
    }


def run_openai(model: str, user_prompt: str, mcp: Optional[MCPStdioClient], max_rounds: int = 8) -> dict:
    api_key = os.environ.get("OPENAI_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("Falta OPENAI_API_KEY en el entorno.")
    base_url = os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1").rstrip("/")
    sys_prompt = SYSTEM_PROMPT_MCP if mcp else SYSTEM_PROMPT_BASELINE
    messages: List[dict] = [
        {"role": "system", "content": sys_prompt},
        {"role": "user", "content": user_prompt},
    ]
    tools_spec = mcp_tools_to_openai(mcp.tools) if mcp else None

    prompt_tokens = 0
    completion_tokens = 0
    tool_calls_log = []
    t0 = time.time()
    final_content = ""

    for _ in range(max_rounds if mcp else 1):
        payload: dict = {"model": model, "messages": messages, "temperature": 0.0}
        if tools_spec:
            payload["tools"] = tools_spec
        resp = http_json(f"{base_url}/chat/completions", payload, headers={"Authorization": f"Bearer {api_key}"})
        usage = resp.get("usage") or {}
        prompt_tokens += int(usage.get("prompt_tokens", 0))
        completion_tokens += int(usage.get("completion_tokens", 0))
        msg = resp["choices"][0]["message"]
        messages.append(msg)

        tcalls = msg.get("tool_calls") or []
        if not tcalls or not mcp:
            final_content = msg.get("content") or ""
            break
        for tc in tcalls:
            fn = tc.get("function") or {}
            fname = fn.get("name", "")
            fargs = json.loads(fn.get("arguments") or "{}")
            out_txt = mcp.call_tool(fname, fargs)
            tool_calls_log.append({"tool": fname, "args": fargs, "output_len": len(out_txt)})
            messages.append({"role": "tool", "tool_call_id": tc["id"], "content": out_txt})

    elapsed = time.time() - t0
    return {
        "provider": "openai",
        "model": model,
        "parsed": extract_json_object(final_content),
        "raw_response": final_content,
        "tool_calls": tool_calls_log,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "elapsed_s": round(elapsed, 2),
    }


def run_gemini(model: str, user_prompt: str, mcp: Optional[MCPStdioClient], max_rounds: int = 8) -> dict:
    api_key = (os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY") or "").strip()
    if not api_key:
        raise RuntimeError("Falta GEMINI_API_KEY en el entorno.")
    sys_prompt = SYSTEM_PROMPT_MCP if mcp else SYSTEM_PROMPT_BASELINE
    contents: List[dict] = [{"role": "user", "parts": [{"text": user_prompt}]}]
    tools_spec = mcp_tools_to_gemini(mcp.tools) if mcp else None

    prompt_tokens = 0
    completion_tokens = 0
    tool_calls_log = []
    t0 = time.time()
    final_content = ""

    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    hdrs = {"x-goog-api-key": api_key}
    for _ in range(max_rounds if mcp else 1):
        payload: dict = {
            "systemInstruction": {"parts": [{"text": sys_prompt}]},
            "contents": contents,
            "generationConfig": {"temperature": 0.0},
        }
        if tools_spec:
            payload["tools"] = tools_spec
        resp = http_json(url, payload, headers=hdrs)
        usage = resp.get("usageMetadata") or {}
        prompt_tokens += int(usage.get("promptTokenCount", 0))
        completion_tokens += int(usage.get("candidatesTokenCount", 0))

        cand_content = resp["candidates"][0]["content"]
        contents.append(cand_content)
        parts = cand_content.get("parts") or []
        fcalls = [p["functionCall"] for p in parts if "functionCall" in p]
        if not fcalls or not mcp:
            final_content = "\n".join(p.get("text", "") for p in parts if "text" in p)
            break

        resp_parts = []
        for fc in fcalls:
            fname = fc["name"]
            fargs = fc.get("args") or {}
            out_txt = mcp.call_tool(fname, fargs)
            tool_calls_log.append({"tool": fname, "args": fargs, "output_len": len(out_txt)})
            resp_parts.append({
                "functionResponse": {
                    "name": fname,
                    "response": {"result": json.loads(out_txt)},
                }
            })
        contents.append({"role": "user", "parts": resp_parts})

    elapsed = time.time() - t0
    return {
        "provider": "gemini",
        "model": model,
        "parsed": extract_json_object(final_content),
        "raw_response": final_content,
        "tool_calls": tool_calls_log,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "elapsed_s": round(elapsed, 2),
    }


def analyze_case(provider: str, model: str, prompt: str, use_mcp: bool = True) -> dict:
    mcp = MCPStdioClient(MCP_SERVER) if use_mcp else None
    try:
        if provider == "ollama":
            return run_ollama(model, prompt, mcp)
        if provider == "openai":
            return run_openai(model, prompt, mcp)
        if provider == "gemini":
            return run_gemini(model, prompt, mcp)
        raise ValueError(f"Proveedor desconocido: {provider}")
    finally:
        if mcp:
            mcp.close()


if __name__ == "__main__":
    import argparse

    p = argparse.ArgumentParser(description="Agente analista MCP tshark + LLM")
    p.add_argument("--provider", choices=["ollama", "openai", "gemini"], default="ollama")
    p.add_argument("--model", default="qwen2.5:3b")
    p.add_argument("--pcap", default="malware/lumma.pcap")
    p.add_argument("--no-mcp", action="store_true")
    args = p.parse_args()

    q = f"Analiza el archivo PCAP '{args.pcap}' del escenario Ibertex y determina si contiene tráfico malicioso, tráfico legítimo o ruido de fondo."
    out = analyze_case(args.provider, args.model, q, use_mcp=not args.no_mcp)
    print(json.dumps(out, indent=2, ensure_ascii=False))
