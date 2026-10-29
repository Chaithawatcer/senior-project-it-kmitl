"""Generate the OpenAI (gpt-6-luna) versions of both n8n workflows from the Gemini ones.

The only difference is the LLM call: node `Gemini Generate` becomes `OpenAI Generate` (Chat Completions) and
`Extract Section` reads `choices[0].message.content`. Everything else (prompt, retrieval, assemble) is copied as-is,
so edit n8n-workflow.json / n8n-workflow-proactive.json and re-run this script instead of editing the outputs.

usage:  python gen_openai_workflows.py
output: n8n-workflow-openai.json, n8n-workflow-proactive-openai.json
After importing into n8n, replace OPENAI-API in node `OpenAI Generate` with the API key (same as Gemini-API).
"""
import json
from pathlib import Path

ROOT = Path(__file__).parent
MODEL = "gpt-6-luna"
REASONING_EFFORT = "medium"
# reasoning tokens count against this limit — 4096 (the Gemini setting) can leave the visible answer empty
MAX_COMPLETION_TOKENS = 16000


def convert(src: str, dst: str) -> None:
    wf = json.loads((ROOT / src).read_text(encoding="utf-8"))
    wf["name"] = f"{wf['name']} [{MODEL}]"
    for key in ("id", "versionId"):  # import as a new workflow, not over the Gemini one
        wf.pop(key, None)

    for node in wf["nodes"]:
        if node["name"] == "Gemini Generate":
            node["name"] = "OpenAI Generate"
            p = node["parameters"]
            p["url"] = "https://api.openai.com/v1/chat/completions"
            p["headerParameters"] = {"parameters": [{"name": "Authorization", "value": "Bearer OPENAI-API"}]}
            p["jsonBody"] = (
                "={{ JSON.stringify({ model: '" + MODEL + "', messages: [{ role: 'user', content: $json.prompt }], "
                f"max_completion_tokens: {MAX_COMPLETION_TOKENS}, reasoning_effort: '{REASONING_EFFORT}' }}) }}}}"
            )
            # reasoning model: a phase can take > 1 min (n8n default request timeout is 5 min)
            p.setdefault("options", {})["timeout"] = 600000
        elif node["name"] == "Extract Section":
            code = node["parameters"]["jsCode"]
            lines = code.split("\n")
            i = next((k for k, l in enumerate(lines) if l.startswith("const text = ") and "candidates" in l), None)
            assert i is not None, f"{src}: Extract Section no longer reads the Gemini response shape"
            # drop the Gemini-specific comment line above it too (thinking parts don't exist in Chat Completions)
            start = i - 1 if i > 0 and lines[i - 1].startswith("//") else i
            lines[start:i + 1] = ["const text = $json.choices?.[0]?.message?.content ?? '';"]
            node["parameters"]["jsCode"] = "\n".join(lines)

    conns = wf["connections"]
    conns["OpenAI Generate"] = conns.pop("Gemini Generate")
    for outputs in conns.values():
        for branch in outputs.get("main", []):
            for link in branch or []:
                if link["node"] == "Gemini Generate":
                    link["node"] = "OpenAI Generate"

    text = json.dumps(wf, ensure_ascii=False, indent=2)
    assert '"Gemini Generate"' not in text, f"{src}: reference to Gemini Generate left over"
    (ROOT / dst).write_text(text.replace("\n", "\r\n") + "\r\n", encoding="utf-8", newline="")
    print(f"✓ {src} -> {dst}")


if __name__ == "__main__":
    convert("n8n-workflow.json", "n8n-workflow-openai.json")
    convert("n8n-workflow-proactive.json", "n8n-workflow-proactive-openai.json")
