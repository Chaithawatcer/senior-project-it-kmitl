"""Send the prompts saved by an earlier compare_flows.py run to another model, so two models are compared on
byte-identical prompts (no MISP or retrieval needed). Resumable: prompts that already have an output are skipped.

usage:
  OPENAI_API_KEY=... OPENAI_MODEL=gpt-6-luna OPENAI_REASONING_EFFORT=medium \
    python tools/flow-compare/run_saved_prompts.py <src_run> <out_run>
  LLM=gemini GEMINI_API_KEY=... GEMINI_MODEL=gemini-3.8-flash \
    python tools/flow-compare/run_saved_prompts.py <src_run> <out_run>
Gemini free tier answers 503 "high demand" for long stretches on new Flash models, so Gemini calls retry with
growing waits for up to GEMINI_MAX_WAIT seconds (default 1800) per prompt before giving up.
"""
import glob, json, os, sys, time, urllib.error, urllib.request
sys.stdout.reconfigure(encoding="utf-8")

SRC, OUT = (os.path.abspath(a) for a in sys.argv[1:3])
os.makedirs(OUT, exist_ok=True)
LLM = os.environ.get("LLM", "openai")
if LLM == "gemini":
    MODEL = os.environ.get("GEMINI_MODEL", "gemini-3.8-flash")
    KEY = os.environ["GEMINI_API_KEY"]
else:
    MODEL = os.environ.get("OPENAI_MODEL", "gpt-4o-mini")
    KEY = os.environ["OPENAI_API_KEY"]


def post(url, payload, headers, max_wait, timeout=600):
    """POST JSON, retrying 429/5xx/timeouts with growing waits until max_wait seconds have been spent waiting"""
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json", **headers})
    waited, delay = 0, 30
    while True:
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code < 500 and e.code != 429:
                sys.exit(f"HTTP {e.code}: {e.read().decode(errors='replace')[:500]}")
            why = f"HTTP {e.code}"
        except TimeoutError:
            why = "timeout"
        if waited >= max_wait:
            sys.exit(f"gave up after waiting {waited} s ({why})")
        print(f"  {why}, retry in {delay} s", flush=True)
        time.sleep(delay)
        waited += delay
        delay = min(delay * 2, 300)


def openai_chat(prompt):
    # same request shape as openai_chat() in compare_flows.py / node OpenAI Generate
    payload = {"model": MODEL, "messages": [{"role": "user", "content": prompt}]}
    if MODEL.startswith("gpt-4"):
        payload.update(temperature=0.2, max_completion_tokens=4096)
    else:
        payload["max_completion_tokens"] = 16000
        if os.environ.get("OPENAI_REASONING_EFFORT"):
            payload["reasoning_effort"] = os.environ["OPENAI_REASONING_EFFORT"]
    res = post("https://api.openai.com/v1/chat/completions", payload, {"Authorization": f"Bearer {KEY}"}, max_wait=60)
    return (res["choices"][0]["message"]["content"] or "", res.get("usage", {}), res["choices"][0].get("finish_reason"))


def gemini(prompt):
    # same request shape as gemini() in compare_flows.py / node Gemini Generate
    payload = {"contents": [{"parts": [{"text": prompt}]}], "generationConfig": {"temperature": 0.2, "maxOutputTokens": 16000}}
    res = post(f"https://generativelanguage.googleapis.com/v1beta/models/{MODEL}:generateContent", payload,
               {"x-goog-api-key": KEY}, max_wait=int(os.environ.get("GEMINI_MAX_WAIT", "1800")), timeout=300)
    cand = res["candidates"][0]
    text = "".join(p.get("text", "") for p in cand.get("content", {}).get("parts", []) if not p.get("thought"))
    u = res.get("usageMetadata", {})
    usage = {"prompt_tokens": u.get("promptTokenCount"), "completion_tokens": u.get("candidatesTokenCount"),
             "reasoning_tokens": u.get("thoughtsTokenCount"), "model_version": res.get("modelVersion")}
    return text, usage, cand.get("finishReason")


USAGE = os.path.join(OUT, "usage.json")
# resume: keep calls already done with the same model, skip their prompts
prev = json.load(open(USAGE, encoding="utf-8")) if os.path.exists(USAGE) else {}
usage = prev.get("calls", {}) if prev.get("model") == MODEL else {}
for path in sorted(glob.glob(os.path.join(SRC, "*.prompt.txt"))):
    name = os.path.basename(path)[: -len(".prompt.txt")]  # e.g. containment.reactive
    if os.environ.get("ONLY") and name not in os.environ["ONLY"].split(","):
        continue
    if name in usage and os.path.exists(os.path.join(OUT, f"{name}.output.md")):
        continue
    prompt = open(path, encoding="utf-8").read()
    t0 = time.time()
    text, u, finish = (gemini if LLM == "gemini" else openai_chat)(prompt)
    open(os.path.join(OUT, f"{name}.prompt.txt"), "w", encoding="utf-8").write(prompt)
    open(os.path.join(OUT, f"{name}.output.md"), "w", encoding="utf-8").write(text)
    usage[name] = {**u, "seconds": round(time.time() - t0, 1), "finish_reason": finish}
    print(name, usage[name]["seconds"], "s", u.get("completion_tokens"), "out tokens", finish,
          "| empty" if not text.strip() else "", flush=True)
    json.dump({"llm": LLM, "model": MODEL, "reasoning_effort": os.environ.get("OPENAI_REASONING_EFFORT"), "source": SRC,
               "calls": usage}, open(USAGE, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    if LLM == "gemini":
        time.sleep(5)  # same spacing as the proactive Gemini batching
