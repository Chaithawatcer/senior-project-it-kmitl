"""Send the prompts saved by an earlier compare_flows.py run to another model, so two models are compared on
byte-identical prompts (no MISP or retrieval needed). Resumable: prompts that already have an output are skipped.

usage:
  OPENAI_API_KEY=... OPENAI_MODEL=gpt-6-luna OPENAI_REASONING_EFFORT=medium \
    python tools/flow-compare/run_saved_prompts.py <src_run> <out_run>
"""
import glob, json, os, sys, time, urllib.error, urllib.request
sys.stdout.reconfigure(encoding="utf-8")

SRC, OUT = (os.path.abspath(a) for a in sys.argv[1:3])
os.makedirs(OUT, exist_ok=True)
MODEL = os.environ.get("OPENAI_MODEL", "gpt-6-luna")
REASONING_EFFORT = os.environ.get("OPENAI_REASONING_EFFORT", "medium")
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
    payload = {"model": MODEL, "messages": [{"role": "user", "content": prompt}],
               "max_completion_tokens": 16000, "reasoning_effort": REASONING_EFFORT}
    res = post("https://api.openai.com/v1/chat/completions", payload, {"Authorization": f"Bearer {KEY}"}, max_wait=60)
    return (res["choices"][0]["message"]["content"] or "", res.get("usage", {}), res["choices"][0].get("finish_reason"))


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
    text, u, finish = openai_chat(prompt)
    open(os.path.join(OUT, f"{name}.prompt.txt"), "w", encoding="utf-8").write(prompt)
    open(os.path.join(OUT, f"{name}.output.md"), "w", encoding="utf-8").write(text)
    usage[name] = {**u, "seconds": round(time.time() - t0, 1), "finish_reason": finish}
    print(name, usage[name]["seconds"], "s", u.get("completion_tokens"), "out tokens", finish,
          "| empty" if not text.strip() else "", flush=True)
    json.dump({"llm": "openai", "model": MODEL, "reasoning_effort": REASONING_EFFORT, "source": SRC,
               "calls": usage}, open(USAGE, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
