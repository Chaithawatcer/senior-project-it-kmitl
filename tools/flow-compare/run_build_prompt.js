// Run one n8n Code node in "Run Once for Each Item" mode (e.g. Build Prompt) outside n8n.
// usage: node run_build_prompt.js <workflow.json> "<node name>" <ctx.json> <output.json>
// ctx.json = {"json": <$json of the item>, "refs": {"<node name>": <that node's item.json>, ...}}
// $('<node>').first().json and $('<node>').item.json both resolve to refs[<node>].
// ctx.runs = {"<node>": [[item.json, ...], ...]} (optional) — earlier runs of a node inside a loop, read with
// $('<node>').all(0, runIndex); ctx.runIndex = $runIndex of this node (default 0).
const fs = require('fs');
const [wfPath, nodeName, ctxPath, outPath] = process.argv.slice(2);
const wf = JSON.parse(fs.readFileSync(wfPath, 'utf8'));
const code = wf.nodes.find(n => n.name === nodeName).parameters.jsCode;
const ctx = JSON.parse(fs.readFileSync(ctxPath, 'utf8'));
const runs = ctx.runs ?? {};
const $ = (name) => {
  const all = (branch, run) => {
    if (run !== undefined && name in runs) return (runs[name][run] ?? []).map(json => ({ json }));
    if (!(name in ctx.refs)) throw new Error(`node ${name} not provided in refs`);
    return [{ json: ctx.refs[name] }];
  };
  if (!(name in ctx.refs)) return { all, first: () => { throw new Error(`node ${name} not provided in refs`); } };
  const item = { json: ctx.refs[name] };
  return { first: () => item, item, all };
};
const out = new Function('$', '$json', '$runIndex', code)($, ctx.json, ctx.runIndex ?? 0);
fs.writeFileSync(outPath, JSON.stringify(out.json, null, 1));
