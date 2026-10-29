// Run one n8n Code node ("Run Once for All Items" mode) from a workflow file outside n8n.
// usage: node run_code_node.js <workflow.json> "<node name>" <input.json: array of item.json> <output.json>
const fs = require('fs');
const [wfPath, nodeName, inPath, outPath] = process.argv.slice(2);
const wf = JSON.parse(fs.readFileSync(wfPath, 'utf8'));
const code = wf.nodes.find(n => n.name === nodeName).parameters.jsCode;
const items = JSON.parse(fs.readFileSync(inPath, 'utf8')).map(json => ({ json }));
const $input = { first: () => items[0], all: () => items };
const out = new Function('$input', code)($input);
fs.writeFileSync(outPath, JSON.stringify(out.map(o => o.json), null, 1));
console.log(`${nodeName}: ${items.length} in -> ${out.length} out`);
