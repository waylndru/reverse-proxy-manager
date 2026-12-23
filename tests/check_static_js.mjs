import fs from "node:fs";
import vm from "node:vm";

const html = fs.readFileSync("static/index.html", "utf8");
const sources = [...html.matchAll(/<script src="\/(static\/js\/[\w-]+\.js)"><\/script>/g)].map(m => m[1]);
const files = fs.readdirSync("static/js").map(name => `static/js/${name}`);
if (!sources.length || /<script>/.test(html)) {
  throw new Error("static/index.html must load scripts from static/js only");
}
for (const file of files) {
  if (!sources.includes(file)) throw new Error(`${file} is not loaded by index.html`);
}
// The files are classic scripts sharing one scope: compile them together so a
// duplicate top-level declaration is reported too.
new vm.Script(sources.map(file => fs.readFileSync(file, "utf8")).join("\n"), { filename: "static/js" });
console.log(`Static JavaScript syntax is valid (${sources.length} files)`);
