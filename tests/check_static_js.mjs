// Syntax, imports, translations and the no-inline-code rule of the browser part.
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const root = "static/js";
const files = fs.readdirSync(root, { recursive: true }).filter(name => name.endsWith(".js")).map(name => path.join(root, name));
const problems = [];
const sources = new Map(files.map(file => [file, fs.readFileSync(file, "utf8")]));

const html = fs.readFileSync("static/index.html", "utf8");
if (/<script>|\son\w+=/.test(html)) problems.push("static/index.html contains inline code, which the CSP blocks");

// Without the list the browser discovers the modules one after another.
const listed = [...html.matchAll(/rel="modulepreload" href="\/([^"]+)"/g)].map(match => match[1]).sort();
const modules = ["static/vendor/preact-htm.js", ...files.filter(file => !/js\/(app|theme)\.js$/.test(file))].sort();
if (listed.join() !== modules.join()) problems.push(`modulepreload in static/index.html must list: ${modules.join(", ")}`);

for (const [file, source] of sources) {
  try {
    execFileSync(process.execPath, ["--input-type=module", "--check"], { input: source, stdio: "pipe" });
  } catch (error) {
    problems.push(`${file}: ${error.stderr}`);
  }
  for (const [, names, target] of source.matchAll(/(?:import|export) (?:(?:\w+, )?\{([^}]*)\}|\w+) from '([^']+)'/g)) {
    const imported = target.startsWith("/") ? target.slice(1) : path.join(path.dirname(file), target);
    if (!fs.existsSync(imported)) problems.push(`${file} imports missing ${imported}`);
    else if (names && sources.has(imported)) {
      for (const name of names.split(",").map(item => item.trim()).filter(Boolean)) {
        const text = sources.get(imported);
        const listed = [...text.matchAll(/export \{([^}]*)\}/g)].some(match => match[1].split(",").some(item => item.trim() === name));
        if (!listed && !new RegExp(`export (?:async )?(?:const|function|let) ${name}\\b`).test(text)) problems.push(`${file}: ${imported} does not export ${name}`);
      }
    }
  }
}

// A click on the text of a label presses the first button inside it.
for (const [file, source] of sources) {
  for (const [, attributes, inner] of source.matchAll(/<\$\{Field\}((?:[^>]|=>)*)>((?:(?!<\/\/>)[\s\S]){0,400})/g)) {
    if (!/\bgroup\b/.test(attributes) && /^\s*(?:<span[^>]*>.*?)?<\$\{(Segmented|Copy|Button|Action)\}/.test(inner)) problems.push(`${file}: Field around buttons needs "group": ${inner.slice(0, 60)}`);
  }
}

const ru = (await import(path.resolve(root, "ru.js"))).default;
const holes = text => [...new Set([...text.matchAll(/\{(\w+)\}/g)].map(match => match[1]))].sort().join();
for (const [file, source] of sources) {
  for (const [, text] of source.matchAll(/\btn?\('((?:[^'\\]|\\.)*)'/g)) {
    if (!(text in ru)) problems.push(`${file}: no Russian text for "${text}"`);
  }
}
for (const [english, russian] of Object.entries(ru)) {
  if (holes(english) !== holes(russian)) problems.push(`placeholders differ in "${english}"`);
  if (english.includes("|") && russian.split("|").length !== 3) problems.push(`three plural forms needed for "${english}"`);
}
if (problems.length) {
  console.error(problems.join("\n"));
  process.exit(1);
}
console.log(`Browser code is consistent (${files.length} files, ${Object.keys(ru).length} translations)`);
