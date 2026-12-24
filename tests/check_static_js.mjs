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

// What is imported and never used only makes the page heavier. Words inside texts and comments do not count.
for (const [file, source] of sources) {
  const code = source.replace(/^(?:import|export) .* from .*$/gm, '').replace(/(^|\s)\/\/ .*$/gm, '').replace(/'(?:[^'\\\n]|\\.)*'/g, "''");
  for (const [, first, names = ""] of source.matchAll(/^import (?:(\w+)(?:, )?)?(?:\{([^}]*)\})? from/gm)) {
    for (const name of [first, ...names.split(",")].map(item => item?.trim()).filter(Boolean)) {
      if (!new RegExp(`\\b${name}\\b`).test(code)) problems.push(`${file}: ${name} is imported and not used`);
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
const others = [...sources].filter(([file]) => !file.endsWith("ru.js")).map(([, source]) => source).join("\n");
for (const [english, russian] of Object.entries(ru)) {
  if (!others.includes(`'${english}'`)) problems.push(`the text "${english}" is translated and not used`);
  if (holes(english) !== holes(russian)) problems.push(`placeholders differ in "${english}"`);
  if (english.includes("|") && russian.split("|").length !== 3) problems.push(`three plural forms needed for "${english}"`);
}

// The page Assistants names every tool in words of its own.
const tools = [...fs.readFileSync("app/assistant.py", "utf8").matchAll(/^@tool\([\s\S]*?\ndef (\w+)/gm)].map(match => match[1]);
const words = sources.get(path.join(root, "pages/assistants.js")).match(/const TOOLS = \{([\s\S]*?)\n\};/)?.[1] || "";
const described = new Map([...words.matchAll(/(\w+): '([^']*)'/g)].map(match => match.slice(1)));
if (!tools.length) problems.push("no tools found in app/assistant.py");
for (const name of tools) if (!(described.get(name) in ru)) problems.push(`static/js/pages/assistants.js: TOOLS has no translated text for ${name}`);
for (const name of described.keys()) if (!tools.includes(name)) problems.push(`static/js/pages/assistants.js: TOOLS describes ${name}, which does not exist`);
if (problems.length) {
  console.error(problems.join("\n"));
  process.exit(1);
}
console.log(`Browser code is consistent (${files.length} files, ${Object.keys(ru).length} translations)`);
