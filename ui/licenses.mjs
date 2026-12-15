import { appendFile, readFile } from "node:fs/promises";

const font = await readFile(
  "node_modules/@fontsource-variable/inter/LICENSE",
  "utf8",
);
const launcher = await readFile("../LICENSE", "utf8");
await appendFile(
  "dist/assets/licenses.txt",
  "\n## Inter\n\n" + font + "\n## Neosco Launcher\n\n" + launcher,
);
