#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { main } from "./cli.js";

const MAX_STDIN = 5 * 1_048_576;

process.exitCode = main(process.argv.slice(2), {
  out: (text) => void process.stdout.write(text),
  err: (text) => void process.stderr.write(text),
  cwd: () => process.cwd(),
  readStdin: () => {
    const text = readFileSync(0, "utf8");
    if (text.length > MAX_STDIN) throw new Error("stdin too large");
    return text;
  },
});
