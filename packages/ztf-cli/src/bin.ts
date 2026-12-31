#!/usr/bin/env node
import { run } from "./index.js";

run(process.argv.slice(2), {
  out: (s) => process.stdout.write(s + "\n"),
  err: (s) => process.stderr.write(s + "\n"),
  cwd: process.cwd(),
  env: process.env
}).then((code) => { process.exitCode = code; });
