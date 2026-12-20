#!/usr/bin/env node
import { runCli } from './cli.js';

runCli(process.argv.slice(2))
  .then((code) => {
    process.exitCode = code;
  })
  .catch((err) => {
    process.stderr.write(`[passarch] Fatal error: ${(err as Error).message}\n`);
    process.exitCode = 1;
  });
