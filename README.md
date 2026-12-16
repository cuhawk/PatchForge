# PatchForge

PatchForge localizes configured TypeScript and JavaScript dataflows, emits SARIF 2.1.0, enforces CI severity gates, and proposes AST edits. It analyzes project source, MCP server tool/resource handlers, npm lifecycle scripts, and lockfiles statically.

## Development

```sh
npm install
npm run scan -- path/to/tsconfig.json path/to/package.json path/to/package-lock.json
npm run scan -- --fail-on high path/to/tsconfig.json path/to/package.json path/to/package-lock.json
npm run scan --silent -- --emit-diff --repair-config ./repair.json path/to/tsconfig.json
npx tsc --noEmit
npm test
npm run bench
```

## Library

Import the engine from `src/index.ts` in a TypeScript project. Pass project entry files and optional TypeScript compiler options to `analyze`. Use the compiler options from the target project's tsconfig to carry over custom paths and module settings. Pass the findings to `sarif` to serialize them with source and sink locations, severity levels, and stable structural fingerprints, or to `ablation` to compare static and repair-template ranking. Use `severityOf` and `shouldFail` to apply deterministic severity gates programmatically.

`auditInstallHooks` takes a path to a package manifest and inspects configured lifecycle scripts (`preinstall`, `install`, `postinstall`, `prepare`, etc.) and local JavaScript references without executing scripts. It detects downloaded code execution (`curl|sh`, `wget|bash`, command-substituted fetches, `fetch` -> `eval`, `PF101`), decoded Base64 execution (`PF102`), environment dumps (`PF103`), unresolved script references (`PF104`), and shell `eval` or hidden network fetches (`PF105`). `synthesize` takes the current file text, a finding, and explicit repair configuration. It returns source-span edits or an empty list when the finding falls outside its templates. Use `verify` to check a proposed edit through trusted callbacks and an in-memory TypeScript compilation. A passing baseline returns `REFUSED_NON_REPRODUCING_CASE` before the edit supplier runs. Verified edits can be passed to `applyEdits`.

Use `auditLockfile` or pass `package-lock.json` and `pnpm-lock.yaml` to the scanner. The audit checks SHA-512 digest format (`PF201`), immutable remote pins (`PF202`), internal registry hosts (`PF203`), transitive lifecycle metadata (`PF204`), insecure non-HTTPS dependency protocols such as `git+http://`, `git://`, and `http://` tarballs (`PF205`), and dangerous embedded lifecycle scripts (`PF206`) using only lockfile contents. Pass `--lock-policy` with a JSON file such as `{"internalScopes":{"@company":["packages.example.test"]},"reviewedLifecycle":["builder@1.2.3"]}`. Internal host checks apply to configured scopes. Lifecycle coverage depends on the package manager recording script or build metadata.

`--emit-diff` writes a unified patch to standard output for inspection or `git apply`. Its repair configuration uses the same fields as `synthesize`, for example `{"guardsModule":"./guards.js","baseDirectory":"/reports","allowedHosts":["1.1.1.1"]}`. The command leaves source files untouched and emits proposed edits for review. Pass `--fail-on <low|medium|high|critical>` to exit with status code `1` whenever any finding meets or exceeds the configured severity threshold while still emitting full SARIF 2.1.0 or unified diff output.

The TypeScript analyzer follows resolved helper returns through `await`, `Promise.all` tuple positions, and promise callbacks. It follows payloads between statically resolved Node `EventEmitter` instances and listeners on known event names. Server Actions can opt in through a module-level or inline `"use server"` directive: `PF007` reports missing runtime checks for required `string`, `number`, `boolean`, and `FormData` parameters, and `PF008` reports action input flowing into an outbound fetch.

MCP server tool and resource handlers registered via `server.tool`, `server.registerTool`, `server.resource`, `server.registerResource`, and `server.setRequestHandler(CallToolRequestSchema | ReadResourceRequestSchema, ...)` are traced directly from handler arguments:

- `PF009` (critical): command injection via `child_process.exec` / `execSync` in MCP tool callbacks; `--emit-diff` rewrites to `execFile` / `execFileSync` with an argument array, `--`, and `{ shell: false }`.
- `PF010` (high): path traversal in MCP file/resource handlers lacking `path.resolve` + root-prefix confinement; `--emit-diff` wraps the path argument in `safePath(baseDirectory, ...)`.
- `PF011` (high): unvalidated dynamic URL `fetch()` SSRF in MCP tool handlers; `--emit-diff` wraps the URL in `safeUrl(..., allowedHosts)`, preserves fetch options, and forces `redirect: "error"`.

Run `npm run bench -- --write-results` to record a fresh observation in `benchmarks/RESULTS.md`. The benchmark evaluates 88 inert corpus fixtures and runs two refusal checks (17 automated test cases across `test/*.test.ts`). Precision and recall match findings to fixture-level rule expectations. Runtime includes program creation and is normalized by the number of files in each inspected fixture.

## Observed benchmark results

| Metric | Observed |
| --- | ---: |
| Corpus fixtures | 88 |
| Precision | 100.00% |
| Recall | 100.00% |
| FPs on clean corpus | 0 |
| Invalid-baseline refusals | 2/2 |
| Median ms/file | 1.04 |

## Limitations

- The analyzer models a subset of TypeScript and JavaScript control flow and built-ins. Results can miss flows through loops, heap updates, custom guards, indirect callbacks, `eval`, `new Function`, monkey-patched globals, and minified bundles. Event delivery is modeled for known event names and analyzed registration and emission order. Dynamic events and delivery across independent entry points can be missed.
- The lifecycle auditor matches a subset of shell syntax and tracks selected values in referenced JavaScript. Script launchers and shell expansions can limit coverage.
- Repairs require explicit policy settings. The path guard requires an existing file and canonical base. Concurrent filesystem changes require protection at file-open time. URL repair accepts allowlisted public HTTPS IP literals on the default port, rejects reserved address ranges, and disables redirects. The subprocess template requires a configured executable and fixed arguments for `PF001`, or a static literal command prefix with one interpolated argument for `PF009`. Use an executable that accepts `--` followed by one data argument.
- The verifier runs trusted callbacks in the current process. It type-checks edited source in memory and compares benign observations using fast-check. Callers provide regression observations and samples.
