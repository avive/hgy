// LETS `node --test` LOAD THE SHELL'S `.tsx` FILES (design doc 22 §13): Node
// runs `.ts` as it is but not JSX, and doesn't know the `@/` alias the build
// gives the design system. A test imports this file first, then imports any
// `.tsx` module dynamically:
//
//   import "../tools/test-hooks.ts";
//   const { App } = await import("./app.tsx");
//
// `.tsx` files are compiled by TypeScript's `transpileModule`, JSX only, and
// `@/x` resolves to `open/design-system/x`, as `vite.config.ts` resolves it.

import { registerHooks } from "node:module";
import ts from "typescript";

const DESIGN_SYSTEM = new URL("../../design-system/", import.meta.url);

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier.startsWith("@/")) return nextResolve(new URL(specifier.slice(2), DESIGN_SYSTEM).href, context);
    return nextResolve(specifier, context);
  },
  load(url, context, nextLoad) {
    if (!url.endsWith(".tsx")) return nextLoad(url, context);
    const loaded = nextLoad(url, { ...context, format: "module" });
    const source = typeof loaded.source === "string" ? loaded.source : new TextDecoder().decode(loaded.source as Uint8Array);
    const { outputText } = ts.transpileModule(source, {
      fileName: new URL(url).pathname,
      compilerOptions: {
        jsx: ts.JsxEmit.ReactJSX,
        module: ts.ModuleKind.ESNext,
        target: ts.ScriptTarget.ES2022,
        verbatimModuleSyntax: true,
        allowImportingTsExtensions: true,
      },
    });
    return { format: "module", source: outputText, shortCircuit: true };
  },
});
