// ISOLATED TEMPDIR GENERATOR SAFETY & COMMAND-GUARD SELF-CHECKS
// (docs/design/23-hg-plugin.md). Split out from plugins-verify.ts so every tool file
// stays comfortably under 1,000 lines.

import { createHash } from "node:crypto";
import {
  existsSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  lstatIfExists,
  type PackageIdentityFields,
  preflightPackageConfigs,
  validateGeneratedRelPath,
  writeBundleSafely,
} from "./plugins-fs.ts";

/** Detects any generated `hgy signup` invocation (including `--resend` and shell commands
 *  wrapped across lines with trailing `\`) that carries `--json`, which prints
 *  `signup_token` to stdout/tool transcripts (Design Doc 23:144). Keeps `--json` allowed
 *  on `hgy init`, `hgy verify`, `hgy whoami`, and `hgy bundle`. */
export function findSignupWithJsonCommand(markdown: string): string | null {
  const unwrapped = markdown.replace(/\\\r?\n[ \t]*/g, " ");
  for (const rawLine of unwrapped.split(/\r?\n/)) {
    // Split chained shell commands and inline backtick code spans into individual invocations.
    const segments = rawLine.split(/(?:&&|\|\||[;|()`])/);
    for (const seg of segments) {
      if (!/\bhgy\b/.test(seg)) continue;
      if (/\bhgy\b[^#\n]*?\bsignup\b/.test(seg) && /(?:^|\s)--json(?:\s|$|=)/.test(seg)) {
        return seg.trim();
      }
    }
  }
  return null;
}

function expectThrows(label: string, fn: () => void, fail: (msg: string) => void): void {
  try {
    fn();
  } catch {
    return;
  }
  fail(`plugins safety self-check failed: expected "${label}" to be refused`);
}

export function verifyGeneratorSafetySelfChecks(fail: (msg: string) => void): void {
  // 0. Guard self-test: wrapped `hgy signup ... --json` (incl. --resend) must be caught;
  //    plain `hgy signup` + `hgy verify --json` + `hgy whoami --json` must pass.
  const wrappedBad1 = 'hgy signup --email a@b.example --username u \\\n  --root-backup-file "$HG_BASE/root-backup.hex" --json\n';
  const wrappedBad2 = 'hgy signup --email a@b.example --username u \\\n  --root-backup-file "$HG_BASE/root-backup.hex" --resend --json\n';
  const goodCmds = [
    'hgy init --label claude-code --device-only --root-backup-file "$HG_BASE/root-backup.hex" --json',
    'hgy signup --email a@b.example --username u \\',
    '  --root-backup-file "$HG_BASE/root-backup.hex"',
    'hgy signup --email a@b.example --username u --root-backup-file "$HG_BASE/root-backup.hex" --resend',
    'hgy verify --code 12345678 --json',
    'hgy whoami --json',
  ].join("\n");
  if (!findSignupWithJsonCommand(wrappedBad1)) {
    fail("plugins safety self-check: wrapped hgy signup --json was not caught");
  }
  if (!findSignupWithJsonCommand(wrappedBad2)) {
    fail("plugins safety self-check: wrapped hgy signup --resend --json was not caught");
  }
  if (findSignupWithJsonCommand(goodCmds) !== null) {
    fail("plugins safety self-check: false positive on plain hgy signup + verify/whoami --json");
  }

  const basePkg: PackageIdentityFields = {
    id: "grok",
    store: "grok",
    out_dir: "grok",
    slug: "hyperground",
    skill_name: "join-hg",
    page: "grok-bot.md",
  };

  // 1. Preflight rejects bad out_dir values (absolute, .., empty/dot/backslash, disallowed root)
  for (const badOutDir of [
    "/",
    "/grok",
    "/clawhub/hyperground",
    "..",
    "../open",
    "grok/..",
    "grok/../src",
    "clawhub//hyperground",
    "clawhub/./hyperground",
    "grok/",
    "grok\\sub",
    "src",
    "src/evil",
    "dist",
    "dist/evil",
    "SHA256SUMS",
    "rogue",
  ]) {
    expectThrows(
      `bad out_dir=${badOutDir}`,
      () => preflightPackageConfigs([{ ...basePkg, out_dir: badOutDir }]),
      fail,
    );
  }

  // 2. Preflight rejects bad page/id/slug/skill_name, duplicates, and overlapping out_dirs
  expectThrows("traversal page", () => preflightPackageConfigs([{ ...basePkg, page: "../index.md" }]), fail);
  expectThrows("absolute page", () => preflightPackageConfigs([{ ...basePkg, page: "/etc/passwd" }]), fail);
  expectThrows("bad id", () => preflightPackageConfigs([{ ...basePkg, id: "../evil" }]), fail);
  expectThrows("duplicate id", () => preflightPackageConfigs([basePkg, { ...basePkg }]), fail);
  expectThrows(
    "bad generated relPath src/",
    () => validateGeneratedRelPath("src/plugins.toml", "test"),
    fail,
  );
  expectThrows(
    "bad generated relPath top-level",
    () => validateGeneratedRelPath("SHA256SUMS", "test"),
    fail,
  );

  // 3. Isolated temp-dir write/cleanup, symlink, and hard-link attack checks (NEVER touches worktree)
  const sandbox = realpathSync(mkdtempSync(join(tmpdir(), "hg-plugins-safety-")));
  try {
    const pluginsDir = join(sandbox, "plugins");
    const outsideDir = join(sandbox, "outside");
    mkdirSync(join(pluginsDir, "src"), { recursive: true });
    mkdirSync(outsideDir, { recursive: true });
    const srcSentinel = join(pluginsDir, "src/sentinel.txt");
    const outsideSentinel = join(outsideDir, "keep.txt");
    writeFileSync(srcSentinel, "keep-src\n");
    writeFileSync(outsideSentinel, "keep-outside\n");

    const fileContent = Buffer.from("hello\n", "utf8");
    const fileSha = createHash("sha256").update(fileContent).digest("hex");
    const goodPlan = {
      packages: [basePkg],
      files: [{ relPath: "grok/README.md", content: fileContent }],
      sha256sums: `${fileSha}  grok/README.md\n`,
    };

    // 3a. Bad out_dir in writeBundleSafely refuses BEFORE touching src/ or writing anything
    expectThrows(
      "writeBundleSafely absolute out_dir",
      () =>
        writeBundleSafely(pluginsDir, {
          ...goodPlan,
          packages: [{ ...basePkg, out_dir: "/grok" }],
        }),
      fail,
    );
    expectThrows(
      "writeBundleSafely .. out_dir",
      () =>
        writeBundleSafely(pluginsDir, {
          ...goodPlan,
          packages: [{ ...basePkg, out_dir: "../outside" }],
        }),
      fail,
    );
    expectThrows(
      "writeBundleSafely duplicate relPath",
      () =>
        writeBundleSafely(pluginsDir, {
          ...goodPlan,
          files: [
            { relPath: "grok/README.md", content: fileContent },
            { relPath: "grok/README.md", content: fileContent },
          ],
        }),
      fail,
    );
    expectThrows(
      "writeBundleSafely bad --zip target",
      () =>
        writeBundleSafely(pluginsDir, goodPlan, {
          zips: [{ pkgId: "../outside", bytes: Buffer.from("x") }],
        }),
      fail,
    );

    // 3b. Symlink (live & dangling/broken) at SHA256SUMS refused BEFORE any write
    const sumsPath = join(pluginsDir, "SHA256SUMS");
    symlinkSync(outsideSentinel, sumsPath);
    expectThrows("symlink SHA256SUMS", () => writeBundleSafely(pluginsDir, goodPlan), fail);
    rmSync(sumsPath);
    symlinkSync(join(outsideDir, "dangling-target"), sumsPath);
    expectThrows("dangling symlink SHA256SUMS", () => writeBundleSafely(pluginsDir, goodPlan), fail);
    if (lstatIfExists(join(pluginsDir, "grok/README.md"))) {
      fail("plugins safety self-check: dangling SHA256SUMS allowed write before aborting");
    }
    rmSync(sumsPath);

    // 3b2. Hard link at SHA256SUMS and at target file refused BEFORE any write/truncation
    linkSync(outsideSentinel, sumsPath);
    expectThrows("hard link SHA256SUMS", () => writeBundleSafely(pluginsDir, goodPlan), fail);
    rmSync(sumsPath);
    mkdirSync(join(pluginsDir, "grok"));
    linkSync(outsideSentinel, join(pluginsDir, "grok/README.md"));
    expectThrows("hard link target file", () => writeBundleSafely(pluginsDir, goodPlan), fail);
    rmSync(join(pluginsDir, "grok"), { recursive: true, force: true });

    // 3b3. Failing preWriteVerify aborts BEFORE any disk write
    expectThrows(
      "preWriteVerify abort before write",
      () =>
        writeBundleSafely(pluginsDir, goodPlan, {
          preWriteVerify: () => {
            throw new Error("simulated verification failure");
          },
        }),
      fail,
    );
    if (lstatIfExists(join(pluginsDir, "grok/README.md"))) {
      fail("plugins safety self-check: preWriteVerify failure wrote files before aborting");
    }

    // 3c. Tampered SHA256SUMS targeting src/sentinel.txt or ../outside/keep.txt refused before any unlink
    writeFileSync(sumsPath, `${fileSha}  src/sentinel.txt\n`);
    expectThrows("tampered SHA256SUMS src/", () => writeBundleSafely(pluginsDir, goodPlan), fail);
    writeFileSync(sumsPath, `${fileSha}  ../outside/keep.txt\n`);
    expectThrows("tampered SHA256SUMS ..", () => writeBundleSafely(pluginsDir, goodPlan), fail);
    rmSync(sumsPath);

    // 3d. Symlink (live & dangling) at managed package root dir refused
    symlinkSync(outsideDir, join(pluginsDir, "grok"));
    expectThrows("symlink grok dir", () => writeBundleSafely(pluginsDir, goodPlan), fail);
    rmSync(join(pluginsDir, "grok"));
    symlinkSync(join(outsideDir, "dangling-dir"), join(pluginsDir, "grok"));
    expectThrows("dangling symlink grok dir", () => writeBundleSafely(pluginsDir, goodPlan), fail);
    rmSync(join(pluginsDir, "grok"));

    // 3e. Symlink at target file refused
    mkdirSync(join(pluginsDir, "grok"));
    symlinkSync(outsideSentinel, join(pluginsDir, "grok/README.md"));
    expectThrows("symlink target file", () => writeBundleSafely(pluginsDir, goodPlan), fail);
    rmSync(join(pluginsDir, "grok"), { recursive: true, force: true });

    // 3f. Symlink at dist/ and at dist/grok.zip refused
    symlinkSync(outsideDir, join(pluginsDir, "dist"));
    expectThrows(
      "symlink dist dir",
      () => writeBundleSafely(pluginsDir, goodPlan, { zips: [{ pkgId: "grok", bytes: Buffer.from("zip") }] }),
      fail,
    );
    rmSync(join(pluginsDir, "dist"));
    mkdirSync(join(pluginsDir, "dist"));
    symlinkSync(outsideSentinel, join(pluginsDir, "dist/grok.zip"));
    expectThrows(
      "symlink dist zip file",
      () => writeBundleSafely(pluginsDir, goodPlan, { zips: [{ pkgId: "grok", bytes: Buffer.from("zip") }] }),
      fail,
    );
    rmSync(join(pluginsDir, "dist"), { recursive: true, force: true });

    // 3g. Symlink as pluginsRoot itself refused
    const linkedRoot = join(sandbox, "linked-plugins");
    symlinkSync(pluginsDir, linkedRoot);
    expectThrows("symlink pluginsRoot", () => writeBundleSafely(linkedRoot, goodPlan), fail);
    rmSync(linkedRoot);

    // 3h. Positive write + selective stale-file cleanup (unlinks ONLY old known generated file;
    //     never touches src/sentinel.txt or unknown user file)
    const staleContent = Buffer.from("old\n", "utf8");
    const staleSha = createHash("sha256").update(staleContent).digest("hex");
    mkdirSync(join(pluginsDir, "grok/sub"), { recursive: true });
    writeFileSync(join(pluginsDir, "grok/sub/stale.txt"), staleContent);
    writeFileSync(join(pluginsDir, "grok/untracked.txt"), "keep-untracked\n");
    writeFileSync(sumsPath, `${staleSha}  grok/sub/stale.txt\n`);

    writeBundleSafely(pluginsDir, goodPlan);
    if (existsSync(join(pluginsDir, "grok/sub/stale.txt")) || existsSync(join(pluginsDir, "grok/sub"))) {
      fail("plugins safety self-check: stale known file and empty parent dir were not cleaned up");
    }
    if (readFileSync(join(pluginsDir, "grok/untracked.txt"), "utf8") !== "keep-untracked\n") {
      fail("plugins safety self-check: unknown file was unexpectedly modified or removed");
    }
    if (
      readFileSync(srcSentinel, "utf8") !== "keep-src\n" ||
      readFileSync(outsideSentinel, "utf8") !== "keep-outside\n"
    ) {
      fail("plugins safety self-check: sentinel file was unexpectedly modified");
    }
  } finally {
    rmSync(sandbox, { recursive: true, force: true });
  }
}
