import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";

const [base, head, configFile, baseReport, headReport, out, scratch] = process.argv.slice(2);
const dist = process.env.RENOVATE_DIST ?? path.join(import.meta.dirname, "node_modules/renovate/dist");
const load = (p) => import(path.join(dist, p));
const JSON5 = createRequire(path.join(dist, "renovate.js"))("json5");

const TRUSTED = new Set(["cargo", "gomod", "helmv3", "npm"]);
const TOOLCHAINS = new Set(["golang", "toolchain"]);
const BRANCH = "dep-review-base";

const [
  { GlobalConfig },
  { getConfig },
  { migrateConfig },
  { resolveConfigPresets },
  { mergeChildConfig },
  git,
  { flattenUpdates },
  { generateBranchConfig },
  { getUpdatedPackageFiles },
  versioning,
  { classifyRelease },
  { get },
  hostRules,
  { init: initLogger },
] = await Promise.all([
  "config/global.js",
  "config/defaults.js",
  "config/migration.js",
  "config/presets/index.js",
  "config/utils.js",
  "util/git/index.js",
  "workers/repository/updates/flatten.js",
  "workers/repository/updates/generate.js",
  "workers/repository/update/branch/get-updated.js",
  "modules/versioning/index.js",
  "workers/repository/process/lookup/update-type.js",
  "modules/manager/index.js",
  "util/host-rules.js",
  "logger/index.js",
].map(load));

const report = (file) => JSON.parse(readFileSync(file, "utf8")).repositories.local.packageFiles ?? {};
const key = (d) => JSON.stringify([d.depName, d.packageName, d.datasource, d.depType, d.registryUrls]);
const read = (root, file) => {
  const p = path.join(root, file);
  return existsSync(p) ? readFileSync(p, "utf8") : null;
};

function updateType(dep, from, to, config) {
  if (from === to) return "digest";
  try {
    const api = versioning.get(dep.versioning ?? config.versioning ?? versioning.defaultVersioning.id);
    if (api.isVersion(from) && api.isVersion(to)) return classifyRelease(api, from, to);
  } catch {}
  return "patch";
}

function plan(before, after, config) {
  const files = {}, skipped = {}, managers = new Set(), forced = [];
  for (const [manager, entries] of Object.entries(before)) {
    if (!get(manager, "updateArtifacts")) continue;
    const heads = new Map((after[manager] ?? []).map((e) => [e.packageFile, e]));
    for (const entry of entries) {
      const next = heads.get(entry.packageFile);
      if (!next) continue;
      const pool = new Map();
      for (const n of next.deps ?? []) pool.set(key(n), [...(pool.get(key(n)) ?? []), n]);
      const pairs = (entry.deps ?? []).map((d) => [d, pool.get(key(d))?.shift()]);
      const moved = ([d, n]) => n && (d.currentValue !== n.currentValue || d.currentDigest !== n.currentDigest || d.lockedVersion !== n.lockedVersion);
      const direct = pairs.some((p) => moved(p) && p[0].depType !== "indirect");
      const updated = pairs.map(([d, n]) => {
        if (!n || (direct && d.depType === "indirect") || (d.currentValue === n.currentValue && d.currentDigest === n.currentDigest && d.lockedVersion === n.lockedVersion)) {
          return { ...d, updates: [] };
        }
        const lockOnly = d.currentValue === n.currentValue && d.currentDigest === n.currentDigest;
        const from = (lockOnly ? d.lockedVersion : d.currentVersion) ?? d.currentValue;
        const to = (lockOnly ? n.lockedVersion : n.currentVersion) ?? n.currentValue;
        const update = { newValue: n.currentValue, newDigest: n.currentDigest, newVersion: to, updateType: updateType(d, from, to, config) };
        if (lockOnly) update.isLockfileUpdate = true;
        return { ...d, updates: [update] };
      });
      if (!updated.some((d) => d.updates.length)) continue;
      if (!TRUSTED.has(manager)) {
        skipped[entry.packageFile] = `${manager} can run the updated dependency's own code`;
        continue;
      }
      if (manager === "gomod" && updated.some((d) => d.updates.length && TOOLCHAINS.has(d.depType))) {
        skipped[entry.packageFile] = "it updates the Go toolchain that would run the update";
        continue;
      }
      (files[manager] ??= []).push({ ...entry, deps: updated });
      forced.push({ matchFileNames: [entry.packageFile], matchDepNames: updated.filter((d) => d.updates.length).map((d) => d.depName), enabled: true });
      managers.add(manager);
    }
  }
  return { files, skipped, managers, forced };
}

await initLogger();
const result = { files: {}, skipped: {}, errors: [], tools: [] };
try {
  const localDir = path.join(scratch, "repo");
  mkdirSync(localDir, { recursive: true });
  GlobalConfig.set({
    localDir,
    cacheDir: path.join(scratch, "cache"),
    containerbaseDir: path.join(scratch, "containerbase"),
    binarySource: process.env.RENOVATE_BINARY_SOURCE ?? "global",
    platform: "github",
    allowScripts: false,
    allowedUnsafeExecutions: [],
  });
  if (process.env.GITHUB_COM_TOKEN) {
    hostRules.add({ hostType: "github", matchHost: "github.com", token: process.env.GITHUB_COM_TOKEN });
    delete process.env.GITHUB_COM_TOKEN;
  }
  const raw = configFile ? JSON5.parse(readFileSync(configFile, "utf8")) : {};
  const resolved = await resolveConfigPresets(migrateConfig(raw).migratedConfig);
  const merged = mergeChildConfig(getConfig(), { ...resolved, ignoreScripts: true, baseBranch: BRANCH });
  const config = Object.fromEntries(Object.entries(merged).filter(([, v]) => v !== null));
  const { files, skipped, managers, forced } = plan(report(baseReport), report(headReport), config);
  config.packageRules = [...(config.packageRules ?? []), ...forced];
  result.skipped = skipped;
  if (managers.size) {
    execFileSync("git", ["-C", base, "branch", "-f", BRANCH, "HEAD"]);
    await git.initRepo({ url: `file://${path.resolve(base)}`, defaultBranch: BRANCH, currentBranch: BRANCH, fullClone: true });
    await git.syncGit();
    const upgrades = await flattenUpdates(config, files);

    const branch = generateBranchConfig(upgrades.filter((u) => u.manager && managers.has(u.manager)));
    const res = await getUpdatedPackageFiles({ ...config, ...branch, baseBranch: BRANCH, reuseExistingBranch: false, packageFiles: files });
    for (const f of [...(res.updatedPackageFiles ?? []), ...(res.updatedArtifacts ?? [])]) {
      const want = read(head, f.path);
      const got = f.type === "deletion" ? null : String(f.contents);
      result.files[f.path] = got === want ? "match" : "differs";
    }
    for (const e of res.artifactErrors ?? []) result.errors.push({ file: e.fileName ?? e.lockFile, error: String(e.stderr ?? "").slice(-500) });
  }
} catch (err) {
  result.errors.push({ file: null, error: String(err?.stack ?? err).slice(0, 1000) });
}
writeFileSync(out, JSON.stringify(result));
