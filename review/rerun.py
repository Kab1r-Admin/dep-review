import filecmp
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

from updates import repo_config

IMAGE = "renovate/renovate:45.60.3@sha256:e25b16f5d55efcc8b6f7e03a23683026e1c2b5a3575bebb98d6e4d412724e344"
FILES = re.compile(r"(^|/)(Cargo\.(toml|lock)|go\.(mod|sum)|package(-lock)?\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|Chart\.(yaml|lock))$")


def changed(a, b):
    def walk(root):
        return {str(p.relative_to(root)) for p in Path(root).rglob("*") if p.is_file() and ".git" not in p.relative_to(root).parts}
    left, right = walk(a), walk(b)
    return sorted((left ^ right) | {p for p in left & right if not filecmp.cmp(Path(a, p), Path(b, p), shallow=False)})


def docker(work, base, head, config, out):
    tool = Path(__file__).parent / "renovate"
    if not (tool / "node_modules/renovate/package.json").exists():
        subprocess.run([str(tool / "install.sh"), str(work / "node")], check=True, capture_output=True, timeout=600)
    shutil.copytree(base, work / "base", symlinks=True)
    shutil.copytree(head, work / "head", symlinks=True)
    subprocess.run(["chmod", "-R", "a+rwX", str(work)], check=True)
    run = subprocess.run(
        ["docker", "run", "--rm", "-v", f"{work}:/work", "-v", f"{tool}:/rerun:ro",
         "-e", "GITHUB_COM_TOKEN", "-e", f"CONFIG=/work/{config.name}", IMAGE, "bash", "/rerun/rerun.sh"],
        env={**os.environ, "GITHUB_COM_TOKEN": os.environ.get("GITHUB_TOKEN", "")}, capture_output=True, text=True, timeout=1500,
    )
    if out.exists():
        return json.loads(out.read_text()) | {"ran": True}
    return {"files": {}, "skipped": {}, "errors": [{"file": None, "error": (run.stderr or run.stdout)[-1000:]}], "ran": True}


def main():
    work = Path(sys.argv[1])
    work.mkdir(parents=True, exist_ok=True)
    out = work / "rerun.json"
    base, head = os.environ["DEP_REVIEW_BASE"], os.environ["DEP_REVIEW_HEAD"]
    result = {"files": {}, "skipped": {}, "errors": [], "ran": False}
    files = [p for p in changed(base, head) if FILES.search(p)]
    config, name = repo_config(base, work)
    if files and config and name != "package.json":
        try:
            result = docker(work, base, head, config, out)
        except (subprocess.SubprocessError, OSError) as e:
            result["errors"].append({"file": None, "error": f"{type(e).__name__}: {e}"[-1000:]})
    out.write_text(json.dumps(result))
    print(json.dumps(result, indent=1)[:4000])


if __name__ == "__main__":
    main()
