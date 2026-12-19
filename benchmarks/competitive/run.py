"""Offline competitive harness. Only scan Python source; never import fixtures."""
import argparse
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from urllib.parse import unquote, urlparse

import psutil
from corpus import materialize

HERE = Path(__file__).resolve().parent
PY = sys.executable
# Scope is rule intent, not vulnerability proof. Unmapped rules are never scored.
MAP = {
    "deadcode": {"DC101":"unused_import","DC106":"unused_local","DC102":"unreachable",
                 "DC201":"eval_call","DC202":"shell_true","DC203":"pickle_load",
                 "DC204":"weak_hash","DC209":"weak_hash","DC206":"tls_disabled",
                 "DC205":"bare_except","DC211":"stdin_eval_flow"},
    "ruff": {"F401":"unused_import","F841":"unused_local","S307":"eval_call",
             "S602":"shell_true","S301":"pickle_load","S324":"weak_hash",
             "S501":"tls_disabled","S323":"tls_disabled","E722":"bare_except"},
    "vulture": {"unused import":"unused_import","unused variable":"unused_local",
                "unreachable code":"unreachable"},
    "bandit": {"B307":"eval_call","B602":"shell_true","B301":"pickle_load",
               "B324":"weak_hash","B501":"tls_disabled","B323":"tls_disabled"},
    "pylint": {"W0611":"unused_import","W0612":"unused_local","W0101":"unreachable",
               "W0123":"eval_call","W0702":"bare_except"},
    "pyright": {"reportUnusedImport":"unused_import","reportUnusedVariable":"unused_local",
                "reportUnreachable":"unreachable"},
    "semgrep": {"eval-call":"eval_call","shell-true":"shell_true","pickle-load":"pickle_load",
                "weak-hash":"weak_hash","tls-disabled":"tls_disabled",
                "stdin-eval-flow":"stdin_eval_flow"},
    "codeql": {"py/unused-import":"unused_import","py/unreachable-statement":"unreachable",
               "py/code-injection":"stdin_eval_flow"},
}
MODULES = {"deadcode":"deadcode-suite","ruff":"ruff","vulture":"vulture","bandit":"bandit",
           "pylint":"pylint","pyright":"pyright","semgrep":"semgrep"}
VALID = {"deadcode":{0},"ruff":{0,1},"vulture":{0,3},"bandit":{0},
         "pylint":set(range(32)),"pyright":{0,1},"semgrep":{0,1},"codeql":{0}}
EXCLUDE = {".git",".venv","venv","node_modules","__pycache__","build","dist",".tox",".nox"}

def snapshot(source, dest):
    """Same bytes and manifest for every scanner; no project config/plugin execution."""
    digest = hashlib.sha256()
    count = lines = 0
    dest.mkdir()
    for path in sorted(source.rglob("*.py")):
        rel = path.relative_to(source)
        if any(part in EXCLUDE or part.startswith(".") for part in rel.parts):
            continue
        if path.is_symlink() or any(p.is_symlink() for p in path.parents if p != source):
            continue
        data = path.read_bytes()
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        digest.update(rel.as_posix().encode() + b"\0" + hashlib.sha256(data).digest())
        count += 1
        lines += len(data.splitlines())
    return {"files":count,"lines":lines,"manifest_sha256":digest.hexdigest()}

def module(*args):
    return [PY,"-m",*args]

def semgrep(*args):
    return [PY,"-c","from semgrep.console_scripts.pysemgrep import main; main()",*args]

def commands(root, work):
    # All paths are explicit; configuration cannot come from target projects.
    pyconfig = root / "pyrightconfig.json"
    pyconfig.write_text(json.dumps({"include":["**/*.py"],"typeCheckingMode":"off",
        **{key:"warning" for key in MAP["pyright"]}}), encoding="utf-8")
    rc = work / "pylint.ini"
    rc.write_text("[MAIN]\n", encoding="utf-8")
    return {
        "deadcode":module("deadcode_suite","audit",str(root),"--checks","code,security",
                          "--format","json","--fail-on","never","--cache-dir",str(work/"dc-cache")),
        "ruff":module("ruff","check","--isolated","--cache-dir",str(work/"ruff-cache"),
                       "--select",",".join(MAP["ruff"]),"--output-format","json",str(root)),
        "vulture":module("vulture",str(root),"--min-confidence","60"),
        "bandit":module("bandit","-q","-r",str(root),"-t",",".join(MAP["bandit"]),
                         "-f","json","--exit-zero"),
        "pylint":module("pylint","--rcfile",str(rc),"--disable=all",
                        "--enable="+",".join(MAP["pylint"]),"--output-format=json",
                        "--reports=n","--score=n","--jobs=1","--recursive=y",str(root)),
        "pyright":module("pyright","--outputjson","--project",str(pyconfig)),
        "semgrep":semgrep("scan","--config",str(HERE/"semgrep.json"),"--metrics","off",
                          "--disable-version-check","--no-git-ignore","--jobs","1","--json",str(root)),
    }

def execute(command, cwd, timeout):
    start = time.perf_counter()
    peak = 0
    # Temp streams avoid pipe deadlocks; raw findings are never published.
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        env = dict(os.environ, SEMGREP_SEND_METRICS="off", SEMGREP_ENABLE_VERSION_CHECK="0",
                   PYTHONUTF8="1", PYTHONHASHSEED="0", OMP_NUM_THREADS="1")
        proc = subprocess.Popen(command, cwd=cwd, env=env, stdout=out, stderr=err)
        parent = psutil.Process(proc.pid)
        while proc.poll() is None:
            try:
                children = [parent,*parent.children(recursive=True)]
                rss = 0
                for child in children:
                    try:
                        rss += child.memory_info().rss
                    except psutil.Error:
                        pass
                peak = max(peak,rss)
            except psutil.Error:
                pass
            if time.perf_counter()-start > timeout:
                for child in parent.children(recursive=True):
                    try: child.kill()
                    except psutil.Error: pass
                proc.kill()
                proc.wait()
                return {"status":"timeout"}, ""
            time.sleep(.005)
        out.seek(0)
        return {"status":"ok","exit":proc.returncode,
                "ms":round((time.perf_counter()-start)*1000,2),
                "peak_tree_rss_mib":round(peak/2**20,2)}, out.read().decode("utf-8","replace")

def parse(tool, data, root):
    if tool == "vulture":
        rows = []
        for line in data.splitlines():
            match = re.match(r"^(.+?):(\d+): (unused import|unused variable|unreachable code)\b", line)
            if match:
                rows.append((match[1],int(match[2]),match[3]))
        return rows, 0
    obj = json.loads(data)
    if tool == "deadcode":
        return [(x["path"],x["line"],x["rule"]) for x in obj["findings"]], len(obj.get("errors",[])) or int(not obj.get("complete",True))
    if tool == "ruff":
        return [(x["filename"],x["location"]["row"],x["code"]) for x in obj], 0
    if tool == "bandit":
        return [(x["filename"],x["line_number"],x["test_id"]) for x in obj["results"]],len(obj["errors"])
    if tool == "pylint":
        return [(x.get("abspath") or x["path"],x["line"],x["message-id"]) for x in obj],sum(x["type"]=="fatal" for x in obj)
    if tool == "pyright":
        return [(x["file"],x["range"]["start"]["line"]+1,x.get("rule","")) for x in obj["generalDiagnostics"]],0
    if tool == "semgrep":
        return [(x["path"],x["start"]["line"],x["check_id"].split(".")[-1]) for x in obj["results"]],len(obj["errors"])
    if tool == "codeql":
        rows = []
        for run in obj["runs"]:
            for result in run.get("results",[]):
                region = result["locations"][0]["physicalLocation"]
                rows.append((region["artifactLocation"]["uri"],region["region"]["startLine"],result["ruleId"]))
        return rows,0
    raise ValueError(tool)

def normalize(tool, rows, root):
    findings = set()
    for path, line, rule in rows:
        category = MAP[tool].get(rule)
        if not category:
            continue
        p = Path(unquote(urlparse(path).path) if path.startswith("file:") else unquote(path) if tool == "codeql" else path)
        if p.is_absolute():
            try: p = p.relative_to(root)
            except ValueError: continue
        # Some tools return paths relative to root's parent.
        if p.parts and p.parts[0] == root.name:
            p = Path(*p.parts[1:])
        findings.add((p.as_posix(),line,category))
    return findings

def metrics(tp, fp, fn, tn):
    precision = tp/(tp+fp) if tp+fp else None
    recall = tp/(tp+fn) if tp+fn else None
    f1 = 2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else None
    return dict(tp=tp,fp=fp,fn=fn,tn=tn,precision=precision,recall=recall,f1=f1)

def score(tool, found, truth):
    scoped = set(MAP[tool].values())
    rows = {}
    anchors = {(x["path"],x["line"],x["category"]) for x in truth}
    for category in sorted(scoped):
        labels = [x for x in truth if x["category"]==category]
        count = [0,0,0,0]
        for x in labels:
            hit = (x["path"],x["line"],category) in found
            count[(0 if hit else 2) if x["positive"] else (1 if hit else 3)] += 1
        rows[category] = metrics(*count)
    # Off-anchor results are explicitly unaudited, not silently counted as FP.
    return {"categories":rows,"off_anchor":len(found-anchors),
            "scored_sites":sum(len([x for x in truth if x["category"]==c]) for c in scoped)}

def run_tool(tool, cmd, root, work, repeat, timeout, truth):
    timings = []
    normalized = None
    for _ in range(repeat):
        try:
            result, output = execute(cmd,root,timeout)
            if result["status"]!="ok" or result["exit"] not in VALID[tool]:
                return {"status":result.get("status") if result["status"]!="ok" else "failed",
                        "exit":result.get("exit"),"completed_runs":len(timings)}
            if tool=="codeql":
                output = (work/"codeql.sarif").read_text(encoding="utf-8")
            rows, errors = parse(tool,output,root)
            if errors:
                return {"status":"incomplete","errors":errors,"completed_runs":len(timings)}
            current = normalize(tool,rows,root)
            if normalized is not None and current != normalized:
                return {"status":"unstable","completed_runs":len(timings)}
            normalized = current
            timings.append(result)
        except (OSError,ValueError,KeyError,IndexError) as exc:
            return {"status":"failed","error_type":type(exc).__name__,"completed_runs":len(timings)}
    info = {"status":"ok","scoped_findings":len(normalized),"raw_selected_diagnostics":len(rows),
            "first_ms":timings[0]["ms"],
            "repeat_median_ms":statistics.median([x["ms"] for x in timings[1:]]) if repeat>1 else None,
            "first_peak_rss_mib":timings[0]["peak_tree_rss_mib"],
            "repeat_peak_rss_mib":max([x["peak_tree_rss_mib"] for x in timings[1:]],default=None),
            "runs":timings}
    if truth is not None:
        info.update(score(tool,normalized,truth))
    return info

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project",action="append",default=[],metavar="LABEL=PATH")
    parser.add_argument("--repeat",type=int,default=3)
    parser.add_argument("--timeout",type=float,default=120)
    parser.add_argument("--tools",default=",".join(MAP))
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--skip-corpus",action="store_true")
    parser.add_argument("--codeql-suite",default="codeql/python-queries:codeql-suites/python-security-and-quality.qls",
                        help="local CodeQL pack/suite; install separately before running")
    args = parser.parse_args()
    selected = args.tools.split(",")
    if args.repeat<2 or set(selected)-MAP.keys():
        parser.error("repeat >=2 and known tool names required")
    versions = {}
    for tool in selected:
        try:
            versions[tool] = (__import__("deadcode_suite").__version__ if tool=="deadcode" else importlib.metadata.version(MODULES[tool])) if tool!="codeql" else (
                subprocess.check_output(["codeql","version","--format=json"],text=True,timeout=20).strip() if shutil.which("codeql") else None)
        except (importlib.metadata.PackageNotFoundError,OSError,subprocess.SubprocessError):
            versions[tool]=None
    report = {"environment":{"python":platform.python_version(),"platform":platform.platform(),
              "cpu_count":os.cpu_count(),"psutil":psutil.__version__},
              "versions":versions,"repeat":args.repeat,"projects":{}}
    with tempfile.TemporaryDirectory(prefix="deadcode-competitive-") as directory:
        base=Path(directory)
        targets=[]
        if not args.skip_corpus:
            original=base/"fixtures"
            truth=materialize(original)
            targets.append(("independent",original,truth))
        for spec in args.project:
            label,path=spec.split("=",1)
            targets.append((label,Path(path).resolve(),None))
        for index,(label,source,truth) in enumerate(targets):
            if not source.is_dir() or label in report["projects"]:
                parser.error("missing project or duplicate label")
            work=base/f"work{index}"
            work.mkdir()
            root=work/"source"
            manifest=snapshot(source,root)
            row={"manifest":manifest,"tools":{}}
            report["projects"][label]=row
            cmds=commands(root,work)
            for tool in selected:
                if not versions[tool]:
                    info={"status":"unavailable"}
                elif tool=="codeql":
                    # Extract once; query-only timings are separate from extraction.
                    db=work/"codeql-db"
                    setup,_=execute(["codeql","database","create",str(db),"--language=python",
                                     "--build-mode=none","--source-root="+str(root)],root,args.timeout)
                    if setup.get("exit")!=0:
                        info={"status":"failed","database_setup":setup}
                    else:
                        command=["codeql","database","analyze",str(db),args.codeql_suite,
                                 "--format=sarif-latest","--output="+str(work/"codeql.sarif"),"--threads=1"]
                        info=run_tool(tool,command,root,work,args.repeat,args.timeout,truth)
                        info["database_setup"]=setup
                else:
                    info=run_tool(tool,cmds[tool],root,work,args.repeat,args.timeout,truth)
                row["tools"][tool]=info
                print(label,tool,info["status"],info.get("first_ms"),flush=True)
                args.output.write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
    return 0

if __name__=="__main__":
    raise SystemExit(main())
