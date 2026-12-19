"""Conservative Dockerfile checks without executing build instructions."""
import re
from ..fileio import read_text
from ..model import Finding, ScanError


def inspect_infrastructure(root):
    findings, errors = [], []
    for filename in ("Dockerfile", "Containerfile"):
        path = root / filename
        if not path.exists() and not path.is_symlink():
            continue
        def issue(rule, line, severity, message, recommendation):
            findings.append(Finding(rule, "security", severity, filename, line, message, recommendation, "medium"))
        try:
            raw = read_text(path)
        except (OSError, ValueError, UnicodeError):
            errors.append(ScanError(filename, "cannot read container build file"))
            continue
        pending = ""
        start = 1
        for line, text in enumerate(raw.splitlines(), 1):
            text = text.strip()
            if not text or text.startswith("#"):
                continue
            if not pending:
                start = line
            if text.endswith("\\"):
                pending += text[:-1] + " "
                continue
            instruction = pending + text
            pending = ""
            parts = instruction.split(None, 1)
            if len(parts) != 2:
                continue
            op, value = parts[0].upper(), parts[1]
            if op == "FROM":
                tokens = [x for x in value.split() if not x.startswith("--")]
                if tokens:
                    image = tokens[0]
                    if image.endswith(":latest"):
                        issue("DC710", start, "low", "Container base image uses a mutable latest tag.", "Pin a reviewed image digest.")
            if op == "USER" and value.split(":")[0].strip() in {"root", "0"}:
                issue("DC711", start, "medium", "Container stage explicitly selects root.", "Use a non-root runtime user; review build-stage needs.")
            if op == "ADD" and re.match(r"(?:--[^ ]+ +)*https?://", value):
                issue("DC712", start, "medium", "Remote ADD requires source integrity review.", "Verify a pinned checksum or use a reviewed local artifact.")
            if op == "RUN" and re.search(r"\b(?:curl|wget)\b[^|]*\|\s*(?:/bin/)?(?:ba)?sh\b", value):
                issue("DC713", start, "high", "Downloaded content is piped directly to a shell.", "Verify downloaded artifacts before execution.")
        if pending:
            errors.append(ScanError(filename, "unfinished instruction continuation"))
    workflows = root / ".github" / "workflows"
    if workflows.is_dir() and not workflows.is_symlink() and not workflows.parent.is_symlink() and not getattr(workflows, "is_junction", lambda: False)() and not getattr(workflows.parent, "is_junction", lambda: False)():
        for path in sorted(workflows.iterdir()):
            if path.suffix not in {".yaml", ".yml"} or path.is_symlink() or not path.is_file():
                continue
            relative = path.relative_to(root).as_posix()
            try:
                raw = read_text(path)
            except (OSError, ValueError, UnicodeError):
                errors.append(ScanError(relative, "cannot read workflow"))
                continue
            for line, text in enumerate(raw.splitlines(), 1):
                def emit(rule, severity, message, recommendation):
                    findings.append(Finding(rule, "security", severity, relative, line, message, recommendation, "low"))
                match = re.fullmatch(r"\s*(?:-\s*)?uses:\s*['\"]?([\w.-]+/[\w./-]+)@([^\s'\"]+)['\"]?\s*(?:#.*)?", text)
                if match and not re.fullmatch(r"[a-fA-F0-9]{40}", match.group(2)):
                    emit("DC714", "low", "External action reference is not pinned to a full commit SHA.", "Pin a reviewed action commit.")
                if re.fullmatch(r"\s*permissions:\s*['\"]?write-all['\"]?\s*(?:#.*)?", text):
                    emit("DC715", "medium", "Workflow requests broad write permissions.", "Declare only necessary token permissions.")
                if re.fullmatch(r"\s*(?:-\s*)?pull_request_target\s*:\s*(?:#.*)?", text):
                    emit("DC716", "low", "Privileged pull request event requires trust-boundary review.", "Avoid executing untrusted pull request code with privileged credentials.")
    from .infrastructure_yaml import inspect_yaml
    extra, failures = inspect_yaml(root)
    findings.extend(extra)
    errors.extend(failures)
    return findings, errors
