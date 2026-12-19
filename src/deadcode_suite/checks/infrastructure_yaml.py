"""Bounded structural YAML checks; never construct arbitrary Python objects."""
import os
import yaml
from yaml.nodes import MappingNode, SequenceNode, ScalarNode
from ..fileio import read_text
from ..model import Finding, ScanError

def fields(node):
    if not isinstance(node, MappingNode):
        return {}
    return {k.value: v for k, v in node.value if isinstance(k, ScalarNode)}

def items(node):
    return node.value if isinstance(node, SequenceNode) else ()

def scalar(node):
    return node.value if isinstance(node, ScalarNode) else None

def enabled(node):
    return isinstance(node, ScalarNode) and node.tag == "tag:yaml.org,2002:bool" and node.value.lower() in {"true", "yes", "on"}

def inspect_yaml(root):
    findings, errors = [], []
    for directory, dirs, names in os.walk(root, followlinks=False):
        from pathlib import Path
        current = Path(directory)
        dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d not in {"venv", "node_modules", "build", "dist", "__pycache__"} and not (current / d).is_symlink() and not getattr(current / d, "is_junction", lambda: False)() and not (current / d / "pyvenv.cfg").exists())
        for name in sorted(names):
            path = current / name
            if path.suffix not in {".yaml", ".yml"} or path.is_symlink():
                continue
            relative = path.relative_to(root).as_posix()
            try:
                raw = read_text(path)
                if not any(token in raw for token in ("apiVersion", "services")):
                    continue
                # Reject aliases and anchors rather than expanding recursive or shared graphs.
                for event in yaml.parse(raw, Loader=yaml.SafeLoader):
                    if isinstance(event, yaml.AliasEvent):
                        raise ValueError("YAML aliases unsupported")
                for document in yaml.compose_all(raw, Loader=yaml.SafeLoader):
                    top = fields(document)
                    def emit(rule, node, severity, message):
                        findings.append(Finding(rule, "security", severity, relative, node.start_mark.line + 1, message, "Review deployment isolation and enforce least privilege.", "medium"))
                    if name in {"compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"}:
                        for service in fields(top.get("services")).values():
                            spec = fields(service)
                            for key, rule in (("privileged", "DC720"),):
                                if enabled(spec.get(key)):
                                    emit(rule, spec[key], "high", "Compose service requests privileged execution.")
                            if scalar(spec.get("network_mode")) == "host":
                                emit("DC721", spec["network_mode"], "medium", "Compose service shares host network.")
                            if scalar(spec.get("user")) in {"root", "0", "0:0"}:
                                emit("DC722", spec["user"], "medium", "Compose service explicitly runs as root.")
                            for volume in items(spec.get("volumes")):
                                source = scalar(volume)
                                if source is not None:
                                    source = source.split(":", 1)[0]
                                else:
                                    source = scalar(fields(volume).get("source"))
                                if source == "/var/run/docker.sock":
                                    emit("DC723", volume, "high", "Compose service mounts Docker daemon socket.")
                    if "apiVersion" not in top:
                        continue
                    kind = scalar(top.get("kind"))
                    spec = fields(top.get("spec"))
                    if kind == "CronJob":
                        spec = fields(fields(spec.get("jobTemplate")).get("spec"))
                    if kind in {"Deployment", "StatefulSet", "DaemonSet", "Job", "ReplicaSet", "CronJob"}:
                        spec = fields(fields(spec.get("template")).get("spec"))
                    elif kind != "Pod":
                        continue
                    for key in ("hostNetwork", "hostPID", "hostIPC"):
                        if enabled(spec.get(key)):
                            emit("DC724", spec[key], "medium", "Pod shares a host namespace.")
                    for container in (*items(spec.get("containers")), *items(spec.get("initContainers")), *items(spec.get("ephemeralContainers"))):
                        ctx = fields(fields(container).get("securityContext"))
                        if enabled(ctx.get("privileged")):
                            emit("DC725", ctx["privileged"], "high", "Kubernetes container requests privileged execution.")
                        if enabled(ctx.get("allowPrivilegeEscalation")):
                            emit("DC726", ctx["allowPrivilegeEscalation"], "medium", "Container permits privilege escalation.")
                        if scalar(ctx.get("runAsUser")) == "0":
                            emit("DC727", ctx["runAsUser"], "medium", "Container explicitly runs as UID zero.")
                    for volume in items(spec.get("volumes")):
                        host = fields(fields(volume).get("hostPath"))
                        if scalar(host.get("path")) in {"/", "/var/run/docker.sock"}:
                            emit("DC728", host["path"], "high", "Pod mounts a sensitive host path.")
            except (OSError, UnicodeError, ValueError, yaml.YAMLError, RecursionError):
                errors.append(ScanError(relative, "cannot inspect YAML structure"))
    return findings, errors
