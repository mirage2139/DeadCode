"""Small opt-in-by-syntax framework models; no framework imports or execution."""
import ast

from .points import qualified

FASTAPI_VALUES = {"fastapi." + name for name in
                  ("Query", "Path", "Body", "Form", "Header", "Cookie", "File")}
REQUEST_FIELDS = {
    "fastapi.Request": ("query_params", "path_params", "headers", "cookies", "json", "body", "form"),
    "starlette.requests.Request": ("query_params", "path_params", "headers", "cookies", "json", "body", "form"),
    "django.http.HttpRequest": ("GET", "POST", "body", "headers", "COOKIES", "FILES"),
}


def route_receivers(source, bindings):
    """Recognize only module-level uniquely assigned FastAPI/APIRouter receivers."""
    counts = {}
    candidates = set()
    for node in source.nodes:
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            counts[node.id] = counts.get(node.id, 0) + 1
    for node in source.tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            if qualified(node.value.func, bindings) in {"fastapi.FastAPI", "fastapi.APIRouter"}:
                candidates.update(t.id for t in node.targets if isinstance(t, ast.Name))
    return {name for name in candidates if counts.get(name) == 1}


def inputs(owner, bindings, receivers):
    if not isinstance(owner, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return {}
    route = any(isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute)
                and isinstance(d.func.value, ast.Name) and d.func.value.id in receivers
                and d.func.attr in {"get", "post", "put", "patch", "delete", "api_route", "websocket"} for d in owner.decorator_list)
    args = [*owner.args.posonlyargs, *owner.args.args]
    defaults = [None] * (len(args) - len(owner.args.defaults)) + list(owner.args.defaults)
    pairs = [*zip(args, defaults), *zip(owner.args.kwonlyargs, owner.args.kw_defaults)]
    result = {}
    for arg, default in pairs:
        annotation = arg.annotation
        annotations = []
        if isinstance(annotation, ast.Subscript) and qualified(annotation.value, bindings) in {"typing.Annotated", "typing_extensions.Annotated"}:
            if isinstance(annotation.slice, ast.Tuple):
                annotation, *annotations = annotation.slice.elts
        kind = qualified(annotation, bindings)
        if kind in REQUEST_FIELDS and (route or kind.startswith("django.")):
            result[arg.arg] = (arg, REQUEST_FIELDS[kind])
        elif route and any(isinstance(item, ast.Call) and qualified(item.func, bindings) in FASTAPI_VALUES
                           for item in [default, *annotations]):
            result[arg.arg] = (arg, ())
    return result
