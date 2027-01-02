"""Routes of a Python application that are registered with a call, or that a class answers.

    app.add_api_route("/orders", list_orders, methods=["GET"])
    app.add_url_rule("/books", view_func=Books.as_view("books"))
    api.add_resource(Todo, "/todos/<int:todo_id>")
    @ns.route("/todos") over a class

app_audit.py reads the usual ones, with a decorator over the handler. What cannot be read here is told as well: there may be a route then
that nobody sees, and nobody can say that a request goes nowhere.
"""

import ast
import re
from typing import Dict, Iterator, List, NamedTuple, Optional, Tuple

import py_access

METHODS = ("get", "post", "put", "patch", "delete")
Trees = List[Tuple[str, ast.AST]]
Imported = Dict[Tuple[str, str], Tuple[str, str]]          # (file, a name in it) → its module, and its name there
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


class Registered(NamedTuple):
    """A route, with the function that answers it."""
    method: str                     # "" for every method: a library answers, and its code is not here
    path: str
    router: str                     # app, api, self.router
    declared_in: str                # the file of the call
    line: int                       # of that call
    file: str = ""                  # the handler, and "" when it is not in this source
    handler: Optional[ast.AST] = None
    decorators: Tuple[ast.AST, ...] = ()        # what stands around it: decorators = [login_required] of a class
    depends: Tuple[str, ...] = ()               # dependencies=[Depends(signed_in)]


def module_of(file: str) -> str:
    """A Python file by the name an import uses: app/orders.py and app/orders/__init__.py are app/orders."""
    return re.sub(r"(^|/)__init__$", "", re.sub(r"\.py$", "", file))


class Places:
    """Where the functions and the classes of an application are written."""

    def __init__(self, trees: Trees, imported: Imported) -> None:
        self.imported, self.files = imported, [file for file, _ in trees]
        self.defined: Dict[Tuple[str, str], ast.AST] = {}
        self.named: Dict[str, List[Tuple[str, ast.AST]]] = {}
        for file, tree in trees:
            for node in ast.walk(tree):
                if isinstance(node, (*_FUNCTIONS, ast.ClassDef)):
                    self.defined.setdefault((file, node.name), node)
                    self.named.setdefault(node.name, []).append((file, node))

    def find(self, file: str, node: ast.AST) -> Optional[Tuple[str, ast.AST]]:
        """What a name means in a file: list_orders, handlers.list_orders."""
        owner, _, name = py_access.name_of(node).rpartition(".")
        if not owner and (file, name) in self.defined:
            return file, self.defined[(file, name)]
        module, original = self.imported.get((file, owner or name), ("", ""))
        if owner:
            module, original = f"{module}/{original}".strip("/") or owner.replace(".", "/"), name
        there = [f for f in self.files if (f, original) in self.defined and module and (module_of(f) == module or module_of(f).endswith("/" + module))]
        if len(there) == 1:
            return there[0], self.defined[(there[0], original)]
        alone = self.named.get(name, [])
        return alone[0] if len(alone) == 1 and owner.split(".")[0] in ("", "self", original, module.rpartition("/")[2]) else None


def _text(node: Optional[ast.AST]) -> Optional[str]:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _methods_in(node: Optional[ast.AST]) -> List[str]:
    return [text.lower() for text in (_text(e) for e in getattr(node, "elts", [])) if text]


def _of_class(cls: ast.ClassDef, name: str) -> Optional[ast.AST]:
    """What a class says at its top: methods = ["GET"]."""
    return next((part.value for part in cls.body if isinstance(part, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in part.targets)), None)


def answers_of_class(places: Places, file: str, cls: ast.ClassDef, depth: int = 0) -> Dict[str, Tuple[str, ast.AST, Tuple[ast.AST, ...]]]:
    """The methods of HTTP that a class answers, each with the file, the function and what stands around it. Also those of a class
    that it is made from."""
    found: Dict[str, Tuple[str, ast.AST, Tuple[ast.AST, ...]]] = {}
    for base in cls.bases if depth < 4 else []:
        known = places.find(file, base)
        if known and isinstance(known[1], ast.ClassDef) and known[1] is not cls:
            found.update(answers_of_class(places, *known, depth + 1))
    around: List[ast.AST] = []
    for name in ("decorators", "method_decorators"):
        around += getattr(_of_class(cls, name), "elts", [])
    for part in cls.body:
        if isinstance(part, _FUNCTIONS) and (part.name in METHODS or part.name == "dispatch_request"):
            for method in [part.name] if part.name in METHODS else _methods_in(_of_class(cls, "methods")) or ["get"]:
                found[method] = (file, part, (*around, *part.decorator_list))
    return found


def _registrations(tree: ast.AST) -> Iterator[Tuple[ast.Call, str, List[Optional[ast.AST]], Optional[ast.AST], List[str]]]:
    """Each call that registers routes: the router, the paths, the handler, and the methods that the call names."""
    for call in ast.walk(tree):
        if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Attribute):
            continue
        name, router, args = call.func.attr, py_access.name_of(call.func.value), call.args
        told = {k.arg: k.value for k in call.keywords}
        asked = _methods_in(told.get("methods"))

        def at(place: int, *names: str) -> Optional[ast.AST]:
            return args[place] if len(args) > place else next((told[one] for one in names if one in told), None)

        if name in ("add_api_route", "add_route"):
            yield call, router, [at(0, "path")], at(1, "endpoint", "route", "handler"), asked or ([] if name == "add_route" else ["get"])
        elif name == "add_url_rule" and (at(2, "view_func") is not None or len(args) + len(told) < 2):
            yield call, router, [at(0, "rule")], at(2, "view_func"), asked
        elif name == "add_resource" and args:
            yield call, router, list(args[1:]), args[0], []
        elif name in ("add_get", "add_post", "add_put", "add_patch", "add_delete") and len(args) > 1:
            yield call, router, [args[0]], args[1], [name[len("add_"):]]


def registered(trees: Trees, places: Places) -> Tuple[List[Registered], List[str], List[ast.AST]]:
    """The routes, the files of those whose address is not written there, and the texts that are addresses."""
    routes: List[Registered] = []
    hidden: List[str] = []
    read: List[ast.AST] = []

    def add(file: str, call: ast.AST, router: str, paths: List[Optional[ast.AST]], handler: Optional[ast.AST], methods: List[str],
            found: Optional[Tuple[str, ast.AST]], depends: Tuple[str, ...]) -> None:
        for written in paths:
            path = _text(written)
            if path is None or handler is None:
                hidden.append(file)                           # for path, view in VIEWS: app.add_url_rule(path, view_func=view)
                continue
            read.append(written)                              # type: ignore[arg-type]
            if found and isinstance(found[1], _FUNCTIONS):
                routes.extend(Registered(method.upper(), path, router, file, call.lineno, *found, tuple(found[1].decorator_list), depends) for method in methods or ["get"])
                continue
            answers = answers_of_class(places, *found) if found else {}
            if answers:
                routes.extend(Registered(method.upper(), path, router, file, call.lineno, there, func, around, depends)
                              for method, (there, func, around) in answers.items() if not methods or method in methods)
            else:
                routes.append(Registered("", path, router, file, call.lineno))             # GraphQLView.as_view('graphql')

    for file, tree in trees:
        for call, router, paths, handler, methods in _registrations(tree):
            view = handler.func.value if isinstance(handler, ast.Call) and isinstance(handler.func, ast.Attribute) and handler.func.attr == "as_view" else handler
            while isinstance(view, ast.Call) and view.args:   # login_required(Books.as_view("books"))
                inner = view.args[0]
                view = inner.func.value if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Attribute) and inner.func.attr == "as_view" else inner
            depends = tuple(name for k in call.keywords if k.arg == "dependencies" for name in py_access.depends_names(k.value))
            add(file, call, router, paths, view, methods, places.find(file, view) if view is not None else None, depends)
        for cls in ast.walk(tree):                            # @ns.route("/todos") of Flask-RESTX, over a class
            for call in cls.decorator_list if isinstance(cls, ast.ClassDef) else []:
                if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and call.func.attr == "route" and call.args:
                    add(file, call, py_access.name_of(call.func.value), list(call.args), cls, _methods_in(next((k.value for k in call.keywords if k.arg == "methods"), None)),
                        (file, cls), ())
    return routes, hidden, read
