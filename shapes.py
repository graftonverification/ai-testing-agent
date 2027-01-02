"""
shapes.py — what each layer says a request and a response look like.

Stage 4 of docs/ROADMAP.md, third step. Three readers produce the same small record:

- backend   FastAPI handlers: the Pydantic model taken as the body, plain parameters taken
            from the query string, and response_model
- API spec  requestBody, query parameters and the success response of each operation
- frontend  the object literal a fetch/axios call sends, and the query string in its URL

A shape is recorded only when the source states it. A body passed as a variable, a model
this reader cannot resolve, or a spread (`...rest`) is left unknown, and unknown shapes are
never compared. `Shape.hidden` names what is sent or given without being spelled out, so that a
later audit can tell "nothing is sent" from "nobody can see what is sent".
"""

from __future__ import annotations

import ast
import functools
import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Callable, Dict, FrozenSet, Iterable, List, Optional, Set, Tuple
from urllib.parse import unquote

_SIMPLE_TYPES = {"int", "str", "float", "bool", "bytes", "date", "datetime", "time", "timedelta", "UUID", "UUID4", "Decimal",
                 "EmailStr", "HttpUrl", "AnyUrl", "PositiveInt", "NonNegativeInt", "PositiveFloat"}
_WRAPPERS = {"Optional", "List", "list", "Set", "set", "Sequence", "Union", "Annotated", "Literal"}
# What a parameter of a handler says about where its value comes from.
_ARRIVES = {"Depends", "Security", "Header", "Cookie", "Path", "File", "Form", "Query", "Body"}


@dataclass
class Shape:
    # name → required. None means "not stated in the source", which is different from empty.
    body: Optional[Dict[str, bool]] = None
    body_open: bool = False          # the body may carry more fields than the ones read
    query: Optional[Dict[str, bool]] = None
    response: Optional[List[str]] = None
    source: str = ""                 # what the shape was read from, for the report
    body_type: str = ""              # frontend: the TypeScript type of the body, until resolved
    hidden: Set[str] = field(default_factory=set)    # which of body, query and response are there and not all read
    takes_more: bool = False         # the body may carry any other field: extra = "allow"
    query_open: bool = False         # something that the handler depends on may read other query parameters
    may_read: FrozenSet[str] = frozenset()      # query parameters that a check of a library may read: token


# ── Backend: FastAPI and Pydantic ─────────────────────────────────────────────


def _last(node: Optional[ast.AST]) -> str:
    if isinstance(node, ast.Subscript):              # Page of Page[Order]
        node = node.value
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _inner_names(annotation: Optional[ast.AST]) -> List[str]:
    """Type names inside an annotation: Optional[List[Item]] → Optional, List, Item."""
    if annotation is None:
        return []
    if isinstance(annotation, ast.Constant) and isinstance(annotation.value, str):
        return re.findall(r"[A-Za-z_]\w*", annotation.value)
    return [_last(n) for n in ast.walk(annotation) if isinstance(n, (ast.Name, ast.Attribute)) and _last(n)]


def _may_be_none(annotation: Optional[ast.AST]) -> bool:
    """Optional[str], str | None, Any."""
    return bool({"Optional", "None", "Any"} & set(_inner_names(annotation))) or annotation is not None and any(
        isinstance(n, ast.Constant) and n.value is None for n in ast.walk(annotation))


def type_aliases(trees: Iterable[Tuple[str, ast.AST]]) -> Dict[str, ast.AST]:
    """What a name of the project stands for in an annotation: Limit = Annotated[int, Query(le=100)]."""
    aliases: Dict[str, ast.AST] = {}
    for _, tree in trees:
        for node in ast.walk(tree):
            target = node.targets[0] if isinstance(node, ast.Assign) and len(node.targets) == 1 else (
                node.target if isinstance(node, ast.AnnAssign) else getattr(node, "name", None))
            value = getattr(node, "value", None)
            if isinstance(target, ast.Name) and isinstance(value, ast.Subscript) and _last(value.value) in _WRAPPERS:
                aliases[target.id] = value
    return aliases


def simple_types(trees: Iterable[Tuple[str, ast.AST]]) -> Set[str]:
    """Types of the project that are one value: class Channel(str, Enum), OrderId = NewType("OrderId", int)."""
    found: Set[str] = set()
    for _, tree in trees:
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                bases = {_last(base) for base in node.bases}
                if bases & _SIMPLE_TYPES or any(base.endswith("Enum") for base in bases):
                    found.add(node.name)
            elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) and _last(node.value.func) == "NewType":
                found.update(_last(target) for target in node.targets)
    return found


def _parameter(annotation: Optional[ast.AST], default: Optional[ast.AST],
               aliases: Dict[str, ast.AST]) -> Tuple[str, Optional[ast.Call], Optional[ast.AST]]:
    """Where a parameter's value comes from (one of _ARRIVES, or "" when nothing says so), the call that says it,
    and its type."""
    for _ in range(5):
        annotation = annotation if isinstance(annotation, ast.Subscript) else aliases.get(_last(annotation), annotation)
    says = [default]
    if isinstance(annotation, ast.Subscript) and _last(annotation.value) == "Annotated" and isinstance(annotation.slice, ast.Tuple):
        says += annotation.slice.elts[1:]
        annotation = annotation.slice.elts[0]
    for part in says:
        name = _last(part.func if isinstance(part, ast.Call) else part)
        if name in _ARRIVES:
            return name, part if isinstance(part, ast.Call) else None, annotation
    return "", None, annotation


def _response_model(annotation: Optional[ast.AST], models: Dict[str, Fields]) -> str:
    """The model a handler answers with, or "" when that is not one model of this project."""
    names = [name for name in _inner_names(annotation) if name not in _WRAPPERS and name != "None"]
    if not names or not all(name in models for name in names):
        return ""
    whole = isinstance(annotation, ast.Subscript) and _last(annotation.value) == names[0]       # Page[Order]
    return names[0] if len(set(names)) == 1 or whole else ""


# What only Pydantic 2 has. Pydantic 1 does not ask for a value of `note: Optional[str]`.
_PYDANTIC_2 = {"ConfigDict", "model_config", "field_validator", "model_validator", "computed_field", "model_serializer", "field_serializer", "RootModel", "TypeAdapter",
               "model_dump", "model_dump_json", "model_validate", "model_validate_json", "model_copy", "BeforeValidator", "AfterValidator", "StringConstraints", "pydantic_settings"}


def _field_required(item: ast.AnnAssign, second: bool) -> bool:
    """Whether a request must give a field. `second` says that the source shows Pydantic 2."""
    told = [call for part in (item.value, item.annotation) if part is not None for call in ast.walk(part) if isinstance(call, ast.Call) and _last(call.func) == "Field"]
    if item.value is not None and item.value not in told:
        return False
    for call in told:
        if any(k.arg in ("default", "default_factory") for k in call.keywords):
            return False
        if call.args:
            return isinstance(call.args[0], ast.Constant) and call.args[0].value is Ellipsis
    return second or not _may_be_none(item.annotation)


class Fields(Dict[str, bool]):
    """The fields of a Pydantic model by the names that a request gives them, and whether it must give them."""

    def __init__(self, *args: object):
        super().__init__(*args)
        self.answered: List[str] = list(self)      # the names in a response
        self.unknown = False                       # the source does not show by what names a request gives them
        self.takes_more = False                    # a request may give it other fields: extra = "allow"
        self.answers_more = False                  # a response may have other fields, or not all of these


_BY_NAME = ("populate_by_name", "validate_by_name", "allow_population_by_field_name")
_IN_CAMEL = {"to_camel": lambda name: re.sub(r"_+([a-z\d])", lambda m: m.group(1).upper(), name),
             "to_pascal": lambda name: "".join(part[:1].upper() + part[1:] for part in name.split("_"))}


def _told_about_names(node: ast.ClassDef) -> Dict[str, ast.AST]:
    """What a model is told for all of its fields: model_config = ConfigDict(alias_generator=to_camel), and class Config of Pydantic 1."""
    found: Dict[str, ast.AST] = {}
    for item in node.body:
        targets = item.targets if isinstance(item, ast.Assign) else [item.target] if isinstance(item, ast.AnnAssign) else []
        if any(_last(target) == "model_config" for target in targets) and item.value is not None:
            if isinstance(item.value, ast.Call):
                found.update({kw.arg or "alias_generator": kw.value for kw in item.value.keywords})
            elif isinstance(item.value, ast.Dict):
                found.update({key.value if isinstance(key, ast.Constant) else "alias_generator": value for key, value in zip(item.value.keys, item.value.values)})
            else:
                found["alias_generator"] = item.value      # a name that may stand for anything
        if isinstance(item, ast.ClassDef) and item.name == "Config":
            found.update({_last(target): part.value for part in item.body if isinstance(part, ast.Assign) for target in part.targets})
    return found


def _alias(item: ast.AnnAssign, kinds: Tuple[str, ...]) -> Tuple[Optional[str], bool]:
    """(the other name of a field, whether the source shows it): kind: str = Field(alias="type")."""
    told = {kw.arg: kw.value for part in (item.value, item.annotation) if part is not None for call in ast.walk(part)
            if isinstance(call, ast.Call) and _last(call.func) == "Field" for kw in call.keywords}
    given = next((told[kind] for kind in kinds if kind in told), None)
    if given is None or isinstance(given, ast.Constant) and given.value is None:
        return None, True
    return (given.value, True) if isinstance(given, ast.Constant) and isinstance(given.value, str) else (None, False)


class _Model:
    """A Pydantic model with what it has from the classes that it is made from."""

    def __init__(self) -> None:
        self.fields: Dict[str, ast.AnnAssign] = {}
        self.computed: Dict[str, str] = {}                   # @computed_field def total(self): only a response has it
        self.told: Dict[str, ast.AST] = {}                   # what it is told for all of its fields
        self.unknown = self.fills_in = self.writes_itself = False


# Bases that bring no field of their own.
_NO_FIELDS = {"BaseModel", "SQLModel", "Generic", "ABC", "object", "Protocol", "BaseSettings"}


def _in_class(node: ast.ClassDef, model: _Model) -> None:
    """What the functions of a model do with its fields."""
    for item in node.body:
        for decorator in item.decorator_list if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) else ():
            name = _last(decorator.func if isinstance(decorator, ast.Call) else decorator)
            said = {k.arg: k.value.value for k in decorator.keywords if isinstance(k.value, ast.Constant)} if isinstance(decorator, ast.Call) else {}
            if name == "computed_field":
                model.computed[item.name] = str(said.get("alias") or "")                                    # type: ignore[attr-defined]
            model.writes_itself |= name == "model_serializer"
            model.fills_in |= name == "model_validator" and said.get("mode") in ("before", "wrap") or name == "root_validator" and said.get("pre") is True


def pydantic_models(trees: Iterable[Tuple[str, ast.AST]]) -> Dict[str, Fields]:
    """Every Pydantic model in the project: class name → {field: required}."""
    classes: Dict[str, ast.ClassDef] = {}
    functions: Set[str] = set()
    second = False
    for _, tree in trees:
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                classes.setdefault(node.name, node)
            elif isinstance(node, ast.FunctionDef):
                functions.add(node.name)
            second = second or (getattr(node, "id", None) or getattr(node, "attr", None) or isinstance(node, ast.alias) and node.name) in _PYDANTIC_2
    own: Dict[str, _Model] = {}

    def resolve(name: str, depth: int = 0) -> Optional[_Model]:
        if name in own:
            return own[name]
        node = classes.get(name)
        if node is None or depth > 8:
            return None
        model, is_model = _Model(), False
        for base in node.bases:
            base_name = _last(base)
            inherited = None if base_name in ("BaseModel", "SQLModel") else resolve(base_name, depth + 1)
            is_model = is_model or inherited is not None or base_name in ("BaseModel", "SQLModel")
            if inherited is None:
                model.unknown |= base_name not in _NO_FIELDS and not isinstance(classes.get(base_name), ast.ClassDef)
                continue
            model.fields.update(inherited.fields)
            model.computed.update(inherited.computed)
            model.told.update(inherited.told)
            for flag in ("unknown", "fills_in", "writes_itself"):
                setattr(model, flag, getattr(model, flag) or getattr(inherited, flag))
        if not is_model:
            return None
        model.told.update(_told_about_names(node))
        _in_class(node, model)
        for item in node.body:
            if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                if item.target.id.startswith("_") or item.target.id == "model_config":
                    continue
                if "ClassVar" in _inner_names(item.annotation):
                    continue
                model.fields[item.target.id] = item
        own[name] = model
        return model

    def named(name: str) -> Fields:
        model = own[name]
        told, generator = model.told, model.told.get("alias_generator")
        made = None if generator is None or _last(generator) in functions else _IN_CAMEL.get(_last(generator))
        either = any(isinstance(told.get(key), ast.Constant) and told[key].value for key in _BY_NAME)
        found, answered, unknown = Fields(), [], model.unknown or generator is not None and made is None
        for field_name, item in model.fields.items():
            sent, shown = _alias(item, ("validation_alias", "alias"))
            answers, shown_too = _alias(item, ("serialization_alias", "alias"))
            unknown = unknown or not shown or not shown_too
            by_rule = made(field_name) if made else field_name
            sent = sent or by_rule
            if not _left_out(item):
                answered.append(answers or by_rule)
            if sent != field_name and either:
                found.update({sent: False, field_name: False})            # a request may use this name or that one
            else:
                found[sent] = _field_required(item, second) and not model.fills_in
        found.answered = answered + [alias or (made(field_name) if made else field_name) for field_name, alias in model.computed.items()]
        extra = told.get("extra")
        more = extra is not None and "allow" in (_last(extra), getattr(extra, "value", None))
        found.unknown, found.takes_more, found.answers_more = unknown, more or model.fills_in, more or model.writes_itself
        return found

    return {name: named(name) for name in classes if resolve(name) is not None}


def _left_out(item: ast.AnnAssign) -> bool:
    """Whether a field is never in a response: password_hash: str = Field(exclude=True)."""
    return any(k.arg == "exclude" and isinstance(k.value, ast.Constant) and k.value.value is True for part in (item.value, item.annotation) if part is not None
               for call in ast.walk(part) if isinstance(call, ast.Call) and _last(call.func) == "Field" for k in call.keywords)


# ── What a handler depends on ─────────────────────────────────────────────────

Callables = Dict[str, List[ast.AST]]
_READS_NO_QUERY = re.compile(r"(?:OAuth2\w*|OpenIdConnect|HTTP(?:Bearer|Basic|Digest)|APIKey(?:Header|Cookie)|RateLimiter|(?:get_)?(?:async_)?(?:db|session))\Z")
# What is not in this source and has the name of a check reads no more than a token there: current_user, require_admin.
_READS_A_TOKEN = re.compile(r"(?:get_)?(?:optional_)?(?:current|active)_\w+\Z|(?:require|verify|check|ensure)_\w*(?:user|admin|staff|auth|login|role|token|key|permission)\w*\Z")
_A_TOKEN = frozenset(("token", "access_token", "api_key", "key"))


def callables(trees: Iterable[Tuple[str, ast.AST]]) -> Callables:
    """Everything that Depends() can be given: the functions, the classes, and names like oauth2 = OAuth2PasswordBearer("token")."""
    found: Callables = {}
    for _, tree in trees:
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                found.setdefault(node.name, []).append(node)
            elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        found.setdefault(target.id, []).append(node.value)
    return found


def _parameters(func: ast.AST) -> List[Tuple[ast.arg, Optional[ast.AST]]]:
    """Each parameter of a function with its default."""
    args = func.args                                                                                          # type: ignore[attr-defined]
    positional = args.posonlyargs + args.args
    defaults: List[Optional[ast.AST]] = [None] * (len(positional) - len(args.defaults)) + list(args.defaults)
    return [pair for pair in list(zip(positional, defaults)) + list(zip(args.kwonlyargs, args.kw_defaults)) if pair[0].arg not in ("self", "cls")]


def _query_name(arg: ast.arg, call: Optional[ast.Call]) -> Optional[str]:
    """The name of a query parameter in the address, None when nobody can tell: from_date: str = Query(..., alias="from")."""
    told = {k.arg: k.value for k in call.keywords} if call is not None else {}
    given = told.get("validation_alias", told.get("alias"))
    return arg.arg if given is None else given.value if isinstance(given, ast.Constant) and isinstance(given.value, str) else None


def _asked_by(name: str, known: Callables, models: Dict[str, Fields], aliases: Dict[str, ast.AST], depth: int = 0) -> Optional[Set[str]]:
    """The query parameters that a dependency reads, None when nobody can tell: def paging(page: int = 1, size: int = 20)."""
    there = known.get(name, [])
    if len(there) != 1 or depth > 5:
        return set() if not there and (_READS_NO_QUERY.match(name) or _READS_A_TOKEN.match(name)) else None
    node = there[0]
    if isinstance(node, ast.Call):                                # an object that is called: admin = RoleChecker("admin")
        return _asked_by(_last(node.func), known, models, aliases, depth + 1)
    found: Set[str] = set(models.get(name, ()))
    functions = [part for part in ast.walk(node) if isinstance(part, (ast.FunctionDef, ast.AsyncFunctionDef))] if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) \
        else [part for part in getattr(node, "body", []) if getattr(part, "name", "") in ("__init__", "__call__")]
    found |= {part.target.id for part in getattr(node, "body", []) if isinstance(node, ast.ClassDef) and isinstance(part, ast.AnnAssign) and isinstance(part.target, ast.Name)}
    if isinstance(node, ast.ClassDef) and any(_last(base) not in _NO_FIELDS for base in node.bases) and name not in models:
        return None
    for function in functions:                                    # also those inside: def needs(role): def check(...): ...; return check
        for arg, default in _parameters(function):
            comes_from, call, kind = _parameter(arg.annotation, default, aliases)
            if comes_from in ("Depends", "Security"):
                more = _asked_by(_given_to(call, kind), known, models, aliases, depth + 1)
                if more is None:
                    return None
                found |= more
            elif "Request" in _inner_names(kind) and "query_params" in {getattr(part, "attr", "") for part in ast.walk(function)}:
                return None
            elif comes_from in ("", "Query"):
                named = _query_name(arg, call)
                if named is None:
                    return None
                found.add(named)
    return found


def _given_to(call: Optional[ast.Call], kind: Optional[ast.AST]) -> str:
    """paging of Depends(paging) and of Depends(paging(50)), and Paging of `paging: Paging = Depends()`."""
    given = (call.args[0] if call.args else next((k.value for k in call.keywords if k.arg in ("dependency", "use_cache") and k.arg == "dependency"), None)) if call is not None else None
    return _last(given.func if isinstance(given, ast.Call) else given if given is not None else kind)


def handler_shape(func: ast.AST, path: str, models: Dict[str, Fields],
                  aliases: Optional[Dict[str, ast.AST]] = None, simple: Iterable[str] = (), known: Optional[Callables] = None, depends: Iterable[str] = ()) -> Optional[Shape]:
    """The shape a FastAPI handler declares, or None when it is not a FastAPI handler.

    `aliases`, `simple` and `known` are what type_aliases, simple_types and callables found in the project, and `depends` what
    its decorator and its router depend on."""
    decorator = None
    for d in getattr(func, "decorator_list", []):
        if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in (
                "get", "post", "put", "patch", "delete"):
            decorator = d
    if decorator is None:
        return None
    shape = Shape(source=getattr(func, "name", ""))
    path_params = {a or b for a, b in re.findall(r"\{(\w+)[^}]*\}|<(?:[^<>:]+:)?(\w+)>", path)}      # /orders/<int:id> of Flask too
    params = _parameters(func)
    if "request" not in {arg.arg for arg, _ in params} and any(isinstance(node, ast.Name) and node.id == "request" for node in ast.walk(func)):
        return None                                               # request of Flask, which every handler can read
    query: Dict[str, bool] = {}
    takes_raw_request = False
    asked = list(depends)
    for arg, default in params:
        if arg.arg in path_params:
            continue
        comes_from, call, kind = _parameter(arg.annotation, default, aliases or {})
        if comes_from in ("Depends", "Security"):
            asked.append(_given_to(call, kind))
        if comes_from and comes_from not in ("Query", "Body"):
            continue
        names = _inner_names(kind)
        if any(n in ("Request", "WebSocket", "UploadFile", "BackgroundTasks", "Response") for n in names):
            takes_raw_request = takes_raw_request or "Request" in names
            continue
        kinds = [n for n in dict.fromkeys(names) if n in models]
        model = kinds[0] if kinds else None
        if model is not None and comes_from == "Query":      # its fields are the parameters
            query.update(models[model])
            if models[model].unknown:
                shape.hidden.add("query")
            continue
        if model is not None:
            nested = call is not None and any(k.arg == "embed" for k in call.keywords)
            one = len(kinds) == 1 or isinstance(kind, ast.Subscript) and _last(kind) == model             # Page[Order]
            many = any(n in ("List", "list", "Sequence", "Set", "set", "Dict", "dict", "Tuple", "tuple", "Iterable") for n in names) and _last(kind) != model
            if models[model].unknown or not one or many:
                shape.body_open = True                       # one of several models, or a list of them
                shape.hidden.add("body")
            elif shape.body is None and not nested:
                shape.body = dict(models[model])
                shape.takes_more = models[model].takes_more
                shape.source = model
            else:
                shape.body_open = True  # two body models are nested under their names; not modelled
                shape.hidden.add("body")
            continue
        if comes_from == "Body" or any(n in ("dict", "Dict", "Any") for n in names):
            shape.body_open = True
            shape.hidden.add("body")
            continue
        if not names or all(n in _SIMPLE_TYPES or n in _WRAPPERS or n in simple or n == "None" for n in names):
            required = default is None or (
                call is default and (not call.args or (
                    isinstance(call.args[0], ast.Constant) and call.args[0].value is Ellipsis))
                and not any(k.arg == "default" for k in call.keywords))
            named = _query_name(arg, call)
            if named is None:
                shape.query_open = True                      # Query(alias=FROM)
            else:
                query[named] = required
        else:
            shape.hidden.add("body")     # a type this project does not define, which may be a body
    for name in asked:
        more = _asked_by(name.rpartition(".")[2], known or {}, models, aliases or {})
        shape.query_open |= more is None
        query.update({one: False for one in more or () if one not in query})
        shape.may_read |= _A_TOKEN if more is not None and _READS_A_TOKEN.match(name.rpartition(".")[2]) else frozenset()
    shape.query = query
    if takes_raw_request:
        shape.body_open = True   # the handler can read anything from the raw request
        shape.query = None
        shape.hidden |= {"body", "query"}
    told = [kw.value for kw in decorator.keywords if kw.arg == "response_model"] or [getattr(func, "returns", None)]
    answers = _response_model(told[0], models)
    as_written = not any((kw.arg or "").startswith(("response_model_by_alias", "response_model_include", "response_model_exclude")) for kw in decorator.keywords)
    if answers and as_written and not models[answers].unknown and not models[answers].answers_more and not _answers_itself(func):
        shape.response = sorted(models[answers].answered)
    else:
        shape.hidden.add("response")
    return shape


def _answers_itself(func: ast.AST) -> bool:
    """Whether a handler gives back a whole answer, which no model changes: return JSONResponse({"total": 3}). One for an error does not count."""
    for node in ast.walk(func):
        call = node.value if isinstance(node, ast.Return) else None
        if isinstance(call, ast.Call) and _last(call.func).endswith("Response"):
            status = next((k.value for k in call.keywords if k.arg == "status_code"), None)
            if not (isinstance(status, ast.Constant) and isinstance(status.value, int) and status.value >= 300 or re.search(r"HTTP_[345]", _last(status))):
                return True
    return False


# ── API spec ──────────────────────────────────────────────────────────────────


@dataclass
class SpecFile:
    """One file of an API spec, and how to find what it points at.

    A long spec is often split up: {"$ref": "schemas/Order.yaml"} stands for what that file holds,
    and "../openapi.yaml#/components/schemas/Order" for one place in it. An address in a file is
    meant as seen from that file. Many specs write "#/components/schemas/Order" in every file and
    mean the main one, so that is tried when the file itself has no such place."""
    data: object
    path: Optional[Path] = None
    # What another file of the application holds. Raises when it cannot be read.
    read: Optional[Callable[[Path], object]] = None
    lost: Set[str] = field(default_factory=set)      # what was pointed at and could not be found, in any of the files
    main: Optional["SpecFile"] = None

    def _at(self, place: str, depth: int = 0) -> Tuple[Optional[dict], "SpecFile"]:
        """What stands at a place, and in which file: a step on the way may itself point to another file."""
        node, spec = self.data, self
        for part in place.strip("/").split("/") if place.strip("/") else []:
            part = unquote(part).replace("~1", "/").replace("~0", "~")
            if isinstance(node, dict) and "$ref" in node and part not in node and depth < 3:
                node, spec = spec.follow(node, depth + 1)
            if isinstance(node, list):                   # .../parameters/0
                node = node[int(part)] if part.isdecimal() and int(part) < len(node) else None
            else:
                node = node.get(part) if isinstance(node, dict) else None
        return (node if isinstance(node, dict) else None), spec

    def follow(self, node: object, depth: int = 0) -> Tuple[Optional[dict], "SpecFile"]:
        """What a part of the spec stands for, and the file that says so. None when that cannot be read."""
        spec = self
        for _ in range(10):
            if not isinstance(node, dict) or not isinstance(node.get("$ref"), str):
                return (node if isinstance(node, dict) else None), spec
            address = node["$ref"]
            file, _, place = address.partition("#")
            if "://" in file:                        # on another server, which is not asked
                break
            if file:
                try:
                    path = (spec.path.parent / unquote(file)).resolve()          # type: ignore[union-attr]
                    spec = SpecFile(spec.read(path), path, spec.read, spec.lost, spec.main or spec)  # type: ignore[misc]
                except Exception:  # noqa: BLE001 - missing, broken, empty or outside the application
                    spec.lost.add(address)
                    return None, spec
            node, there = spec._at(place, depth)
            if node is None and not file and spec.main is not None:
                node, there = spec.main._at(place, depth)
            if node is None:
                break
            spec = there
        spec.lost.add(address)
        return None, spec


def _schema_fields(schema: object, spec: SpecFile, depth: int = 0) -> Optional[Dict[str, bool]]:
    schema, spec = spec.follow(schema)
    if schema is None or depth > 10:
        return None
    if schema.get("type") == "array":
        return _schema_fields(schema.get("items"), spec, depth + 1)
    found: List[Dict[str, bool]] = []
    required = {str(name) for name in schema.get("required") or []}
    if isinstance(schema.get("properties"), dict):
        found.append({str(name): str(name) in required for name in schema["properties"]})
    for part in schema.get("allOf") or []:
        fields = _schema_fields(part, spec, depth + 1)
        if fields is not None:
            found.append(fields)
        elif not isinstance(part, dict) or {"$ref", "oneOf", "anyOf", "allOf"} & set(part):
            return None                                           # it may have any field
        else:
            required |= {str(name) for name in part.get("required") or []}
    return {name: needed or name in required for fields in found for name, needed in fields.items()} if found else None


def _json_schema(content):
    if not isinstance(content, dict):
        return None
    for media, value in content.items():
        if "json" in str(media) and isinstance(value, dict):
            return value.get("schema")
    return None


def operation_shape(operation: dict, path_item: dict, spec: object) -> Shape:
    """What one operation of a spec takes and gives. `spec` is the SpecFile it stands in, or what that file holds."""
    here = spec if isinstance(spec, SpecFile) else SpecFile(spec)
    shape = Shape(source="the spec")
    body, there = here.follow(operation.get("requestBody"))
    if body:
        shape.body = _schema_fields(_json_schema(body.get("content")), there)
    if operation.get("requestBody") and shape.body is None:
        shape.hidden.add("body")
    query: Dict[str, bool] = {}
    for written in (path_item.get("parameters") or []) + (operation.get("parameters") or []):
        p, there = here.follow(written)
        if p is None:
            shape.hidden |= {"query", "body"}
        elif p.get("in") == "query":
            query[str(p.get("name"))] = bool(p.get("required"))
        elif p.get("in") == "body" and shape.body is None:      # Swagger 2 puts the body among the parameters
            shape.body = _schema_fields(p.get("schema"), there)
            if shape.body is None:
                shape.hidden.add("body")
    shape.query = query
    responses, listed = here.follow(operation.get("responses"))
    if operation.get("responses") and responses is None:
        shape.hidden.add("response")
    for code in ("200", "201", 200, 201) if responses else ():
        response, there = listed.follow(responses.get(code))
        schema = (_json_schema(response.get("content")) or response.get("schema")) if response else None
        fields = _schema_fields(schema, there) if schema else None
        if fields is not None:
            shape.response = sorted(fields)
            shape.hidden.discard("response")
            break
        if schema or (responses.get(code) and response is None):
            shape.hidden.add("response")
    return shape


# ── Frontend ──────────────────────────────────────────────────────────────────

_PAIRS = {"(": ")", "{": "}", "[": "]"}
# No two parts of it can match the same letters, so a quote that is never closed costs no time.
_PIECE = re.compile(r"""(?P<text>'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"|`(?:[^`\\]|\\.)*`)
                        |(?P<alone>`)|(?P<comment>(?<!:)//[^\n]*|/\*)|(?P<slash>/)|(?P<bracket>[(){}\[\]])""", re.DOTALL | re.VERBOSE)
# The words after which a text may stand. After another one, a quote is part of the words of a page: Don't, or: Press ` to stop
_BEFORE_TEXT = re.compile(r"(?<![\w$.])(?:return|case|typeof|from|import|export|in|of|else|default|throw|await|yield|as|is|extends|"
                          r"keyof|void|delete|new|do)\Z")
_REGEX = re.compile(r"/(?:[^/\\\[\n]|\\.|\[(?:[^\]\\\n]|\\.)*\])+/")
_ONE_TEXT = re.compile(r"(['\"`])((?:(?!\1)[^\\]|\\.)*)\1", re.DOTALL)
_BEFORE_REGEX = re.compile(r"(?:[(,=:\[!&|?{;]|=>|\b(?:return|typeof|case))\s*\Z")


@dataclass(frozen=True)
class Script:
    """JavaScript or TypeScript, taken apart once."""
    code: str                       # without comments; spaces stand in their place, so every line keeps its number
    texts: Tuple[Tuple[int, int], ...]   # where each text begins and ends, with its quotes
    closed: Dict[int, int]          # where a bracket opens → behind the one that closes it


@functools.lru_cache(maxsize=64)
def script(source: str) -> Script:
    whole, alone = _take_apart(source)
    # When nothing closes the last ` of a file, one of those before it stands in the words of a page.
    return _take_apart(source, page=True)[0] if alone else whole


def _in_words(source: str, start: int, page: bool) -> bool:
    """Whether the quote here is part of the words of a page: Don't, ${name}'s, and in a file with an odd one also: Press ` to stop."""
    behind = start - 1
    while page and source[start] == "`" and behind > 0 and source[behind] == " ":
        behind -= 1
    if source[start] == "`" and behind == start - 1:                 # gql`...` is code
        return False
    if source[start - 1:start] == "}":
        return True
    return behind >= 0 and source[behind].isalnum() and not _BEFORE_TEXT.search(source, max(0, behind - 12), behind + 1)


def _take_apart(source: str, page: bool = False) -> Tuple[Script, bool]:
    """A script in its parts, and whether a ` was left that nothing closes."""
    out: List[str] = []
    texts: List[Tuple[int, int]] = []
    closed: Dict[int, int] = {}
    opened: List[int] = []
    waiting = {close: 0 for close in _PAIRS.values()}
    last_end, alone = source.rfind("*/"), False
    pos = copied = 0
    while True:
        piece = _PIECE.search(source, pos)
        if piece is None:
            break
        start, pos = piece.span()
        if piece.lastgroup == "text":
            if _in_words(source, start, page):
                pos = start + 1
                continue
            texts.append((start, pos))
        elif piece.lastgroup == "alone":
            alone = True
        elif piece.lastgroup == "comment":
            if piece.group() == "/*":
                # Not in image/* or */* in the words of a page, unless another comment ends right here.
                if pos > last_end or start and start != copied and re.match(r"[\w*/]", source[start - 1]):
                    continue
                pos = source.find("*/", pos) + 2
            out += [source[copied:start], re.sub(r"[^\n]", " ", source[start:pos])]
            copied = pos
        elif piece.lastgroup == "slash":             # a division, the end of a tag, or a regular expression
            regex = _REGEX.match(source, start) if _BEFORE_REGEX.search(source, max(0, start - 40), start) else None
            pos = regex.end() if regex else pos
        elif piece.group() in _PAIRS:
            opened.append(start)
            waiting[_PAIRS[piece.group()]] += 1
        else:                                        # what was opened since and never closed is not code
            while waiting[piece.group()]:
                begin = opened.pop()
                waiting[_PAIRS[source[begin]]] -= 1
                if _PAIRS[source[begin]] == piece.group():
                    closed[begin] = pos
                    break
    return Script("".join(out + [source[copied:]]), tuple(texts), closed), alone


def _balanced(source: str, start: int) -> str:
    """The text from an opening bracket at `start` to its match, brackets included."""
    end = script(source).closed.get(start)
    return source[start:end] if end else ""


def _split_top(inner: str, separators: str) -> List[str]:
    """Split on separators that are not inside brackets or quotes."""
    parts, depth, quote, current = [], 0, "", ""
    i = 0
    while i < len(inner):
        ch = inner[i]
        if quote:
            current += ch
            if ch == "\\" and i + 1 < len(inner):
                current += inner[i + 1]
                i += 1
            elif ch == quote:
                quote = ""
        elif ch in "'\"`":
            quote = ch
            current += ch
        elif ch in _PAIRS:
            depth += 1
            current += ch
        elif ch in ")}]":
            depth -= 1
            current += ch
        elif ch in separators and depth == 0:
            parts.append(current)
            current = ""
        else:
            current += ch
        i += 1
    parts.append(current)
    return parts


_TS_TYPE = re.compile(r"\b(?:interface\s+(\w+)([^{=;]*)|type\s+(\w+)\s*=\s*)\{")


def ts_types(source: str) -> Dict[str, Tuple[Dict[str, bool], bool]]:
    """TypeScript object types in one file: name → ({field: required}, may have more fields)."""
    found: Dict[str, Tuple[Dict[str, bool], bool]] = {}
    for m in _TS_TYPE.finditer(source):
        block = _balanced(source, m.end() - 1)
        if not block:
            continue
        fields: Dict[str, bool] = {}
        extends = "extends" in (m.group(2) or "")
        tail = source[m.end() - 1 + len(block):][:3].strip()
        if m.group(3) and tail[:1] in ("&", "|"):
            extends = True   # an intersection or union: this block is not the whole type
        for part in _split_top(block[1:-1], ";,\n"):
            part = re.sub(r"//.*|/\*.*?\*/", "", part).strip()
            f = re.match(r"""^(?:readonly\s+)?(?:['"]([^'"]+)['"]|([A-Za-z_$][\w$]*))\s*(\?)?\s*:""", part)
            if f:
                fields[f.group(1) or f.group(2)] = not f.group(3)
            elif part.startswith("["):
                extends = True   # an index signature: any key is allowed
        found[m.group(1) or m.group(3)] = (fields, extends)
    return found


def resolve_body_types(call_shapes: Iterable[Shape], types: Dict[str, Tuple[Dict[str, bool], bool]]) -> None:
    for shape in call_shapes:
        if shape.body is None and shape.body_type in types:
            fields, more = types[shape.body_type]
            shape.body, shape.body_open = dict(fields), more
            shape.source = f"the frontend type `{shape.body_type}`"
            if not more:
                shape.hidden.discard("body")


def object_keys(literal: str) -> Tuple[Optional[List[str]], bool]:
    """Top-level keys of a JavaScript object literal, and whether it spreads another object."""
    if not (literal.startswith("{") and literal.endswith("}")):
        return None, False
    keys, spread = [], False
    for part in _split_top(literal[1:-1], ","):
        part = part.strip()
        if not part:
            continue
        if part.startswith("..."):
            spread = True
            continue
        m = re.match(r"""^(?:['"]([^'"]+)['"]|([A-Za-z_$][\w$]*))\s*(?::|$|\()""", part)
        if not m:
            return None, False   # a computed key or something else this reader does not follow
        keys.append(m.group(1) or m.group(2))
    return keys, spread


def arguments_of(source: str, call_start: int) -> List[str]:
    """What stands between the commas of a call: fetch('/orders', {...}) → '/orders' and {...}. Nothing when it never ends."""
    call = _balanced(source, source.find("(", call_start))
    return [part.strip() for part in _split_top(call[1:-1], ",")] if call else []


def option(literal: str, name: str) -> Optional[str]:
    """What an object literal gives under a name: of {method: 'POST', url} the method is 'POST', and the url is url."""
    for part in _split_top(literal[1:-1], ","):
        given = re.fullmatch(rf"\s*(['\"]?){name}\1\s*(?::(.*))?", part, re.DOTALL)
        if given:
            return (given.group(2) or name).strip()
    return None


def method_of(options: str) -> str:
    """The method that the options of a request ask for: GET when they name none, "" when nobody can tell."""
    if not options:
        return "GET"
    literal = _balanced(options, 0)
    method = re.sub(r"\s+as\s+\w+$", "", option(literal, "method") or "")          # 'POST' as const
    if not method:
        return "GET" if literal and not any(p.strip().startswith("...") for p in _split_top(literal[1:-1], ",")) else ""
    text = _ONE_TEXT.fullmatch(method)
    return text.group(2) if text and text.group(2).isalpha() else ""


def address_of(expression: str) -> Tuple[str, List[str]]:
    """The address that an expression makes, and the texts it is written in: '/orders/' + id + '/items' makes
    /orders/${id}/items. A value behind anything but a / may be a query, so what follows it is left out."""
    whole, texts, value = "", [], True
    for part in _split_top(expression, "+"):
        text = _ONE_TEXT.fullmatch(part.strip())
        if text:
            texts = texts + [text.group(2)] if value else texts[:-1] + [texts[-1] + text.group(2)]
            whole += text.group(2)
        elif whole:
            names = re.findall(r"[A-Za-z_$][\w$]*", re.sub(r"\.\w+\(\)\s*$", "", part))       # id.toString() is id
            known = whole.endswith("/") or "?" in whole
            whole += "${" + (names[-1] if names else "") + "}"
            if not known:
                break
        else:
            break
        value = not text
    return whole, texts


def call_shape(source: str, call_start: int, url: str, axios_method: str = "", ky: bool = False) -> Shape:
    """What one fetch(...) or axios.<method>(...) call sends. Of a client made with ky, only what the address says."""
    shape = Shape(source="the frontend")
    query = url.split("?", 1)[1].split("#", 1)[0] if "?" in url else ""
    if query and not query.startswith("${"):
        names = [p.split("=", 1)[0] for p in query.split("&") if p and not p.startswith("${")]
        if all(re.match(r"^[\w\-\[\].]+$", n) for n in names):
            shape.query = {n: True for n in names}
    if any(p.startswith("${") for p in query.split("&")) or (query and shape.query is None):
        shape.hidden.add("query")
    paren = source.find("(", call_start)
    call = _balanced(source, paren) if paren != -1 else ""
    first = re.match(r"\(\s*(['\"`])(?:\\.|(?!\1)[^\\])*\1\s*", call, re.DOTALL)
    if not first or ky:
        shape.hidden |= {"body", "query"}
        return shape
    if call[first.end()] not in ",)":                # fetch("/orders?" + parameters)
        shape.hidden.add("query")
    # A formatter may put a comma behind the last one.
    others = [part.strip() for part in _split_top(call[first.end():-1], ",")][1:]
    others = others[:-1] if others and not others[-1] else others
    literal, variable = "", ""
    if axios_method:
        sends = axios_method.lower() in ("post", "put", "patch")
        if sends and others:
            if others[0].startswith("{"):
                literal = _balanced(others[0], 0)
            else:
                variable = others[0] if re.match(r"^[A-Za-z_$][\w$]*$", others[0]) else ""
                shape.hidden |= {"body"} if others[0] not in ("null", "undefined") else set()
        for config in others[1:] if sends else others:       # axios.get(url, {params: {page}})
            options_, more = object_keys(config)
            if options_ is None or more:
                shape.hidden |= {"query"} if sends else {"query", "body"}
            elif "data" in options_ and not sends:
                shape.hidden.add("body")
            if "params" in (options_ or []):
                given = re.search(r"\bparams\s*:\s*\{", config)
                names_, more = object_keys(_balanced(config, given.end() - 1)) if given else (None, True)
                shape.query = {**(shape.query or {}), **dict.fromkeys(names_, True)} if names_ else shape.query
                shape.hidden |= {"query"} if names_ is None or more else set()
    elif others:
        options = others[0]
        m = re.search(r"\bbody\s*:\s*JSON\.stringify\(\s*", options)
        if m and options[m.end():m.end() + 1] == "{":
            literal = _balanced(options, m.end())
        else:
            variable = (re.match(r"([A-Za-z_$][\w$]*)\s*\)", options[m.end():]) or [None, ""])[1] if m else ""
            keys, spread = object_keys(options)
            if keys is None or spread or "body" in keys:
                shape.hidden.add("body")
    if variable:
        # The type that the nearest earlier declaration of that name gives it: (req: NewOrder) or const req: NewOrder.
        # One without a type counts too: req =>, ({ req }) =>, const { req } =, function add(req). Otherwise this would be
        # the type of another function's argument.
        name = r"(?<![\w$.])" + re.escape(variable)
        declared = (name + r"\s*(?:\??\s*:\s*(?P<type>[^,;)=\n]*)|(?:[^(){};=]*\}\s*)?=(?!=)|(?:[,}][^()]*)?\)\s*(?::[^=;{}]*)?=>)"
                    r"|\bfunction\b[^()]*\([^()]*" + name + r"\s*[,)]")
        types = [m.group("type") or "" for m in re.finditer(declared, source[max(0, call_start - 1500):call_start])]
        if types and re.fullmatch(r"[A-Z]\w*", types[-1].strip()):
            shape.body_type = types[-1].strip()
    if literal:
        keys, spread = object_keys(literal)
        if keys is not None:
            shape.body = {k: True for k in keys}
            shape.body_open = spread
        if keys is None or spread:
            shape.hidden.add("body")
    return shape


# ── Comparison ────────────────────────────────────────────────────────────────


@dataclass
class ShapeFinding:
    group: str
    title: str
    detail: str
    where: str = ""
    about: str = ""                  # body, query or response, see Shape.hidden
    lacks: str = ""                  # the side that does not name these fields: once it does, this is settled
    fields: Iterable[str] = ()

    def sides(self, route: str, other: str) -> List[str]:
        """What this was read from, by the names audit_diff.sights knows: frontend body(price) POST /orders."""
        fields = {self.lacks: "(" + ",".join(sorted(self.fields)) + ")"}
        return [f"{side} {self.about}{fields.get(side, '')} {route}" for side in (other, "backend")]


def _list(names: Iterable[str]) -> str:
    return ", ".join(f"`{n}`" for n in sorted(names))


def compare_spec_to_backend(name: str, spec: Shape, backend: Shape, where: str) -> List[ShapeFinding]:
    out: List[ShapeFinding] = []
    if spec.body is not None and backend.body is not None and not backend.body_open:
        required_unlisted = {f for f, req in backend.body.items() if req and f not in spec.body}
        if required_unlisted:
            out.append(ShapeFinding(
                "wrong_now", f"{name}: the backend requires {_list(required_unlisted)}, which the spec does not list",
                "A client written from the spec will be refused.", where, "body", "spec", required_unlisted))
        unknown = set(spec.body) - set(backend.body)
        if unknown and not backend.takes_more:
            out.append(ShapeFinding(
                "likely", f"{name}: the spec lists {_list(unknown)}, which the backend does not accept",
                f"The backend model `{backend.source}` has no such field, so the value is ignored or refused.",
                where, "body", "backend", unknown))
        looser = {f for f, req in backend.body.items() if req and f in spec.body and not spec.body[f]}
        if looser:
            out.append(ShapeFinding(
                "likely", f"{name}: the spec says {_list(looser)} is optional, but the backend requires it",
                "A client that leaves it out, as the spec allows, will be refused.", where, "body"))
    elif spec.body is None and "body" not in spec.hidden and backend.body and any(backend.body.values()) \
            and not backend.body_open:
        out.append(ShapeFinding(
            "likely", f"{name}: the backend takes a request body the spec does not describe",
            f"Required: {_list(f for f, req in backend.body.items() if req)}.", where, "body"))
    if spec.query is not None and backend.query is not None:
        required_unlisted = {f for f, req in backend.query.items() if req and f not in spec.query}
        if required_unlisted:
            out.append(ShapeFinding(
                "wrong_now",
                f"{name}: the backend requires the query parameter {_list(required_unlisted)}, which the spec does not list",
                "A client written from the spec will be refused.", where, "query", "spec", required_unlisted))
        unknown = set(spec.query) - set(backend.query) - backend.may_read
        if unknown and not backend.query_open:
            out.append(ShapeFinding(
                "likely", f"{name}: the spec lists the query parameter {_list(unknown)}, which the backend does not read",
                "The value is silently ignored.", where, "query", "backend", unknown))
    if spec.response is not None and backend.response is not None:
        missing = set(spec.response) - set(backend.response)
        extra = set(backend.response) - set(spec.response)
        if missing:
            out.append(ShapeFinding(
                "wrong_now", f"{name}: the spec promises {_list(missing)} in the response, which the backend does not return",
                "A client that reads it gets nothing.", where, "response", "backend", missing))
        if extra:
            out.append(ShapeFinding(
                "likely", f"{name}: the backend returns {_list(extra)}, which the spec does not mention",
                "Check that nothing private is returned by accident.", where, "response", "spec", extra))
    return out


def as_the_backend_writes(call: Shape, backend: Shape) -> Shape:
    """A request with its names as the backend writes them, for a frontend that turns cardToken into card_token on the way."""
    def plain(name: str) -> str:
        return name.replace("_", "").replace("-", "").lower()

    def renamed(sent: Optional[Dict[str, bool]], wanted: Optional[Dict[str, bool]]) -> Optional[Dict[str, bool]]:
        names = {plain(name): name for name in wanted or ()}
        return {names.get(plain(name), name): value for name, value in sent.items()} if sent is not None else None

    return replace(call, body=renamed(call.body, backend.body), query=renamed(call.query, backend.query))


def compare_frontend_to_backend(name: str, call: Shape, backend: Shape, where: str) -> List[ShapeFinding]:
    out: List[ShapeFinding] = []
    if call.body is not None and backend.body is not None and not backend.body_open:
        missing = {f for f, req in backend.body.items() if req and f not in call.body}
        if missing and not call.body_open:
            out.append(ShapeFinding(
                "wrong_now", f"{name}: the frontend does not send {_list(missing)}, which the backend requires",
                "The request will be refused.", where, "body", "frontend", missing))
        unknown = set(call.body) - set(backend.body)
        if unknown and not backend.takes_more:
            out.append(ShapeFinding(
                "likely", f"{name}: the frontend sends {_list(unknown)}, which the backend does not accept",
                f"The backend model `{backend.source}` has no such field, so what the user entered is dropped or refused.",
                where, "body", "backend", unknown))
    if call.query is not None and backend.query is not None:
        unknown = set(call.query) - set(backend.query) - backend.may_read
        if unknown and not backend.query_open:
            out.append(ShapeFinding(
                "likely", f"{name}: the frontend sends the query parameter {_list(unknown)}, which the backend does not read",
                "The value is silently ignored.", where, "query", "backend", unknown))
        # A call with no query string in its text may still add one in code, so only a query string
        # that is written out is checked for missing parameters.
        missing = {f for f, req in backend.query.items() if req and f not in call.query}
        if missing and "query" not in call.hidden:
            out.append(ShapeFinding(
    "wrong_now", f"{name}: the frontend does not send the query parameter {_list(missing)}, which the backend requires",
    "The request will be refused.", where, "query", "frontend", missing))
    return out
