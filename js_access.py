"""
js_access.py — who checks the caller in a JavaScript or TypeScript application.

A name says little: `requireAuth` may let everybody through, `verifyCsrfToken` asks for something else,
and `tenant` may refuse a stranger. So where the code of a check is part of the application it is read, and
only a check of a library is judged by its name. There are four answers, see `Verdict`:

- guard     it turns away a caller who has no right
- idle      it asks who is calling, and hands on a request of somebody who is not signed in
- nothing   it does something else: it reads the body, writes a log, counts requests
- perhaps   the source does not tell

The audit says "no check" as a fact only when nothing on the way is a `perhaps`. Like js_frameworks.py this
reads text: there is no JavaScript parser in the standard library.
"""

from __future__ import annotations

import functools
import re
from typing import Callable, Dict, FrozenSet, Iterable, List, NamedTuple, Optional, Set, Tuple

import data_access
import js_data_access
import shapes
from js_frameworks import (_DOTTED, _ENDS_A_REQUEST, _FOR_ERRORS, _HANDS_ON, _INLINE, _NAME, GUARD, IDLE, NOTHING, PERHAPS, Gate, Modules, Verdict,
                           expression_from)

# ── What a name says ──────────────────────────────────────────────────────────

_WORDS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
# What a function does that makes or ends a session, or fills in its parts. It does not ask who is calling.
_MAKES = set("create set sign generate issue make new delete destroy clear revoke invalidate hash send save store insert add update encode "
             "encrypt log logout login register refresh request write build render use init initialize reset assign grant remove end start "
             "count list map format connect".split())
_NOT_A_CHECK = set("optional maybe anonymous public storage limit limiter provider config options error csrf xsrf captcha recaptcha hcaptcha "
                   "turnstile idempotency idempotent exists exist".split())
_THE_CALLER = set("auth authenticate authenticated authentication authorize authorise authorized authorised authorization authorisation session "
                  "jwt guard protect protected".split())
_WHO = set("identity principal claims bearer".split())               # getIdentity(), and not emailIdentity()
_A_SETTING = set("secret name key age ttl lifetime duration expiry expires store path prefix url".split())     # sessionSecret()
_RIGHTS = set("access permission permissions role roles admin owner ownership membership allowed authorized scope scopes".split())
_PEOPLE = set("user login signin member account tenant workspace organization organisation team customer".split())
_SECRET_WORDS = set("signature hmac webhook secret key caller".split())
# session.commitTransaction() of Mongoose and session.run() of Neo4j ask the database, and not who is calling.
_OF_A_DATABASE = set("transaction run close execute commit abort with".split())
_OF_A_REQUEST = re.compile(r"\b(?:req|request|headers?|cookies?|ctx|context|event|c)\b")
_CALLED = re.compile(r"(?<![\w$.])(?!(?:if|for|while|switch|catch)\b)(" + _DOTTED + r")\s*(?:<[^()<>]{0,200}>)?\(")
# A function named for a part of the sign-in that is no check: authRouter, sessionStore, authErrorHandler, assignIdentity. What
# loadSession does with a stranger its name does not say.
_ANOTHER_THING = re.compile(r"(?:router|routes?|controller|store|storage|service|client|provider|config|options|settings|logger|limiter|error\w*|errors?handler|secret)$", re.IGNORECASE)
_FILLS_ONLY = set("load get fetch find read resolve attach set assign populate add init initialize deserialize extract decode parse track log count save store "
                  "session use".split())
_TOO_COMMON = set("get set has find json text then catch map filter send status next log error info warn push parse create update delete "
                  "remove save load run execute query handle handler".split())


_FROM_THE_BODY = re.compile(r"\s*\(?\s*(?:(?:req|request|ctx|c)\s*\.\s*)?(?:body|params|query|data|input|payload)\b(?!\s*\.\s*\w*token)", re.IGNORECASE)


def only_fills_in(name: str) -> bool:
    """Whether a name says that a function puts something into the request, and not that it turns anybody away: loadSession, attachUser."""
    words = [word.lower() for word in _WORDS.findall(name.rpartition(".")[2])]
    return bool(words) and (words[0] in _FILLS_ONLY or words[:2] == ["with", "session"])


def asks_who_calls(name: str, arguments: str = "") -> bool:
    """Whether the name of a function says that it looks at who is calling, or at what that caller may do."""
    parts = [[word.lower() for word in _WORDS.findall(part)] for part in re.split(r"\??\.", name)]
    last, said = parts[-1], {word for part in parts for word in part}
    if not last or last[0] in _MAKES or said & _NOT_A_CHECK or last in (["decode"], ["jwt", "decode"], ["decode", "jwt"]):
        return False                                              # jwt.decode() reads a token, and never looks whether it is a real one
    words, first = set(last), last[0]
    if last == ["with", "session"] and len(parts) > 1:
        return False                                              # client.withSession() of a database
    if last == ["session"] and len(parts) > 1 and not _OF_A_REQUEST.fullmatch(name.rpartition(".")[0].rstrip("?")) and not set(parts[-2]) & _THE_CALLER:
        return False                                              # driver.session() of a database
    if words & _THE_CALLER and last[-1] not in _A_SETTING or any(part in (["auth"], ["jwt"]) for part in parts[:-1]) \
            or ["session"] in parts[:-1] and not said & _OF_A_DATABASE:
        return True                                               # getServerSession, supabase.auth.getUser, jwt.verify
    if last[-1] in _WHO:
        return first in {"get", "require", "verify", "resolve", "current", "load", "extract", "read"}
    if "token" in words:                                          # getToken({ req }), and not getToken() of another service
        return first in {"verify", "validate", "check", "require", "decode", "authenticate"} or bool(_OF_A_REQUEST.search(arguments))
    if "user" in words and (words & {"current", "server", "signed", "logged", "request", "cookie", "cookies", "headers"}
                            or last == ["get", "user"] and (not arguments.strip() or _OF_A_REQUEST.search(arguments))):
        return True
    return (first in {"has", "check", "verify", "ensure", "require", "assert", "validate", "enforce", "is"} and bool(words & _RIGHTS)
            and last[-1] not in {"email", "name", "id", "path", "route", "page"}              # isAdminEmail(body.email)
            or first in {"require", "ensure", "enforce", "verify", "assert"} and bool(words & _PEOPLE) and not _FROM_THE_BODY.match(arguments)
            or first in {"verify", "validate", "check"} and bool(words & _SECRET_WORDS)
            or first == "can" and len(last) > 1 and last[1] != "be" or last in (["construct", "event"], ["timing", "safe", "equal"]))


# ── What code does with a stranger ────────────────────────────────────────────

# What only writes something down: console.log(session), logger.info(...), audit(who).
_WRITES_DOWN = re.compile(r"(?:\bawait\s+|\bvoid\s+)?(?<![\w$.])(?:(?:console|log|logger|analytics|telemetry|metrics)\s*\.\s*\w+|(?:log|audit|track|trace|debug)(?:[A-Z]\w*)?)\s*(?=\()")
_ABOUT_THE_CALLER = re.compile(r"user|session|auth|token|account|member|caller|role|admin|claims|cookie|secret|signature|api_?key|jwt|owner|permission|tenant|signed",
                               re.IGNORECASE)
# 401 and 403 as an answer: res.status(401), ctx.throw(403), c.text('No', 401), { status: 401 }, new UnauthorizedError().
_REFUSES = re.compile(r"\b(?:status|sendStatus|code|statusCode|writeHead)\s*[(:=]\s*40[13]\b|\(\s*40[13]\s*[,)]|,\s*40[13]\s*\)"
                      r"|\b(?:unauthori[sz]ed|unauthenticated|forbidden|not[_ ]?(?:authenticated|authori[sz]ed)|access_?denied)(?:_?(?:error|exception|response|request))?\b",
                      re.IGNORECASE)
_A_RIGHT = re.compile(r"403|forbidden|denied", re.IGNORECASE)
# What another function or server said: if (error.message === 'Unauthorized'), if (e instanceof AuthError), if (response.status === 401).
_OF_ANOTHER_ANSWER = re.compile(r"\b(?:e|err|error|ex|exception|res|resp|response|result|upstream)\s*(?:\??\.\s*(?:response\s*\??\.\s*)?(?:status|statusCode|code|message|name|type)\b|\binstanceof\b)")
# What is asked of headers or cookies: .get('sid'), .sid, ['x-api-key'], .get(NAME).
_ASKED = (r"(?:\s*(?:\??\.\s*get\s*\(|(?:\?\.)?\[|\()\s*(?:['\"](?P<named>[^'\"]+)|(?P<stands>[A-Za-z_$][\w$.]*))|\s*\??\.\s*(?!get\b|entries\b|forEach\b)(?P<prop>[\w$]+))?")
# What a request says about its caller: req.user, req.session.userId, c.get('user'), ctx.state.user, req.headers.authorization.
_REQUEST = r"(?:req|request|ctx|context|c)"
_OF_NO_CALLER = r"cart|basket|wish|csrf|xsrf|captcha|turnstile|idempoten|lang|locale|theme|flash|agent|views|visits|draft|returnto|redirect"
_STATE = (r"(?<![\w$.])(?:" + _REQUEST + r"\s*\??\.\s*(?:\w*(?:user|session|auth|account)\w*(?![\w$])(?!\s*(?:\??\.|\[\s*['\"])\s*\w*(?:" + _OF_NO_CALLER + r"))|state\s*\??\.\s*\w*(?:user|session|auth|account)\w*"
          r"|(?:signedC|c)ookies\b|headers\s*\??\.\s*authorization|get\(\s*['\"]\w*(?:user|session|auth|account|jwtPayload)\w*['\"]\s*\))"
          r"|res\s*\.\s*locals\s*\??\.\s*\w*(?:user|session|auth|account)\w*)")
_KEPT = re.compile(r"\b(?:const|let|var)\s+(" + _NAME + r"|\{[^{}=;]*\})\s*(?::[^=;]{0,100})?=\s*(?:" + _STATE + r"|(?P<whole>" + _REQUEST + r"|res\s*\.\s*locals)\s*(?=[;\n]))", re.IGNORECASE)
# The secret of a caller, as it is read. headers: { Authorization: key } sends one, and is no check.
_READS_A_SECRET = re.compile(
    r"\bheaders?\b\s*(?:\(\s*\)\s*\)?)?\s*(?:\??\.\s*get\s*\(|\[|\()\s*['\"`](?:authorization|x-api-key|stripe-signature|x-hub-signature[\w-]*|svix-signature|x-signature)['\"`]"
    r"|\bheaders\??\.authorization\b(?!\s*=[^=])|\bCRON_SECRET\b"
    r"|\bcookies\b\s*(?:\(\s*\)\s*\)?)?\s*\??\.\s*get\s*\(\s*['\"`][^'\"`]*(?:session|token|auth)", re.IGNORECASE)


# The same, wherever it is asked for, with the name of what is asked: event.locals.user, req.headers['x-api-key'], cookies().get('sid').
_HIS = re.compile(
    r"(?<![\w$.])(?:(?:" + _REQUEST + r"|event|socket|locals|state|res\s*\.\s*locals)\s*(?:\??\.\s*(?:req|request|raw|node|requestContext|handshake|context|locals|state)\s*)*"
    r"(?:\??\.\s*(?P<part>\w*(?:user|session|auth|account|jwt|principal|identity|claims|caller|oidc)\w*)(?![\w$])(?!\s*=[^=])(?:\s*(?:\??\.|(?:\?\.)?\[\s*['\"])\s*(?P<key>[\w$-]+))?"
    r"|\??\.\s*(?:headers?|cookies?|signedCookies)\b(?!\s*=[^=])" + _ASKED + r"|\??\.\s*get\s*\(\s*['\"](?P<got>[^'\"]+))"
    r"|(?:cookies|headers)(?:\s*\(\s*\)\s*\)?|(?=\s*(?:\??\.|(?:\?\.)?\[)))" + _ASKED.replace("<", "<its_") + r")|\bgetStore\s*\(", re.IGNORECASE)
_WHO_KEY = re.compile(r"auth|token|secret|signature|hmac|user|session|jwt|account|principal|identity|claims|member|login|api[-_]?key|cookie|(?:^|[-_.])(?:sid|uid|sub|key)(?:$|[-_])", re.IGNORECASE)
_A_SECRET_NAME = re.compile(r"token|secret|signature|hmac|jwt|api_?key|bearer|credential", re.IGNORECASE)
# What he writes into the address or the body of a request.
_FROM_A_FORM = re.compile(r"(?<![\w$.])(?:" + _REQUEST + r"|event)\s*\??\.\s*(?:(?:req|request)\s*\??\.\s*)?(?:body|params?|query|queries|json|formData|parseBody|valid|url|nextUrl|files?)\b"
                          r"|(?<![\w$.])(?:body|params|query|searchParams|input|payload|formData)\b")
_GETS_A_VALUE = re.compile(r"\b(?:const|let|var)\s+(" + _NAME + r"|\{[^{}=;]*\}|\[[^\[\]=;]*\])\s*(?::[^=;\n]{0,100})?=(?![=>])\s*")
_THE_WHOLE_REQUEST = re.compile(r"(?<![\w$.])(?:" + _REQUEST + r"|event|headers|cookies|session|socket)(?![\w$])(?!\s*\??[.\[(:])")
_TEXTS = re.compile(r"(['\"`])(?:(?!\1)[^\\]|\\.)*\1")
MOST_NAMES, MOST_OF_A_VALUE = 1_000, 600

MOST_IN_A_CONDITION = 4_000


def says_who(text: str) -> bool:
    """Whether code asks a request for something that says who is calling: req.user, req.get('X-API-Key'), and not req.session.cart."""
    for m in _HIS.finditer(text):
        found = m.groupdict()
        asked = found["named"] or found["its_named"] or found["got"] or found["prop"] or found["its_prop"] or ""
        words = " ".join(found[name] or "" for name in ("part", "key", "stands", "its_stands"))
        if not re.search(_OF_NO_CALLER, words + asked, re.IGNORECASE) and (not asked or _WHO_KEY.search(asked)):
            return True
    return False


@functools.lru_cache(maxsize=512)
def origins(code: str) -> Tuple[FrozenSet[str], FrozenSet[str]]:
    """The names in some code for what a request says about its caller, and for what anybody may write into a request:
    const { userId } = getAuth(req), and const { userId } = req.body."""
    his: Set[str] = set()
    written: Set[str] = set()
    for count, m in enumerate(_GETS_A_VALUE.finditer(code)):
        if count > MOST_NAMES:
            break
        value = expression_from(code[m.end():m.end() + MOST_OF_A_VALUE], 0)
        said = set(re.findall(r"(?<![\w$.])" + _NAME, _TEXTS.sub("''", value)))
        names = _names_in(m.group(1))
        if said & his or says_who(value) or any(asks_who_calls(c.group(1).replace("?", ""), shapes._balanced(value, c.end() - 1)[1:-1]) for c in _CALLED.finditer(value)):
            his.update(names)
        elif said & written or _FROM_A_FORM.search(value):
            his.update(name for name in names if _A_SECRET_NAME.search(name))                     # const { token } = req.body
            written.update(name for name in names if not _A_SECRET_NAME.search(name))
    return frozenset(his), frozenset(written - his)


def _looks_at_him(code: str, index: js_data_access.FunctionIndex, seen: Optional[Set[str]] = None) -> bool:
    """Whether a function of the application reads anything that says who is calling, by itself or in what it calls."""
    seen = set() if seen is None else seen
    if says_who(code):
        return True
    for m in _CALLED.finditer(code):
        name = m.group(1).replace("?", "")
        last = name.rpartition(".")[2]
        there = index.get(last, []) if last not in _TOO_COMMON else []
        if len(there) != 1:
            given = shapes._balanced(code, m.end() - 1)
            if asks_who_calls(name, given[1:-1]) or last not in _TOO_COMMON and _THE_WHOLE_REQUEST.search(given):
                return True
        elif last not in seen and len(seen) < 60:
            seen.add(last)
            if _looks_at_him(there[0][1], index, seen):
                return True
    return False


def _may_know_him(name: str, given: str, code: str, index: js_data_access.FunctionIndex) -> bool:
    """Whether a function that is named for a check can know who is calling: it is of a library, or it is given something that
    says it, or it reads that by itself. ensureCustomerExists(req.body.customerId) does not."""
    last = name.rpartition(".")[2]
    there = index.get(last, []) if last not in _TOO_COMMON else []
    if len(there) != 1:
        return True
    said = set(re.findall(r"(?<![\w$.])" + _NAME, _TEXTS.sub("''", given)))
    return (says_who(given) or _THE_WHOLE_REQUEST.search(given) is not None or bool(said & origins(code)[0]) or _A_SECRET_NAME.search(given) is not None
            or _looks_at_him(there[0][1], index))


def _filled(code: str) -> Tuple[str, ...]:
    """What a function puts into the request: user of req.user = user. Not what it looked up with the address or the body of the
    request: req.targetUser = await User.findById(req.params.userId) is not who is calling."""
    his, written = origins(code)
    found = []
    for m in _FILLS_IN.finditer(code):
        value = expression_from(code[m.end():m.end() + MOST_OF_A_VALUE].lstrip(" ,"), 0)
        said = set(re.findall(r"(?<![\w$.])" + _NAME, _TEXTS.sub("''", value)))
        if not (said & written or _FROM_A_FORM.search(value)) or said & his or says_who(value) or any(
                asks_who_calls(c.group(1).replace("?", ""), shapes._balanced(value, c.end() - 1)[1:-1]) for c in _CALLED.finditer(value)):
            found.append(m.group(1) or m.group(2))
    return tuple(dict.fromkeys(found))


class _If(NamedTuple):
    at: int
    asked: str          # what stands in its brackets
    then: str           # what is done when it is so
    otherwise: str      # what stands behind `else`
    end: int


def _statement(code: str, at: int) -> Tuple[str, int]:
    """One statement from here on, a whole { } included, and where it ends."""
    at = re.compile(r"\s*").match(code, at).end()                                              # type: ignore[union-attr]
    block = shapes._balanced(code, at) if code[at:at + 1] == "{" else ""
    if block:
        return block[1:-1], at + len(block)
    text = expression_from(code, at)
    end = at + len(text)
    return text, end + (code[end:end + 1] == ";")


_IF = re.compile(r"(?<![\w$.])if\s*(?=\()")


def _if_at(code: str, at: int) -> Optional[_If]:
    """The `if` that begins here, with what it does either way."""
    m = _IF.match(code, at)
    asked = shapes._balanced(code, m.end()) if m else ""
    if m is None or not asked:
        return None
    then, end = _statement(code, m.end() + len(asked))
    other = re.compile(r"\s*else\b").match(code, end)
    otherwise, end = _statement(code, other.end()) if other else ("", end)
    return _If(at, asked[1:-1][:MOST_IN_A_CONDITION], then, otherwise, end)


def _ifs(code: str) -> List[_If]:
    found: List[_If] = []
    read = 0                                                      # behind the last condition that is too long to be read
    for m in _IF.finditer(code):
        step = _if_at(code, m.start()) if m.start() >= read else None
        if step:
            found.append(step)
            if len(step.asked) >= MOST_IN_A_CONDITION:
                read = m.end() + len(shapes._balanced(code, m.end()))
    return found


@functools.lru_cache(maxsize=512)
def without_logs(code: str) -> str:
    """Code without what only writes something down, and without an `if` that does nothing else: if (error) console.error(error).
    Spaces take their place, so everything else stays where it was."""
    def blank(text: str, parts: List[Tuple[int, int]], mark: str) -> str:
        kept, at = [], 0
        for start, end in parts:
            if start >= at:
                kept += [text[at:start], mark, " " * (end - start - 1)]
                at = end
        return "".join(kept) + text[at:]

    logs = [(m.start(), m.end() + len(shapes._balanced(code, m.end()))) for m in _WRITES_DOWN.finditer(code)]
    code = blank(code, logs, "0") if logs else code
    idle = [(step.at, step.end) for step in _ifs(code) if not re.sub(r"[\s0;]", "", step.then + step.otherwise)]
    return blank(code, idle, ";") if idle else code


def _leaves(code: str) -> bool:
    """Whether the last statement of some code is a return or a throw, so that nothing behind it is reached."""
    for _ in range(20):
        flat = re.sub(r"\([^()]*\)|\{[^{}]*\}|\[[^\[\]]*\]", "", code)
        if flat == code:
            break
        code = flat
    return re.search(r"(?:^|[;\s])(?:return|throw)\b[^;]*;?\s*\Z", code) is not None


def _names_in(pattern: str) -> List[str]:
    """The names that `user`, `{ user }` or `{ user: me }` gives."""
    return re.findall(_NAME, re.sub(_NAME + r"\s*:", "", pattern))


def _lacks(asked: str, kept: Iterable[str] = ()) -> bool:
    """Whether a condition asks for somebody who is not signed in: !req.user, or !user when const user = req.user."""
    known = "|".join([_STATE, *(r"(?<![\w$.])" + re.escape(name) + r"(?![\w$])" for name in kept)])
    return re.search(r"!\s*\(?\s*(?:" + known + r")|(?:" + known + r")[\w$.?]*\s*={2,3}\s*(?:null|undefined|false|['\"]{2})", asked, re.IGNORECASE) is not None


def _about_what_he_wrote(asked: str, code: str) -> bool:
    """Whether a condition only looks at what stands in the address or the body, and at what was found with it: if (!user) return
    res.status(401), when `user` was looked up with the e-mail address of a form."""
    his, written = origins(code)
    said = set(re.findall(r"(?<![\w$.])" + _NAME, _TEXTS.sub("''", asked)))
    return bool(said & written) and not said & his and not says_who(asked) and not any(
        asks_who_calls(m.group(1).replace("?", ""), shapes._balanced(asked, m.end() - 1)[1:-1]) for m in _CALLED.finditer(asked))


def _refuses(code: str, leaving: bool = True) -> bool:
    """Whether code turns somebody away because of who is calling: it answers 401, or 403 under a condition about the caller,
    or it leaves when req.user is missing. Not when an order was shipped, and not when another server said 401. With `leaving`
    False for a function that a handler calls: its `return null` only tells the handler something."""
    conditions = _ifs(code)
    for m in _REFUSES.finditer(code):
        before = [c for c in conditions if c.at < m.start() < c.end + 200]
        asked = (before[-1].asked if before else "") + code[max(code.rfind(";", 0, m.start()), code.rfind("{", 0, m.start()), code.rfind("}", 0, m.start())) + 1:m.start()]
        if not _OF_ANOTHER_ANSWER.search(asked) and (not _A_RIGHT.search(m.group()) or not before or _ABOUT_THE_CALLER.search(asked)) \
                and not (before and _about_what_he_wrote(asked, code)):
            return True
    if not leaving:
        return False
    kept = [name for m in _KEPT.finditer(code) for name in _names_in(m.group(1)) if not m.group("whole") or _ABOUT_THE_CALLER.search(name)]
    return any(_lacks(c.asked, kept) and re.search(r"\breturn\b|\bthrow\b|\b(?:redirect|sendStatus|abort)\s*\(", c.then) for c in conditions)


# ── An answer that nobody looks at ────────────────────────────────────────────

MOST_ASKED = 200                    # no person writes a function that asks more often who is calling
# These give back nothing for somebody who is not signed in, or yes and no. They turn nobody away by themselves.
_ONLY_ANSWERS = set("get current load fetch find read resolve decode extract parse try is has can auth session".split())
_BEFORE = re.compile(r"(?:\b(?:const|let|var)\s+(?P<answer>" + _NAME + r"|\{[^=;]{1,300}\}|\[[^=;]{1,100}\])\s*(?::[^=;]{0,200})?=|(?P<again>" + _DOTTED + r")\s*=|(?P<alone>^|[;{}\n]))"
                     r"\s*(?:await\s+|void\s+)?\Z")
_GOES_ON = re.compile(r"(?:&&|\|\||[?:,(=+<>!\[]|\breturn)\s*\Z")
_MAY_REFUSE = re.compile(r"\bthrow\b|\breject\s*\(|\bredirect\s*\(|\bnotFound\s*\(", re.IGNORECASE)
_TESTED = re.compile(r"\s*(?:[=!]==?|\?(?![.?])|&&|[<>]=?|\bin\b|\binstanceof\b)")
_ANSWERS = re.compile(r"\b(?:return|throw)\b|\b(?:res|reply|ctx)\s*\.|\bredirect\b|\bnext\s*\(\s*[^)\s]|\bprocess\.exit\b")


def _refuses_itself(name: str, index: js_data_access.FunctionIndex, depth: int = 2) -> bool:
    """Whether a function that asks who is calling turns a stranger away by itself, instead of giving back nothing."""
    last = name.rpartition(".")[2]
    there = index.get(last, []) if last not in _TOO_COMMON else []
    if len(there) == 1:
        whole = there[0][1]
        code = _path_of_a_stranger(whole[1:-1] if whole.startswith("{") else whole)          # if (!token) return null;
        return bool(_MAY_REFUSE.search(code)) or _refuses(code, leaving=False) or bool(depth) and any(
            _refuses_itself(m.group(1), index, depth - 1) for m in _CALLED.finditer(code) if asks_who_calls(m.group(1)))
    words = [word.lower() for word in _WORDS.findall(last)]
    return bool(words) and words[0] not in _ONLY_ANSWERS


def _tells_who(name: str, index: js_data_access.FunctionIndex, depth: int = 2) -> bool:
    """Whether a function of the application gives back who is calling: currentAccount() with `return session?.account`. What
    that is worth shows where it is called."""
    owner, _, last = name.rpartition(".")
    there = index.get(last, [])
    if len(there) != 1 or owner and last in _TOO_COMMON:
        return False
    code, looked = there[0][1], 0
    for m in _CALLED.finditer(code):
        asked, given = m.group(1).replace("?", ""), shapes._balanced(code, m.end() - 1)
        if not (asks_who_calls(asked, given[1:-1]) or depth and asked != name and _tells_who(asked, index, depth - 1)):
            continue
        looked += 1
        if looked > MOST_ASKED:
            break
        before = _BEFORE.search(code[max(0, m.start() - 400):m.start()])
        statement = code[max(code.rfind(end, 0, m.start()) for end in ";{}") + 1:m.start()]
        if before is None and (re.match(r"\s*return\b", statement) or "return" not in code) or before and before.group("answer") and any(
                re.search(r"\breturn\b[^;]*(?<![\w$.])" + re.escape(one) + r"(?![\w$])", code[m.end():]) for one in _names_in(before.group("answer"))):
            return True
    return False


def _looked_at(code: str, names: Iterable[str], start: int = 0) -> bool:
    """Whether code does anything with an answer that may stop a stranger. `session?.user?.id` alone does not: it is undefined then."""
    steps = 0
    seen: Set[str] = set()
    wanted = set(names)
    while wanted - seen and len(seen) < 12:
        name = sorted(wanted - seen)[0]
        seen.add(name)
        for m in re.compile(r"(?<![\w$.])" + re.escape(name) + r"(?![\w$])(?P<part>(?:\s*\?\.\s*[\w$]+(?:\(\))?)*)").finditer(code, start):
            steps += 1
            if steps > 60:                                        # so many uses: one of them may look at it
                return True
            before = code[max(start, m.start() - 300):m.start()]
            if re.match(r"\s*:(?!:)", code[m.end():m.end() + 9]) and re.search(r"[{,]\s*\Z", before):
                continue                                          # { user: account }: the name of a field
            if re.search(r"\b(?:const|let|var)\s+(?:\{[^{}=;]*)?\Z", before):
                continue                                          # where it gets its name
            made = re.search(r"\b(?:const|let|var)\s+(" + _NAME + r"|\{[^{}=;]*\})\s*(?::[^=;]{0,100})?=\s*\Z", before)
            if made:                                              # const userId = session?.user?.id
                wanted |= set(_names_in(made.group(1)))
            if (not m.group("part") and not (made and re.match(r"\s*(?:\?\?|\|\||;|\n)", code[m.end():])) or _TESTED.match(code, m.end())
                    or re.search(r"!\s*\(?\s*\Z|\b(?:if|while)\s*\([^{};]*\Z", before)):
                return True
    return False


def _swallowed(code: str) -> List[range]:
    """The parts of code whose failure stops nobody: try { jwt.verify(token) } catch {}, and the code goes on behind it."""
    found = []
    for m in re.finditer(r"\btry\s*(?=\{)", code):
        tried = shapes._balanced(code, m.end())
        caught = re.compile(r"\s*catch\s*(?:\([^)]*\)\s*)?(?=\{)").match(code, m.end() + len(tried)) if tried else None
        answer = shapes._balanced(code, caught.end()) if caught else ""
        if caught and answer and not _ANSWERS.search(answer) and re.search(r"[\w$]\s*\(", code[caught.end() + len(answer):]):
            found.append(range(m.end(), m.end() + len(tried)))
    return found


def _is_async(name: str, index: js_data_access.FunctionIndex) -> bool:
    """Whether a function of the application gives a promise, as its code shows that waits for something itself."""
    last = name.rpartition(".")[2]
    there = index.get(last, []) if last not in _TOO_COMMON else []
    return len(there) == 1 and re.search(r"\bawait\b", there[0][1]) is not None


def _ignored(code: str, index: js_data_access.FunctionIndex) -> Set[int]:
    """Where code asks who is calling and does nothing with the answer: const session = await auth(); and never `session` again."""
    places, swallowed, asked = set(), _swallowed(code), 0
    for m in _CALLED.finditer(code):
        name, given = m.group(1).replace("?", ""), shapes._balanced(code, m.end() - 1)
        if not asks_who_calls(name, given[1:-1]) and not _tells_who(name, index):
            continue
        asked += 1
        if asked > MOST_ASKED:
            break
        end = m.end() - 1 + len(given)
        behind, before = code[end:end + 20], _BEFORE.search(code[max(0, m.start() - 400):m.start()])
        if name == "auth" and re.match(r"\(\s*" + _INLINE.pattern, given):      # export const POST = auth((request) => ...): it only fills in request.auth
            if not re.search(r"\.\s*auth\b|\{[^{}]*\bauth\b[^{}]*\}", given):
                places.add(m.start())
        elif before and before.group("alone") is not None and not re.search(r"\b(?:await|void)\s+\Z", before.group()) and not re.match(r"\s*\??\.", behind) \
                and _is_async(name, index):
            places.add(m.start())                                 # requireUser(req); without await: nobody waits for its answer
        elif (before is None or before.group("alone") == "\n" and _GOES_ON.search(code[:max(0, m.start() - 400) + before.start()]) or re.match(r"\s*\??[.\[]", behind)
              or not any(m.start() in part for part in swallowed) and _refuses_itself(name, index)):
            continue                                              # if (await isOwner(...)), or it refuses by itself
        elif not _looked_at(without_logs(code), _names_in(before.group("answer")) if before.group("answer") else [before.group("again")] if before.group("again") else [], end):
            places.add(m.start())
    return places


def _first_given(code: str, paren: int) -> str:
    """What a function is given first, or the beginning of it."""
    return shapes._split_top(shapes._balanced(code, paren)[1:400].rstrip(")"), ",")[0]


def checks_inside(code: str, index: js_data_access.FunctionIndex, depth: int = 2) -> List[str]:
    """What in the code of a handler looks at who is calling, also in the functions it calls."""
    ignored = _ignored(code, index)
    found: List[str] = []
    called = []
    for m in _CALLED.finditer(code):
        name = m.group(1).replace("?", "")
        if m.start() in ignored:
            continue
        called.append(name)
        # A function deeper down compares secrets for other reasons too, as one that asks whether a proxy can be trusted.
        if name not in found and not (depth < 2 and name.endswith("timingSafeEqual")) \
                and (asks_who_calls(name, _first_given(code, m.end() - 1)) and _may_know_him(name, shapes._balanced(code, m.end() - 1), code, index)
                     or depth == 2 and _tells_who(name, index)):
            found.append(name)
    clean, rest, at = without_logs(code), [], 0
    for start in sorted(ignored):                                 # what is only given to a check whose answer nobody looks at
        call = re.compile(_DOTTED + r"\s*(?:<[^()<>]{0,200}>)?").match(code, start)
        given = shapes._balanced(code, call.end()) if call else ""
        if call and given and start >= at:
            rest.append(clean[at:start])
            at = call.end() + len(given)
    if _READS_A_SECRET.search("0".join([*rest, clean[at:]])):
        found.append("reads a header or cookie of the caller")
    if depth == 2 and _refuses(code):                             # only the handler itself: a function that reports errors knows 401 too
        found.append("refuses with 401 or 403")
    if not found and depth:
        for name in dict.fromkeys(called):
            owner, _, last = name.rpartition(".")
            there = index.get(last, [])
            if len(there) == 1 and there[0][1] != code and not (owner and last in _TOO_COMMON):
                inner = checks_inside(there[0][1], index, depth - 1)
                if inner:
                    return [name]
    return found[:3]


# ── What a middleware does with a stranger ────────────────────────────────────

_TAKES_NEXT = re.compile(r"\(([^()]*\bnext\b[^()]*)\)\s*(?::[^={};]{0,200})?(?P<arrow>=>\s*)?")
_FILLS_IN = re.compile(r"\b(?:" + _REQUEST + r"|res\s*\.\s*locals|state)\s*\.\s*(" + _NAME + r")\s*=(?!=)|\b" + _REQUEST + r"\s*\.\s*set\(\s*['\"](\w+)['\"]")
# Calls that neither refuse nor fail for somebody who is not signed in. Every other call may.
_HARMLESS = set("next log error warn info debug split replace slice substring trim startswith tolowercase includes get has set header setheader cookie "
                "string number boolean date now randomuuid decode getserversession auth getsession gettoken currentuser getuser "
                "findunique findfirst findone findbyid query execute select from where eq and limit lean exec".split())
# What only somebody has who sends it: if (token) {...}, if (req.headers.authorization) {...}.
_SENT = re.compile(r"token|auth|header|cookie|session|user|jwt|bearer|api_?key|decoded|payload|account|claims|credential", re.IGNORECASE)
_A_VALUE = r"(?:await\s+)?[\w$.?\[\]'\"]+"


def _given_next(code: str) -> str:
    """The code of the function that is given `next`, in the code of a middleware, or of what makes one: (role) => (req, res, next) => {...}."""
    m = _TAKES_NEXT.search(code)
    if m is None:
        return code[1:-1] if code.startswith("{") and _HANDS_ON.search(code) else ""
    block = shapes._balanced(code, m.end()) if code[m.end():m.end() + 1] == "{" else ""
    return block[1:-1] if block else expression_from(code, m.end()) + ";" if m.group("arrow") else ""


def _path_of_a_stranger(code: str, depth: int = 0) -> str:
    """What is left of the code of a middleware when somebody calls who is not signed in and sends nothing: not what stands
    in `if (token) {...}`, and nothing behind `if (!token) return next();`."""
    kept, at = "", 0
    while at < len(code) and depth < 12:
        m = re.compile(r"(?<![\w$.])(?:if\s*(?=\()|(?P<tries>try)\s*(?=\{))|(?P<opens>\{)").search(code, at)
        if m is None:
            break
        if m.group("opens") or m.group("tries"):                  # of a callback or a catch: as it stands
            block = shapes._balanced(code, m.start("opens") if m.group("opens") else m.end())
            inner = "{" + _path_of_a_stranger(block[1:-1], depth + 1) + "}" if m.group("tries") else block
            kept += code[at:m.start()] + ("try " if m.group("tries") else "") + inner
            at = (m.start() if m.group("opens") else m.end()) + max(len(block), 1)
            continue
        step = _if_at(code, m.start())
        if step is None:
            break
        kept, end = kept + code[at:m.start()], step.end
        has = re.fullmatch(r"\s*(" + _A_VALUE + r")\s*(?:&&[^|]*)?", step.asked)
        lacks = re.fullmatch(r"\s*!\s*\(?\s*(" + _A_VALUE + r")\s*\)?\s*(?:\|\|.*)?|\s*(" + _A_VALUE + r")\s*={2,3}\s*(?:null|undefined)\s*", step.asked, re.DOTALL)
        if has and _SENT.search(has.group(1)):
            taken = step.otherwise
        elif lacks and _SENT.search(lacks.group(1) or lacks.group(2)):
            taken = step.then
        else:
            kept, at = kept + code[m.start():end], end
            continue
        taken = _path_of_a_stranger(taken, depth + 1)
        kept, at = kept + " " + taken + "; ", end
        if _leaves(taken):
            return kept
    return kept + code[at:]


def _always_next(block: str, depth: int = 0) -> bool:
    """Whether every way through these statements comes to next()."""
    inner: List[str] = []
    flat, at = "", 0
    while at < len(block):
        part = shapes._balanced(block, at) if block[at] == "{" else ""
        if part:
            inner.append(part[1:-1])
            flat, at = flat + "{" + str(len(inner) - 1) + "}", at + len(part)
        else:
            flat, at = flat + block[at], at + 1
    for m in _HANDS_ON.finditer(flat):
        before = re.sub(r"(?:\b(?:return|await|void)\s*)+\Z", "", flat[:m.start()]).rstrip()
        if before.endswith(")"):                                  # if (x) next(), or a statement without a ; behind it
            opened = next((i for i in range(len(before)) if before[i] == "(" and i + len(shapes._balanced(before, i)) == len(before)), 0)
            if not re.search(r"\b(?:if|for|while)\s*\Z", before[:opened]):
                return True
        elif not re.search(r"(?:\belse|&&|\|\||[?:(,=]|=>)\Z", before):
            return True
    if depth > 8:
        return False
    # verify(token).then(user => {...; next(); }).catch(() => next())
    told = r"\(\s*(?:async\s*)?(?:\([^()]*\)|\w+)\s*=>\s*(?:\{(\d+)\}|(next\s*\(\s*\)))\s*\)"
    for m in re.finditer(r"\.\s*then\s*" + told + r"\s*\.\s*catch\s*" + told, flat):
        if all(direct or block and _always_next(inner[int(block)], depth + 1) for block, direct in (m.groups()[:2], m.groups()[2:])):
            return True
    both = [(a, b) for a, b in re.findall(r"\btry\s*\{(\d+)\}\s*catch\s*(?:\([^)]*\)\s*)?\{(\d+)\}", flat) + re.findall(r"\{(\d+)\}\s*else\s*\{(\d+)\}", flat)]
    alone = re.findall(r"\bfinally\s*\{(\d+)\}", flat) + re.findall(r"=>\s*\{(\d+)\}\s*\)", flat)          # jwt.verify(token, KEY, (error, user) => {...})
    return (any(_always_next(inner[int(a)], depth + 1) and _always_next(inner[int(b)], depth + 1) for a, b in both)
            or any(_always_next(inner[int(a)], depth + 1) for a in alone))


def _always_throws(code: str) -> bool:
    """Whether a function throws whatever it finds: deny() does, and checkSettings() only when one is missing."""
    for step in reversed(_ifs(code)):
        code = code[:step.at] + code[step.end:]
    return re.search(r"\bthrow\b", code) is not None


# Whether something in a middleware turns a stranger away or fails for one: it does not, a function that nobody knows may, it does.
CANNOT, MAY, DOES = range(3)
_OF_JWT = re.compile(r"\b(?:jwt|jsonwebtoken)\s*\.\s*\Z")
_NEXT_FOR_ANOTHER = re.compile(r"[(,]\s*next\s*[,)]")                  # other(req, res, next): it decides


def _may_fail(code: str, index: js_data_access.FunctionIndex, depth: int) -> int:
    """CANNOT, MAY for a call that is not known, and DOES for what is seen: a function that throws, jwt.verify(token, KEY), invariant(req.user),
    rows[0].user_id."""
    worst = CANNOT
    for m in reversed(list(re.finditer(r"\btry\s*(?=\{)", code))):              # what fails in there is caught
        code = code[:m.start()] + ";" + code[m.end() + len(shapes._balanced(code, m.end())):]
    for m in reversed(list(re.finditer(r"(?:\A|[;{}\n])\s*(?=[\w$])", code))):                # and what its .catch() is told
        statement = expression_from(code, m.end())
        if re.search(r"\)\s*\.\s*catch\s*\(", statement):
            code = code[:m.end()] + code[m.end() + len(statement):]
    for m in re.finditer(r"(?<![\w$])(" + _NAME + r")\s*(?:<[^()<>]{0,200}>)?\(", code):
        name, there = m.group(1), index.get(m.group(1), [])
        if name.lower() in _HARMLESS or name in ("if", "for", "while", "switch", "catch"):
            continue
        given = shapes._balanced(code, m.end() - 1)
        if re.search(r"=>\s*\{|\bfunction\b", given):
            continue                                              # one that is given a function tells it what went wrong
        if name.lower() in ("assert", "invariant", "jwtverify") or name == "verify" and _OF_JWT.search(code[max(0, m.start() - 40):m.start()]):
            return DOES
        stops = len(there) == 1 and (re.search(r"\bthrow\b|\breject\b", there[0][1]) or _ENDS_A_REQUEST.search(there[0][1]))
        if stops and (given.strip("() \n") or _always_throws(there[0][1])):
            return DOES
        # One that is given nothing, such as checkSettings(), throws for other reasons.
        worst = max(worst, _may_fail(there[0][1], index, depth - 1) if depth and len(there) == 1 and not stops else MAY)
    if re.search(r"\]\s*\.(?!\.)|\b(?:const|let|var)\s*\{(?![^}]*\berror\b)[^}]*\}\s*=\s*await\b", code):      # { data, error } comes from one that never fails
        return DOES
    found = re.findall(r"\b(?:const|let|var)\s+(" + _NAME + r")\s*=\s*await\b", code)
    fails = any(re.search(r"(?<![\w$.])" + re.escape(name) + r"\s*\.", code)
                and not re.search(r"\(\s*" + re.escape(name) + r"\b|\b" + re.escape(name) + r"\s*(?:&&|\?(?!\.))", code) for name in found)
    return DOES if fails else worst


# await answer.json() reads what another server said, and res.status(401); alone sends nothing.
_NO_END = re.compile(r"\bawait\s+[\w$.]+\.\s*(?:json|text)\(\s*\)|\b(?:res|reply)\s*\.\s*status\(\s*\d+\s*\)\s*(?=[;}\n]|\Z)(?!\s*\.)")


def turns_strangers_away(body: str, index: js_data_access.FunctionIndex, depth: int = 2) -> int:
    """What a middleware does with a request of somebody who is not signed in. CANNOT: the way that it takes comes to next(), and
    nothing on that way is able to turn a caller away. DOES: it never comes there, or what stops it is seen. MAY: nobody can tell."""
    way = _NO_END.sub("0", _path_of_a_stranger(_TEXTS.sub("''", body)))
    fails = _may_fail(way, index, depth)
    if fails == DOES or _ENDS_A_REQUEST.search(way) or not _HANDS_ON.search(way) and not _NEXT_FOR_ANOTHER.search(way):
        return DOES
    if not _always_next(way) or re.search(r"\breturn\b(?!\s*(?:await\s+)?next\s*\(\s*\))(?!\s*;)", way):
        return MAY
    return fails


def lets_strangers_pass(body: str, index: js_data_access.FunctionIndex) -> bool:
    return turns_strangers_away(body, index) == CANNOT


_GIVEN_A_HANDLER = re.compile(r"[\s=]*(?:async\s*)?(?:function\b\s*\w*\s*)?(?:<[^>]{0,200}>\s*)?(?=\()")
_A_HANDLER = ("handler", "handle", "fn", "func", "callback", "cb", "action", "controller", "route", "inner", "wrapped")
_OPENS_A_FUNCTION = re.compile(r"(?:=>|\bfunction\b[^(){}]*\([^()]*\)|\([^()]*\)\s*(?::[^={};()]{0,200})?)\s*(?=\{)")


class Wrapped(NamedTuple):
    """How a wrapper, such as withUser = (handler) => async (request) => {...}, treats somebody who is not signed in."""
    reached: bool                   # whether the handler is called also then, with nothing before it that may refuse
    handed: Tuple[str, ...]         # what the handler is given besides the request


def what_a_wrapper_does(code: str, index: js_data_access.FunctionIndex) -> Optional[Wrapped]:
    """None for a function that calls no function it is given. Nothing is known then."""
    start = _GIVEN_A_HANDLER.match(code)
    given = shapes._balanced(code, start.end()) if start else ""
    behind = (start.end() + len(given)) if start and given else 0
    names = [name for part in shapes._split_top(given[1:-1], ",") for name in re.findall(r"^\s*(" + _NAME + ")", part)] or list(_A_HANDLER)
    calls = [m for m in re.compile(r"(?<![\w$.])(" + "|".join(map(re.escape, names)) + r")\s*(?:\.\s*(?:call|apply)\s*)?(?=\()").finditer(code, behind)]
    if not calls:
        return None
    call = re.compile(r"(?<![\w$.])" + re.escape(calls[-1].group(1)) + r"\s*(?:\.\s*(?:call|apply)\s*)?(?=\()")      # a check that is given too comes first
    inner = code[max(code.rfind("=>", behind, calls[-1].start()) + 2, behind):]
    for m in _OPENS_A_FUNCTION.finditer(code, behind):
        block = shapes._balanced(code, m.end())
        before = code[max(0, m.start() - 12):m.start()]
        if m.end() < calls[-1].start() < m.end() + len(block) and not re.search(r"\b(?:if|for|while|switch|catch)\s*\Z", before):
            inner = block[1:-1]
    if _HANDS_ON.search(inner):
        return None                                               # (isAllowed) => (req, res, next) => {...} is a middleware
    way = _path_of_a_stranger(inner)
    reached = call.search(way)
    if reached is None:
        return Wrapped(False, ())
    handed = tuple(dict.fromkeys(name for part in shapes.arguments_of(way, reached.end()) for name in re.findall(_NAME, _TEXTS.sub("", part))))
    before = re.sub(r"(?:\b(?:return|await|void|resolve)\b|\bPromise\b\s*\.|[\s(]+)+\Z", "", _NO_END.sub("0", _TEXTS.sub("''", way[:reached.start()])))
    stops = _ENDS_A_REQUEST.search(before) or re.search(r"\breturn\b|\bthrow\b", before) or _MAY_REFUSE.search(before) or _may_fail(before, index, 2)
    return Wrapped(not stops, handed)


def _names_taken(code: str) -> Tuple[List[str], str]:
    """The names that a handler gives to what it is called with, and the code behind them: (request, { params, user }) => {...}."""
    start = re.compile(r"[\s=]*(?:export\s+)?(?:default\s+)?(?:async\s*)?(?:function\b\s*\*?\s*\w*\s*)?(?=\()").match(code)
    given = shapes._balanced(code, start.end()) if start else ""
    if start is None or not given:
        return [], code
    return [name for part in shapes._split_top(given[1:-1], ",") for name in _names_in(re.sub(r"(?<=[\w}])\s*\??\s*:.*", "", part, flags=re.DOTALL) if part.strip()[:1] != "{" else part)], \
        code[start.end() + len(given):]


def looks_at_what_it_is_given(code: str, handed: Iterable[str]) -> bool:
    """Whether a handler does something that may stop a stranger with what its wrapper hands it: ({ user }) => {... user.id ...}."""
    names, rest = _names_taken(code)
    request = {"req", "request", "res", "response", "params", "props", "context", "ctx", "c", "event", "args", "body", "query", "searchParams"}
    wanted = [name for name in names if name not in request and not name.startswith("_")]
    return bool(list(handed)) and bool(wanted) and _looked_at(without_logs(rest), wanted)


def stops_without(code: str, filled: Iterable[str]) -> bool:
    """Whether code stops a stranger because of what an idle middleware did not fill in: if (!req.user), or req.user.id, which fails."""
    code = without_logs(code)
    for name in filled:
        said = (r"(?<![\w$])(?:" + _REQUEST + r"|res\s*\.\s*locals|state)\s*\.\s*" + re.escape(name) + r"(?![\w$])|\b" + _REQUEST
                + r"\s*\.\s*get\(\s*['\"]" + re.escape(name) + r"['\"]\s*\)")
        # const who = req.user ? req.user.name : 'somebody': it only chooses a value
        code = re.sub(r"(?:" + said + r")\s*\?(?![.?])\s*(?:" + said + r")(?:\s*\??\.\s*[\w$]+)*\s*:\s*(?:'[^'\n]*'|\"[^\"\n]*\"|null\b|undefined\b|false\b|\d+)", "0", code)
        if re.search(r"(?:" + said + r")(?!\s*\?\.)", code) or re.search(r"(?:!\s*\(?\s*|\bif\s*\([^{};]*)(?:" + said + ")", code):
            return True                                           # every use but ?. may stop a stranger, and ?. does in a condition
        if re.search(r"(?:" + said + r")(?:\s*\?\.\s*[\w$]+)*\s*(?:[=!]==?|\?(?![.?])|&&)", code):
            return True
        if re.search(r"\{[^{}]*(?<![\w$])" + re.escape(name) + r"(?![\w$])[^{}]*\}\s*=\s*(?:" + _REQUEST + r"|res\.locals)\b", code):
            return True                                           # const { user } = req
    return False


# ── One verdict for everything that stands in front of a handler ──────────────

# express-session and passport keep track of a visitor, and csurf asks where a form came from. They turn nobody away for who they are.
_KEEPS_TRACK = re.compile(r"(?:^|\.)(?:express|cookie)?-?_?session$|^passport\.(?:initialize|session)$|^clerkMiddleware$|^ClerkExpressWithAuth$|csrf|xsrf|csurf|bucket", re.IGNORECASE)
# What a library is told when it shall let strangers through: auth({ authRequired: false }), jwt({ credentialsRequired: false }), .unless({ path }).
_NOT_REQUIRED = re.compile(r"\b(?:\w*required|requireAuth\w*)\s*:\s*false\b|^passport\.authenticate\(\s*(?:['\"]session['\"]|['\"]anonymous['\"]|\[[^\]]*['\"]anonymous['\"])", re.IGNORECASE)
_SOMETIMES = re.compile(r"\.\s*unless\s*\(|^(?:unless|when|maybe|onlyIf|skip)\w*\s*\(", re.IGNORECASE)
# What a library does that has nothing to do with who is calling.
_SOMETHING_ELSE = re.compile(r"json|urlencoded|body|cookie-?parser|cors|multer|upload|file|valid|schema|celebrate|limit|slow|cache|etag|compress|helmet|hpp|morgan|pino|winston|log|trace|"
                             r"sentry|metrics?|prom|swagger|i18n|locale|override|favicon|static|timeout|time|request-?id|async|catch|wrap|try|parse|express|handler|controller|error|not_?found", re.IGNORECASE)
_IS_NO_FUNCTION = re.compile(r"[\d.]+|true|false|null|undefined|this|process\.env\.\w+|[A-Z][A-Z\d_]+")
# { schema, preHandler: [requireUser] }: what Fastify and Elysia run before the handler stands among the options of a route.
_RUN_BEFORE = ("onRequest", "preValidation", "preHandler", "beforeHandle")
_READS_ONLY = re.compile(r"\b(?:jwt|jsonwebtoken)\s*\.\s*decode\s*\(|\bjwt_?decode\s*\(|\bdecodeJwt\s*\(", re.IGNORECASE)
_LOOKS_IT_UP = re.compile(r"verif|introspect|getUser|findUnique|findFirst|findOne|findBy|\.query\s*\(", re.IGNORECASE)


class Handler(NamedTuple):
    """The function that answers a request."""
    file: str
    line: int
    code: str                       # "" when it was not found
    wrappers: Tuple[str, ...] = ()  # what it is wrapped in: withAuth of withAuth(async (req, res) => {...})


class Seen(NamedTuple):
    """What the source shows about who checks the caller of a route."""
    evidence: List[str]
    idle: Verdict = Verdict(NOTHING)      # a check that lets everybody through, and whose answer the handler does not look at
    perhaps: str = ""                     # what may be a check, and nobody can tell


class Checks:
    """What stands in front of the handlers of an application, judged by its code where that is here and by its name where it is not."""

    def __init__(self, modules: Modules, index: js_data_access.FunctionIndex, is_guard: Callable[[str], bool]):
        self.modules, self.index, self.named_a_check = modules, index, is_guard
        self._known: Dict[Tuple[str, str], Verdict] = {}

    def _stands_for(self, file: str, name: str) -> Optional[Tuple[str, str]]:
        """What a name was given, when it is no function: const secured = [json(), requireUser]; const onlyStaff = requireRole('staff')."""
        made = self.modules.made_of(file, name)
        at = self.modules.place(*made) if made else None
        if made is None or at is None:
            return None
        source = self.modules.sources[made[0]]
        given = re.compile(r"\s*(?::[^=;\n]{0,200}?)?=(?![=>])\s*|\s*:\s*").match(source, at)
        meaning = expression_from(source, given.end()).strip() if given else ""
        return (made[0], meaning) if meaning and meaning != name and not _INLINE.match(meaning) else None

    def each(self, file: str, parts: Iterable[str], depth: int = 0) -> List[Tuple[str, str]]:
        """The single functions of a list, as (file, expression): [json(), requireUser] and a name for such a list are taken apart."""
        found = []
        for part in parts:
            part = re.sub(r"^\.\.\.\s*", "", part.strip())
            meaning = self._stands_for(file, part) if depth < 4 and re.fullmatch(_DOTTED, part) else None
            if part.startswith("[") and depth < 4:
                found += self.each(file, shapes._split_top(part[1:-1], ","), depth + 1)
            elif part.startswith("{") and depth < 4:
                found += self.each(file, [given for name in _RUN_BEFORE for given in [shapes.option(part, name)] if given], depth + 1)
            elif meaning and meaning[1].startswith("["):
                found += self.each(*meaning[:1], shapes._split_top(meaning[1][1:-1], ","), depth + 1)
            elif part:
                found.append((file, part))
        return found

    def judge_all(self, file: str, parts: Iterable[str]) -> List[Verdict]:
        found = [self.judge(there, part) for there, part in self.each(file, parts)]
        return [verdict for verdict in dict.fromkeys(found) if verdict.kind != NOTHING]

    def judge(self, file: str, part: str, depth: int = 0) -> Verdict:
        key = (file, part)
        if key not in self._known:
            self._known[key] = Verdict(PERHAPS, part[:60])        # one that is made of itself ends here
            self._known[key] = self._judge(file, part, depth)
        return self._known[key]

    def _judge(self, file: str, part: str, depth: int) -> Verdict:
        if _FOR_ERRORS.match(part) or part[:1] in "'\"`{" or _IS_NO_FUNCTION.fullmatch(part):
            return Verdict(NOTHING)
        if _INLINE.match(part):
            return self._by_code("", part)
        called = re.match(_DOTTED, part)
        name = called.group() if called else ""
        if not called:
            return Verdict(PERHAPS, part[:60])
        given = shapes.arguments_of(part, called.end()) if part[called.end():].lstrip().startswith("(") else []
        options = [stands[1] for one in given if re.fullmatch(_NAME, one) for stands in [self._stands_for(file, one)] if stands]      # auth(config)
        if _NOT_REQUIRED.search(part) or any(_NOT_REQUIRED.search(one) for one in options if one.startswith("{")):
            return Verdict(NOTHING, name)
        meaning = self._stands_for(file, name) if depth < 4 else None
        if _SOMETIMES.search(part):
            return Verdict(PERHAPS, name)
        if meaning:
            inner = self.judge(*meaning, depth + 1)
            return inner._replace(name=name) if inner.kind != PERHAPS or not self.named_a_check(name) or only_fills_in(name) else Verdict(GUARD, name)
        code = self._found(file, name).code
        if code:
            return self._by_code(name, code)
        if _KEEPS_TRACK.search(name):
            return Verdict(NOTHING, name)
        if self.named_a_check(name):
            last = name.rpartition(".")[2]
            return Verdict(PERHAPS if _ANOTHER_THING.search(last) or only_fills_in(name) else GUARD, name)
        inside = [self.judge(there, one, depth + 1) for there, one in self.each(file, given, depth + 1)
                  if depth < 4 and re.match(_DOTTED, one) and not _IS_NO_FUNCTION.fullmatch(one)]
        wrapped = next((verdict for verdict in inside if verdict.kind in (GUARD, IDLE)), None)      # asyncHandler(requireUser)
        # What procedure.handler(...) checks was told to `procedure`, and that is not seen here.
        return wrapped or Verdict(NOTHING if _SOMETHING_ELSE.search(name) and not re.search(r"\.(?:handler?|action|mutation)$", name) else PERHAPS, name)

    def hands_on(self, file: str, part: str) -> bool:
        """Whether a function calls next(). Of a check of a library this is taken for granted."""
        name = re.match(_DOTTED, part)
        code = part if _INLINE.match(part) else self._found(file, name.group()).code if name else ""
        return bool(_HANDS_ON.search(code)) if code else any(verdict.kind == GUARD for verdict in self.judge_all(file, [part]))

    def _found(self, file: str, name: str) -> Handler:
        """Where the function of this name is made, also when no import explains the name and only one function has it."""
        made = self.modules.made_of(file, name)
        code = self.modules.code(made)
        if made and code:
            return Handler(made[0], self.modules.line(made), code)
        last = name.rpartition(".")[2]
        taken = self.modules.taken[file].get(name.partition(".")[0])
        there = self.index.get(last, []) if last not in _TOO_COMMON and not (taken and not self.modules.meant(file, taken[0])) else []
        return Handler(there[0][0], there[0][2], there[0][1]) if len(there) == 1 else Handler(file, 0, "")

    def handler(self, file: str, line: int, expression: str, depth: int = 0) -> Handler:
        """The function that an expression at this line means: one that stands there, removeOrder, orders.remove of another file,
        and what asyncHandler(...) is given."""
        expression = re.sub(r"\.bind\([^()]*\)\s*\Z", "", expression.strip())
        called = re.match(_DOTTED, expression)
        if _INLINE.match(expression) or not called:
            return Handler(file, line, expression if _INLINE.match(expression) else "")
        given = shapes.arguments_of(expression, called.end()) if expression[called.end():].lstrip().startswith("(") else []
        for one in reversed(given if depth < 4 else []):
            inner = self.handler(file, line, one, depth + 1) if re.match(_DOTTED + r"|\(", one) and not _IS_NO_FUNCTION.fullmatch(one) else None
            if inner and inner.code:
                return inner._replace(wrappers=(called.group(), *inner.wrappers))
        found = self._found(file, called.group())
        meaning = None if found.code or depth > 3 else self._stands_for(file, called.group())
        return self.handler(meaning[0], line, meaning[1], depth + 1) if meaning else found

    def look(self, file: str, before: Iterable[str], way: Iterable[Verdict], handler: Handler, made_in: str = "") -> Seen:
        """Who checks the caller of a route: what stands in front of its handler, what a request passes on the way there, and the
        handler. `made_in` is the file that wraps the handler, when it is not the one that declares the route."""
        wraps = [Verdict(IDLE, "auth", ("auth",)) if made_in and name == "auth" else verdict           # of NextAuth: it only fills in request.auth
                 for name in handler.wrappers for verdict in [self.judge(made_in or file, name)] if verdict.kind != NOTHING or made_in and name == "auth"]
        verdicts = list(dict.fromkeys([*self.judge_all(file, before), *wraps, *way]))
        inside = checks_inside(handler.code, self.index) if handler.code else []
        evidence, idle = [], Verdict(NOTHING)
        for verdict in verdicts:
            if verdict.kind == GUARD or verdict.kind in (IDLE, PERHAPS) and not verdict.why and (
                    stops_without(handler.code, verdict.fills) or verdict in wraps and looks_at_what_it_is_given(handler.code, verdict.fills)):
                evidence.append(verdict.name)
            elif verdict.kind == IDLE and idle.kind == NOTHING:
                idle = verdict
        evidence = list(dict.fromkeys(evidence or inside))[:3]
        perhaps = next((f"`{verdict.name}`" if " " not in verdict.name else verdict.name for verdict in verdicts if verdict.kind == PERHAPS), "")
        return Seen(evidence, idle, perhaps or ("the handler, whose code was not found," if not handler.code else unsure(handler.code, self.index)))

    def _by_code(self, name: str, code: str) -> Verdict:
        """What a function of the application does, by its code. `name` is "" for one that stands in place."""
        body, called = _given_next(code), name or "a function in place"
        asks = checks_inside(body or code, self.index)
        named = bool(name) and self.named_a_check(name)
        fills = _filled(code)
        asks_about = any(asks_who_calls(m.group(1).replace("?", ""), shapes._balanced(code, m.end() - 1)[1:-1]) for m in _CALLED.finditer(code))
        away = turns_strangers_away(body, self.index) if body else MAY
        if away == CANNOT:
            about = asks or named or any(_ABOUT_THE_CALLER.search(filled) for filled in fills) or _READS_A_SECRET.search(code)
            return Verdict(IDLE, called, fills) if about else Verdict(NOTHING, called)
        wraps = what_a_wrapper_does(code, self.index) if not _HANDS_ON.search(body) else None
        if wraps and wraps.reached:
            about = named or asks_about or any(_ABOUT_THE_CALLER.search(one) for one in wraps.handed)
            return Verdict(IDLE, called, (*fills, *wraps.handed)) if about else Verdict(NOTHING, called)
        if _READS_ONLY.search(code) and not _LOOKS_IT_UP.search(code):
            return Verdict(IDLE, called, (), "it reads a token without checking its signature, so that anybody can write one")
        refuses = away == DOES or bool(_MAY_REFUSE.search(code)) or _refuses(code) or bool(_ENDS_A_REQUEST.search(body))
        if asks and (named and not only_fills_in(name) or refuses or not name) or refuses and named and not only_fills_in(name) and _looks_at_him(code, self.index):
            return Verdict(GUARD, name or "a check in place")
        if body and any(_ABOUT_THE_CALLER.search(filled) for filled in fills):
            return Verdict(PERHAPS, called, fills)                # req.user = await userOf(req.cookies.sid): who knows what comes back
        return Verdict(PERHAPS if refuses or named else NOTHING, called)

    def of_the_row(self, parts: Iterable[str], file: str) -> Set[str]:
        """What the checks in front of a handler compare of the row that is asked for: isOwner, or a check that reads req.params."""
        compared: Set[str] = set()
        for there, part in self.each(file, parts):
            name = (re.match(_DOTTED, part) or re.match("", part)).group()                         # type: ignore[union-attr]
            code = part if _INLINE.match(part) else self._found(there, name).code if name else ""
            if name and data_access.GUARD_CALL.search(name) and self.judge(there, part).kind not in (IDLE, NOTHING):
                compared.add(data_access.GUARD)
            if re.search(r"\bparams\b", code):
                compared |= js_data_access.compared(code)
        return compared


def is_inline(part: str) -> bool:
    """Whether a function stands here in place, and not only its name."""
    return _INLINE.match(part) is not None


def unsure(code: str, index: js_data_access.FunctionIndex) -> str:
    """What in the code of a handler may be a check that nobody can recognise, or "": it refuses somebody, or hands the whole request on."""
    for m in _CALLED.finditer(code):
        last = m.group(1).rpartition(".")[2]
        given = [part.strip() for part in shapes.arguments_of(code, m.end() - 1)]
        if last in ("async", "function"):                         # async (request) => {...} calls nothing
            continue
        if asks_who_calls(m.group(1).replace("?", ""), ", ".join(given)) and not _may_know_him(m.group(1), ", ".join(given), code, index):
            return f"`{m.group(1)}`"                              # ensureCustomer(customerId)
        if last not in index and not asks_who_calls(m.group(1)) and any(re.fullmatch(_REQUEST, part) for part in given) and last not in ("next", "json", "log"):
            return f"`{m.group(1)}({', '.join(given)[:40]})`"
    return "its own code, which refuses some requests," if _MAY_REFUSE.search(code) or _REFUSES.search(code) else ""


def gate_of(file: str, source: str, index: js_data_access.FunctionIndex) -> Optional[Gate]:
    """The file of Next.js that sees a request before its route does, when it looks at who is calling."""
    if not re.search(r"(?:^|/)(?:middleware|proxy)\.[cm]?[jt]s$", file) or not re.search(
            r"['\"](?:next/|next-auth|next-intl|@clerk/nextjs|@/auth|\./auth)|\bNextResponse\b", source):
        return None
    if not checks_inside(source, index, depth=1) and not re.search(r"\bexport\s*\{[^}]*\bauth\b[^}]*\}|\bclerkMiddleware\b|\bwithAuth\b", source):
        return None
    matcher = re.search(r"\bmatcher\s*:\s*", source)
    given = expression_from(source, matcher.end()) if matcher else ""
    return Gate(file, tuple(text for _, text in shapes._ONE_TEXT.findall(given) if text.startswith("/")))
