"""Local Python secure-default lint. No network, code execution or project imports."""
import ast
import re

_RANDOM = {"randint", "random", "randrange", "randbytes", "getrandbits", "choices", "choice", "uniform", "normalvariate"}
_SECRET = re.compile(r"token|secret|session|password|passwd|nonce|otp|csrf|reset_code|auth_code|api_key", re.I)


def _stdlib_imports(tree):
    names = {}
    rebound = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in {"random", "hashlib"}:
                    names[alias.asname or alias.name] = alias.name
        elif isinstance(node, ast.ImportFrom) and not node.level and node.module in {"random", "hashlib"}:
            for alias in node.names:
                names[alias.asname or alias.name] = f"{node.module}.{alias.name}"
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            rebound.add(node.id)
        elif isinstance(node, ast.arg):
            rebound.add(node.arg)
    return {k: v for k, v in names.items() if k not in rebound}


def _binding(call, aliases):
    func = call.func
    if isinstance(func, ast.Name):
        return aliases.get(func.id, "")
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        return aliases.get(func.value.id, "") + "." + func.attr
    return ""


def _literal(node):
    return node.value if isinstance(node, ast.Constant) else None


def _purpose(node, parents):
    """Use declared names, never the text of comments or random string literals."""
    while node in parents:
        node = parents[node]
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            return " ".join(ast.unparse(t) for t in targets)
        if isinstance(node, ast.keyword):
            return node.arg or ""
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return node.name
    return ""


def check_defaults(tree, add):
    aliases = _stdlib_imports(tree)
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    for call in ast.walk(tree):
        if not isinstance(call, ast.Call):
            continue
        binding = _binding(call, aliases)
        module, _, method = binding.partition(".")
        kwargs = {kw.arg: kw.value for kw in call.keywords}
        if module == "hashlib":
            algorithm = method
            if method == "new":
                algorithm = _literal(call.args[0] if call.args else kwargs.get("name"))
            if not isinstance(algorithm, str) or algorithm.lower().replace("-", "") not in {"md5", "sha1"}:
                continue
            if "usedforsecurity" in kwargs and _literal(kwargs["usedforsecurity"]) is not True:
                continue
            purpose = _purpose(call, parents)
            if re.search(r"checksum|etag|cache_key|dedup", purpose, re.I):
                continue
            add("py_legacy_digest", "Legacy digest with security use enabled", "high",
                "Secure defaults", "CWE-328", call.lineno,
                "A legacy digest is selected without an explicit non-security purpose.",
                "Confirm the intended use before relying on this digest for data integrity.",
                "Use a maintained integrity API appropriate to the protocol. For password storage use a password hashing library.")
        elif module == "random" and method in _RANDOM:
            if _SECRET.search(_purpose(call, parents)):
                add("py_token_rng", "Use a secure generator for authentication values", "high",
                    "Secure defaults", "CWE-330", call.lineno,
                    "A security-sensitive name uses the simulation-oriented random module.",
                    "Account recovery and session values need a secure source of randomness.",
                    "import secrets\ntoken = secrets.token_urlsafe(32)")
        elif isinstance(call.func, ast.Attribute) and call.func.attr == "set_cookie":
            if None in kwargs or any(isinstance(a, ast.Starred) for a in call.args):
                continue
            name = _literal(call.args[0] if call.args else kwargs.get("key"))
            flag = kwargs.get("secure")
            if flag is not None and _literal(flag) is not False:
                continue
            if flag is None and (len(call.args) > 6 or not isinstance(name, str) or not _SECRET.search(name)):
                continue
            add("py_cookie_secure", "Cookie lacks a secure transport requirement", "high",
                "Cookie policy", "CWE-614", call.lineno,
                "The cookie explicitly disables Secure or a sensitive cookie omits the option.",
                "Confirm the response requires HTTPS for private cookie delivery.",
                "Set secure=True and review HttpOnly and SameSite for this cookie.")
