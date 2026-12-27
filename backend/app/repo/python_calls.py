"""Recognize concrete Python client and command calls without executing repository code."""

import ast

HTTP_CLIENTS = {
    "requests",
    "requests.Session",
    "httpx",
    "httpx.Client",
    "httpx.AsyncClient",
    "aiohttp.ClientSession",
}
DB_CLIENTS = {
    "sqlite3.connect",
    "sqlite3.Connection",
    "sqlite3.Cursor",
    "psycopg.connect",
    "psycopg2.connect",
    "psycopg.Connection",
    "psycopg.Cursor",
}


def inspect_calls(source: bytes) -> tuple[set[tuple[int, int]], set[int]]:
    io_calls: set[tuple[int, int]] = set()
    command_risks: set[int] = set()
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return io_calls, command_risks

    class Calls(ast.NodeVisitor):
        names: dict[str, str]

        def resolve(self, node):
            if isinstance(node, ast.Name):
                return self.names.get(node.id, "")
            if isinstance(node, ast.Attribute):
                return self.resolve(node.value) + "." + node.attr
            if isinstance(node, ast.Call):
                target = self.resolve(node.func)
                if target.endswith(".cursor") and target[:-7] in DB_CLIENTS:
                    return "sqlite3.Cursor"
                return target
            return ""

        def external(self, node):
            return any(
                self.resolve(n)
                in {
                    "sys.argv",
                    "builtins.input",
                    "flask.request.args",
                    "flask.request.form",
                    "django.http.HttpRequest.GET",
                    "starlette.requests.Request.query_params",
                    "external-input",
                }
                or (
                    isinstance(n, ast.Call)
                    and isinstance(n.func, ast.Name)
                    and n.func.id == "input"
                    and "input" not in self.names
                )
                for n in ast.walk(node)
            )

        def visit_Import(self, node):
            for alias in node.names:
                self.names[alias.asname or alias.name.split(".")[0]] = (
                    alias.name if alias.asname else alias.name.split(".")[0]
                )

        def visit_ImportFrom(self, node):
            for alias in node.names:
                self.names[alias.asname or alias.name] = f"{node.module}.{alias.name}"

        def visit_FunctionDef(self, node):
            outer = self.names
            self.names = outer.copy()
            for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs):
                self.names[arg.arg] = self.resolve(arg.annotation)
            for statement in node.body:
                self.visit(statement)
            self.names = outer

        visit_AsyncFunctionDef = visit_FunctionDef

        def visit_Assign(self, node):
            self.visit(node.value)
            value = "external-input" if self.external(node.value) else self.resolve(node.value)
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self.names[target.id] = value

        def visit_With(self, node):
            for item in node.items:
                self.visit(item.context_expr)
                if isinstance(item.optional_vars, ast.Name):
                    self.names[item.optional_vars.id] = self.resolve(item.context_expr)
            for statement in node.body:
                self.visit(statement)

        visit_AsyncWith = visit_With

        def visit_Call(self, node):
            target = self.resolve(node.func)
            client, _, method = target.rpartition(".")
            if (
                client in HTTP_CLIENTS
                and method in {"get", "post", "put", "delete", "request", "patch", "head", "stream"}
            ) or (
                client in DB_CLIENTS
                and method in {"execute", "executemany", "fetchall", "fetchone", "fetchmany"}
            ):
                io_calls.add((node.lineno, node.col_offset))
            if client == "subprocess":
                command = next(
                    (k.value for k in node.keywords if k.arg == "args"),
                    node.args[0] if node.args else None,
                )
                # A positional argument after the end-of-options marker is data.
                arguments = command.elts if isinstance(command, (ast.List, ast.Tuple)) else []
                if arguments:
                    for argument in arguments:
                        if isinstance(argument, ast.Constant) and argument.value == "--":
                            break
                        if self.external(argument):
                            command_risks.add(node.lineno)
                            break
                elif command and self.external(command):
                    command_risks.add(node.lineno)
            self.generic_visit(node)

    visitor = Calls()
    visitor.names = {}
    visitor.visit(tree)
    return io_calls, command_risks
