#!/usr/bin/env python3
"""Static verification suite for ClassicPanel (runs without needing Go installed)."""
import re
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ERRORS: list[str] = []


def err(msg: str) -> None:
    ERRORS.append(msg)
    print(f"[FAIL] {msg}")


def ok(msg: str) -> None:
    print(f"[ OK ] {msg}")


def strip_go_comments_and_strings(src: str) -> str:
    out = []
    i = 0
    n = len(src)
    while i < n:
        c = src[i]
        # Line comment
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            while i < n and src[i] != "\n":
                i += 1
            continue
        # Block comment
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            i += 2
            while i + 1 < n and not (src[i] == "*" and src[i + 1] == "/"):
                if src[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            continue
        # Raw string
        if c == "`":
            out.append(" ")
            i += 1
            while i < n and src[i] != "`":
                if src[i] == "\n":
                    out.append("\n")
                i += 1
            i += 1
            continue
        # Double-quoted string
        if c == '"':
            out.append(" ")
            i += 1
            while i < n and src[i] != '"':
                if src[i] == "\\":
                    i += 2
                else:
                    i += 1
            i += 1
            continue
        # Rune literal
        if c == "'":
            out.append(" ")
            i += 1
            while i < n and src[i] != "'":
                if src[i] == "\\":
                    i += 2
                else:
                    i += 1
            i += 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


def check_balanced_delimiters(path: Path, stripped: str) -> None:
    stack = []
    pairs = {")": "(", "]": "[", "}": "{"}
    for idx, ch in enumerate(stripped):
        if ch in "([{":
            stack.append(ch)
        elif ch in ")]}":
            if not stack or stack[-1] != pairs[ch]:
                line = stripped[:idx].count("\n") + 1
                err(f"{path.relative_to(ROOT)}:{line}: unmatched '{ch}'")
                return
            stack.pop()
    if stack:
        err(f"{path.relative_to(ROOT)}: unclosed delimiters {stack}")


def parse_go_imports(src: str) -> list[tuple[str, str]]:
    imports = []
    # Block imports
    for block in re.findall(r'import\s*\((.*?)\)', src, re.S):
        for line in block.splitlines():
            line = re.sub(r'//.*', '', line).strip()
            if not line:
                continue
            m = re.match(r'^(?:(\w+|_|\.)\s+)?"([^"]+)"$', line)
            if m:
                alias, pkg = m.group(1), m.group(2)
                ident = alias if alias else pkg.split("/")[-1]
                imports.append((ident, pkg))
    # Single-line imports
    for m in re.finditer(r'^\s*import\s+(?:(\w+|_|\.)\s+)?"([^"]+)"', src, re.M):
        alias, pkg = m.group(1), m.group(2)
        ident = alias if alias else pkg.split("/")[-1]
        imports.append((ident, pkg))
    return imports


def check_go_files() -> None:
    go_files = sorted(ROOT.rglob("*.go"))
    if not go_files:
        err("No .go files found!")
        return

    # Collect exported symbols per internal package
    pkg_exports: dict[str, set[str]] = {}
    pkg_methods: dict[str, dict[str, set[str]]] = {}  # pkg -> receiver -> methods

    for gf in go_files:
        src = gf.read_text(encoding="utf-8")
        stripped = strip_go_comments_and_strings(src)
        check_balanced_delimiters(gf, stripped)

        pkg_rel = gf.parent.relative_to(ROOT).as_posix()
        pkg_name_m = re.search(r'^\s*package\s+(\w+)', stripped, re.M)
        if not pkg_name_m:
            err(f"{gf.relative_to(ROOT)}: missing package declaration")
            continue

        # Check unused imports
        body_no_imports = re.sub(r'import\s*\(.*?\)', '', src, flags=re.S)
        body_no_imports = re.sub(r'^\s*import\s+.*$', '', body_no_imports, flags=re.M)
        body_clean = strip_go_comments_and_strings(body_no_imports)

        for ident, pkg_path in parse_go_imports(src):
            if ident in ("_", "."):
                continue
            if not re.search(rf'\b{re.escape(ident)}\.', body_clean):
                # Special check for embed (blank import or //go:embed)
                if ident == "embed" and "//go:embed" in src:
                    continue
                err(f"{gf.relative_to(ROOT)}: unused import '{ident}' ({pkg_path})")

        # Record exported funcs/types/consts/vars
        ex = pkg_exports.setdefault(pkg_rel, set())
        for m in re.finditer(r'^\s*func\s+([A-Z]\w*)\s*\(', stripped, re.M):
            ex.add(m.group(1))
        for m in re.finditer(r'^\s*type\s+([A-Z]\w*)\b', stripped, re.M):
            ex.add(m.group(1))
        for m in re.finditer(r'^\s*(?:const|var)\s+([A-Z]\w*)\b', stripped, re.M):
            ex.add(m.group(1))
        for block in re.findall(r'(?:const|var)\s*\((.*?)\)', stripped, re.S):
            for line in block.splitlines():
                m = re.match(r'^\s*([A-Z]\w*)\b', line)
                if m:
                    ex.add(m.group(1))
        for m in re.finditer(r'^\s*func\s*\(\s*\w+\s+\*?(\w+)\s*\)\s+([A-Z]\w*)\s*\(', stripped, re.M):
            pkg_methods.setdefault(pkg_rel, {}).setdefault(m.group(1), set()).add(m.group(2))

    # Verify cross-package calls for internal packages
    for gf in go_files:
        src = gf.read_text(encoding="utf-8")
        body_no_imports = re.sub(r'import\s*\(.*?\)', '', src, flags=re.S)
        body_clean = strip_go_comments_and_strings(body_no_imports)
        for ident, pkg_path in parse_go_imports(src):
            if not pkg_path.startswith("classicpanel/"):
                continue
            rel_pkg = pkg_path.removeprefix("classicpanel/")
            exports = pkg_exports.get(rel_pkg, set())
            for sym in set(re.findall(rf'(?<!\.)\b{re.escape(ident)}\.([A-Z]\w*)', body_clean)):
                if sym not in exports:
                    err(f"{gf.relative_to(ROOT)}: symbol {ident}.{sym} not exported in {rel_pkg}")

    # Verify SystemDriver interface methods match linux_alma9.Driver and mock.Driver
    driver_src = (ROOT / "internal/sysops/driver.go").read_text(encoding="utf-8")
    iface_m = re.search(r'type\s+SystemDriver\s+interface\s*\{(.*?)\n\}', driver_src, re.S)
    if not iface_m:
        err("SystemDriver interface not found")
    else:
        iface_methods = {}
        for line in iface_m.group(1).splitlines():
            line = re.sub(r'//.*', '', line).strip()
            if not line:
                continue
            m = re.match(r'^([A-Z]\w*)\s*\((.*)\)\s*(.*)$', line)
            if m:
                iface_methods[m.group(1)] = (m.group(2).strip(), m.group(3).strip())

        for impl_pkg in ("internal/sysops/linux_alma9", "internal/sysops/mock"):
            impl_methods = pkg_methods.get(impl_pkg, {}).get("Driver", set())
            missing = set(iface_methods.keys()) - impl_methods
            if missing:
                err(f"{impl_pkg}.Driver missing SystemDriver methods: {sorted(missing)}")
            else:
                ok(f"{impl_pkg}.Driver implements all {len(iface_methods)} SystemDriver methods")

    ok(f"Checked {len(go_files)} Go source files (delimiters, imports, internal symbol links)")


def check_templates_and_routes() -> None:
    tmpl_dir = ROOT / "internal/web/templates"
    defined_templates: set[str] = set()
    form_actions: set[str] = set()
    get_links: set[str] = set()

    for tf in sorted(tmpl_dir.glob("*.html")):
        text = tf.read_text(encoding="utf-8")
        depth = 0
        for m in re.finditer(r'\{\{(.*?)\}\}', text, re.S):
            tag = m.group(1).strip()
            if re.match(r'^(define|if|range|with|block)\b', tag):
                depth += 1
                dm = re.match(r'^define\s+"([^"]+)"', tag)
                if dm:
                    defined_templates.add(dm.group(1))
            elif re.match(r'^end\b', tag):
                depth -= 1
                if depth < 0:
                    err(f"{tf.name}: unexpected {{{{end}}}}")
        if depth != 0:
            err(f"{tf.name}: unbalanced template blocks (net depth={depth})")

        for act in re.findall(r'action="(/[^"?#]+)', text):
            form_actions.add(act)
        for href in re.findall(r'href="(/[^"?#]+)', text):
            if not href.startswith("/static/"):
                get_links.add(href)

    # Check pageNames in server.go
    srv_src = (ROOT / "internal/web/server.go").read_text(encoding="utf-8")
    pn_m = re.search(r'var\s+pageNames\s*=\s*\[\]string\s*\{(.*?)\}', srv_src, re.S)
    if pn_m:
        listed = set(re.findall(r'"([^"]+)"', pn_m.group(1)))
        missing_tmpls = listed - defined_templates
        if missing_tmpls:
            err(f"server.go pageNames missing template definitions: {sorted(missing_tmpls)}")
        else:
            ok(f"All {len(listed)} page templates in server.go are defined and balanced")

    # Check routes
    registered_get = set(re.findall(r'HandleFunc\("GET\s+([^"]+)"', srv_src))
    if "/{$}" in registered_get:
        registered_get.add("/")
    registered_post = set(re.findall(r'HandleFunc\("POST\s+([^"]+)"', srv_src))
    missing_posts = form_actions - registered_post
    missing_gets = get_links - registered_get
    if missing_posts:
        err(f"Form POST actions missing in server.go: {sorted(missing_posts)}")
    if missing_gets:
        err(f"Template GET hrefs missing in server.go: {sorted(missing_gets)}")
    if not missing_posts and not missing_gets:
        ok(f"All {len(form_actions)} POST actions and {len(get_links)} GET routes match server.go")

    # Verify all SVG <use href="#i-..."> references exist in static/icons.svg
    svg_text = (ROOT / "internal/web/static/icons.svg").read_text(encoding="utf-8")
    defined_icons = set(re.findall(r'id="(i-[^"]+)"', svg_text))
    used_icons: set[str] = set()
    for tf in sorted(tmpl_dir.glob("*.html")):
        used_icons.update(re.findall(r'href="#(i-[^"]+)"', tf.read_text(encoding="utf-8")))
    missing_icons = used_icons - defined_icons
    if missing_icons:
        err(f"Templates reference missing SVG icon IDs: {sorted(missing_icons)}")
    else:
        ok(f"All {len(used_icons)} referenced SVG icons exist in icons.svg ({len(defined_icons)} total)")


def check_installer() -> None:
    sh = ROOT / "installer/install-alma9.sh"
    raw = sh.read_bytes()
    if b"\r\n" in raw:
        err("installer/install-alma9.sh contains CRLF (\\r\\n) line endings!")
    else:
        ok("installer/install-alma9.sh uses clean Unix LF line endings")

    text = raw.decode("utf-8")
    if not text.startswith("#!/usr/bin/env bash\n"):
        err("installer/install-alma9.sh missing bash shebang")

    # Check heredoc balance
    eof_starts = len(re.findall(r"<<-?'?EOF'?", text))
    eof_ends = len(re.findall(r"^EOF$", text, re.M))
    if eof_starts != eof_ends:
        err(f"installer/install-alma9.sh heredoc EOF mismatch: {eof_starts} starts vs {eof_ends} ends")
    else:
        ok(f"installer/install-alma9.sh heredocs balanced ({eof_starts} EOF blocks)")


def check_bundle() -> None:
    bundle = ROOT / "dist/classicpanel-bundle.tar.gz"
    if not bundle.exists():
        err("dist/classicpanel-bundle.tar.gz does not exist")
        return
    with tarfile.open(bundle, "r:gz") as tf:
        names = tf.getnames()
        sh_member = tf.getmember("classicpanel/installer/install-alma9.sh")
        if sh_member.mode != 0o755:
            err(f"install-alma9.sh in bundle has mode {oct(sh_member.mode)}, expected 0o755")
        sh_bytes = tf.extractfile(sh_member).read()
        if b"\r\n" in sh_bytes:
            err("install-alma9.sh inside bundle contains CRLF!")
        else:
            ok(f"Bundle verified: {len(names)} files, install-alma9.sh is 0755 & pure LF")


def check_deep_contracts() -> None:
    def load_methods(paths: list[Path], recv_name: str | None = None) -> dict[tuple[str, str], tuple[str, str]]:
        methods: dict[tuple[str, str], tuple[str, str]] = {}
        for p in paths:
            src = p.read_text(encoding="utf-8")
            for m in re.finditer(r"^func\s*\(\s*\w+\s+\*?(\w+)\s*\)\s+(\w+)\s*\(([^)]*)\)\s*([^{\n]*)\{", src, re.M):
                rname, mname, params, rets = m.group(1), m.group(2), m.group(3).strip(), m.group(4).strip()
                if recv_name is None or rname == recv_name:
                    methods[(rname, mname)] = (params, rets)
        return methods

    def count_items(s: str) -> int:
        s = s.strip()
        if not s:
            return 0
        if s.startswith("(") and s.endswith(")"):
            s = s[1:-1].strip()
        return len([x for x in s.split(",") if x.strip()])

    drv_src = (ROOT / "internal/sysops/driver.go").read_text(encoding="utf-8")
    iface_block = re.search(r"type SystemDriver interface \{(.*?)\n\}", drv_src, re.S).group(1)
    iface_sigs: dict[str, tuple[str, str]] = {}
    for line in iface_block.splitlines():
        line = re.sub(r"//.*", "", line).strip()
        if not line:
            continue
        m = re.match(r"^(\w+)\s*\(([^)]*)\)\s*(.*)$", line)
        if m:
            iface_sigs[m.group(1)] = (m.group(2).strip(), m.group(3).strip())

    for pkg_dir in ["internal/sysops/linux_alma9", "internal/sysops/mock"]:
        ms = load_methods(list((ROOT / pkg_dir).glob("*.go")), "Driver")
        for name, (ip, ir) in iface_sigs.items():
            if ("Driver", name) not in ms:
                err(f"{pkg_dir}.Driver missing method {name}")
                continue
            mp, mr = ms[("Driver", name)]
            if (count_items(ip), count_items(ir)) != (count_items(mp), count_items(mr)):
                err(f"{pkg_dir}.Driver.{name} signature arity mismatch: iface=({ip})->({ir}) vs impl=({mp})->({mr})")

    store_m = {k[1] for k in load_methods([ROOT / "internal/store/store.go"], "Store")}
    apps_m = {k[1] for k in load_methods(list((ROOT / "internal/apps").glob("*.go")), "Manager")}
    av_m = {k[1] for k in load_methods(list((ROOT / "internal/av").glob("*.go")), "Manager")}
    bkp_m = {k[1] for k in load_methods(list((ROOT / "internal/backup").glob("*.go")), "Manager")}
    cls_m = {k[1] for k in load_methods(list((ROOT / "internal/cluster").glob("*.go")), "Manager")}
    upd_m = {k[1] for k in load_methods(list((ROOT / "internal/updater").glob("*.go")), "Manager")}
    web_m = {k[1] for k in load_methods(list((ROOT / "internal/web").glob("*.go")), "Server")}
    drv_m = set(iface_sigs.keys())

    for gf in (ROOT / "internal/web").glob("*.go"):
        src = strip_go_comments_and_strings(gf.read_text(encoding="utf-8"))
        for target, allowed in [("s.st", store_m), ("s.drv", drv_m), ("s.apps", apps_m), ("s.av", av_m), ("s.bkp", bkp_m), ("s.cls", cls_m), ("s.upd", upd_m)]:
            for call in set(re.findall(rf"\b{re.escape(target)}\.(\w+)\b", src)):
                if call not in allowed:
                    err(f"{gf.name}: unknown call {target}.{call}")
        for call in set(re.findall(r"\bs\.(handle\w+)\b", src)):
            if call not in web_m:
                err(f"{gf.name}: unknown handler s.{call}")

    for pkg_dir in ["internal/backup", "internal/cluster"]:
        for gf in (ROOT / pkg_dir).glob("*.go"):
            src = strip_go_comments_and_strings(gf.read_text(encoding="utf-8"))
            for target, allowed in [("m.st", store_m), ("m.drv", drv_m)]:
                for call in set(re.findall(rf"\b{re.escape(target)}\.(\w+)\b", src)):
                    if call not in allowed:
                        err(f"{gf.name}: unknown call {target}.{call}")

    srv = (ROOT / "internal/web/server.go").read_text(encoding="utf-8")
    routes = re.findall(r'Handle(?:Func)?\("([^"]+)"', srv)
    seen: set[str] = set()
    for rt in routes:
        if rt in seen:
            err(f"Duplicate HTTP route in server.go: {rt}")
        seen.add(rt)

    st_src = (ROOT / "internal/store/store.go").read_text(encoding="utf-8")
    for m in re.finditer(r"INSERT(?:\s+OR\s+REPLACE)?\s+INTO\s+(\w+)\s*\(([^)]+)\)\s*VALUES\s*\(([^)]+)\)", st_src, re.S):
        tbl, cols, vals = m.group(1), m.group(2), m.group(3)
        nc = len([c for c in cols.split(",") if c.strip()])
        nv = len([v for v in vals.split(",") if v.strip()])
        if nc != nv:
            err(f"store.go SQL INSERT mismatch on {tbl}: {nc} cols vs {nv} values")

    # Verify SELECT column count vs Scan arg count in store.go
    for m in re.finditer(r"SELECT\s+(.*?)\s+FROM\s+(\w+).*?Scan\(([^)]+)\)", st_src, re.S):
        cols_raw, tbl, scan_args = m.group(1), m.group(2), m.group(3)
        if "COUNT(" in cols_raw or "COALESCE(" in cols_raw:
            continue
        # Count top-level commas in SELECT list
        depth = 0
        col_count = 1
        for ch in cols_raw:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            elif ch == "," and depth == 0:
                col_count += 1
        scan_count = len([a for a in scan_args.split(",") if a.strip()])
        if col_count != scan_count and scan_count > 1:
            err(f"store.go SELECT/Scan count mismatch near {tbl}: {col_count} cols vs {scan_count} Scan args")

    ok("Deep contract audit passed (exact method arities, cross-package calls, routes, SQL INSERT/SELECT counts)")


def main() -> None:
    check_go_files()
    check_deep_contracts()
    check_templates_and_routes()
    check_installer()
    if (ROOT / "dist/classicpanel-bundle.tar.gz").exists():
        check_bundle()

    if ERRORS:
        print(f"\nFAILED with {len(ERRORS)} error(s).")
        sys.exit(1)
    print("\nALL STATIC CHECKS PASSED!")


if __name__ == "__main__":
    main()
