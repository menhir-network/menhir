#!/bin/sh
# Class rule (MNH-52): production code keeps SLH-DSA secrets and their plaintext or decrypted copies in secure memory
# (CKeyingMaterial, SecureString, secure_unique_ptr, SLHSecretKey). A plain std::vector<unsigned char>, or a std::array of SECRET_KEY_SIZE bytes, declared under
# a secret-like name is a hit. It is explained when (a) the same file wipes that variable with a CleanseOnExit guard, or
# (b) its path:line is listed with a reason in contrib/menhir/check-secret-copies.allow (ciphertext, not a secret).
# A moved or edited site changes its line: re-review it and update the allowlist.
# Class rule (MNH-60): in src/crypto/mlkem.cpp every local of a secret-capable type (Poly, Vec, Mat, B32, B64, SHAKE,
# SHA3 or a std::array of unsigned char or unsigned) is wiped with memory_cleanse before each return of its function,
# after the last line that names it (MNH-60.1), or is allowlisted by file:function:name as public. A returned value is
# wiped by its caller. The python block below does the parse; check_mlkem_select.py checks the machine code of the select.
# Limits of the python block (MNH-60.1), all source order inside one function body, no control flow:
#  - a use inside a loop that is textually before the cleanse but runs after it on a later iteration, e.g.
#    `for (...) { if (i > 0) use(t); memory_cleanse(t); }`, is not seen;
#  - a cleanse and a use on the same line are not ordered (the cleanse line is not counted as a use);
#  - a wipe done by a helper, or a read through an alias or pointer, is not seen.
# usage: contrib/menhir/check-secret-copies.sh   exit 0: every hit explained; exit 1: unexplained hits printed
# CHECK_SECRET_COPIES_SOURCE=<path> checks another file than src/crypto/mlkem.cpp (the fixtures of
# contrib/menhir/test-secret-copies.sh).
export LC_ALL=C.UTF-8
set -eu
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
allow="$root/contrib/menhir/check-secret-copies.allow"
src=${CHECK_SECRET_COPIES_SOURCE:-src/crypto/mlkem.cpp}
hits=$(git -C "$root" grep -nE '(std::vector<unsigned char>|std::array<unsigned char, [A-Za-z_:]*SECRET_KEY_SIZE>)[[:space:]]+[A-Za-z_]*(plain|secret|seckey|decrypt|_sk|sk_)[A-Za-z_]*[[:space:]]*[{(=;]' \
    -- src ':!src/test' ':!src/wallet/test' ':!src/bench' | grep -v crypted || true)
fails=0
explained=0
if [ -n "$hits" ]; then
    while IFS= read -r hit; do
        [ -n "$hit" ] || continue
        file=${hit%%:*}
        rest=${hit#*:}
        lno=${rest%%:*}
        content=${rest#*:}
        if awk -v k="$file:$lno" '$1 == k { found = 1 } END { exit !found }' "$allow"; then
            explained=$((explained + 1))
            continue
        fi
        name=$(printf '%s\n' "$content" | sed -n -E 's/.*(std::vector<unsigned char>|std::array<unsigned char, [A-Za-z_:]*SECRET_KEY_SIZE>)[[:space:]]+([A-Za-z_][A-Za-z_]*).*/\2/p')
        if grep -qE "CleanseOnExit [A-Za-z_]+[{(]${name}[})]" "$root/$file"; then
            explained=$((explained + 1))
            continue
        fi
        echo "UNEXPLAINED $hit"
        fails=$((fails + 1))
    done <<EOF
$hits
EOF
fi
mlkem_fails=0
if ! python3 - "$root" "$src" <<'PY'
import os
import re
import sys

root = sys.argv[1]
path = sys.argv[2]
allow = set()
with open(root + '/contrib/menhir/check-secret-copies.allow', encoding='utf-8') as f:
    for raw in f:
        fields = raw.split()
        if fields and not fields[0].startswith('#'):
            allow.add(fields[0])
with open(os.path.join(root, path), encoding='utf-8') as f:
    lines = f.read().split('\n')
DECL = re.compile(r'^\s{4,}(?:const\s+)?(Poly|Vec(?:<\w+>)?|Mat(?:<\w+>)?|B32|B64|SHAKE128|SHAKE256|SHA3_256|SHA3_512|'
                  r'std::array<unsigned char,\s*\w+>|std::array<unsigned,\s*\w+>)\s+(\S.*);\s*$')
RET = re.compile(r'^\s*return\b\s*([^;]*);')


def declared_names(rest):
    pieces, depth, cur = [], 0, ''
    for ch in rest:
        if ch in '({[':
            depth += 1
        elif ch in ')}]':
            depth -= 1
        if ch == ',' and depth == 0:
            pieces.append(cur)
            cur = ''
        else:
            cur += ch
    pieces.append(cur)
    return [m.group(1) for m in (re.match(r'\s*([A-Za-z_]\w*)', p) for p in pieces) if m]


# A function body is the block between a column-0 brace and the next column-0 brace, except namespace blocks.
# Its name is taken from the column-0 line that starts the signature.
funcs = []
i = 1
while i < len(lines):
    if lines[i] == '{' and not lines[i - 1].startswith('namespace'):
        j = i + 1
        while j < len(lines) and lines[j] != '}':
            j += 1
        k = i - 1
        while k > 0 and not (lines[k][:1] not in ' \t' and '(' in lines[k]):
            k -= 1
        name = re.search(r'(\w+)\(', lines[k]).group(1)
        funcs.append((name, i + 1, j))
        i = j + 1
    else:
        i += 1

problems = []
explained = 0
for func, start, end in funcs:
    decls = []
    for k in range(start, end):
        m = DECL.match(lines[k])
        if m:
            decls += [(k + 1, nm) for nm in declared_names(m.group(2))]
    rets = []
    for k in range(start, end):
        m = RET.match(lines[k])
        if m:
            value = m.group(1).strip()
            rets.append((k + 1, value if re.fullmatch(r'\w+', value) else None))
    cleanses = {}
    for k in range(start, end):
        if 'memory_cleanse(' in lines[k]:
            for _, nm in decls:
                if re.search(r'\b%s\b' % re.escape(nm), lines[k]):
                    cleanses.setdefault(nm, []).append(k + 1)
    returned = {v for _, v in rets if v}
    public = {(ln, nm) for ln, nm in decls if f'{path}:{func}:{nm}' in allow}
    explained += len(public)
    for ln, nm in decls:
        if (ln, nm) in public or nm in returned:
            continue
        if not cleanses.get(nm):
            problems.append(f'{path}:{ln}: {nm} is a temporary of secret-capable type with no memory_cleanse in {func}')
    for rln, value in rets:
        for ln, nm in decls:
            if ln >= rln or value == nm or (ln, nm) in public:
                continue
            if not any(c < rln for c in cleanses.get(nm, [])):
                problems.append(f'{path}:{ln}: {nm} is not wiped before the return at {path}:{rln} in {func}')
                continue
            # The wipe must follow the last line that names the variable before this return (MNH-60.1 F3).
            touches = [k + 1 for k in range(start, rln)
                       if re.search(r'\b%s\b' % re.escape(nm), lines[k]) and 'memory_cleanse(' not in lines[k]]
            last = max(touches, default=0)
            if not any(last < c < rln for c in cleanses.get(nm, [])):
                problems.append(f'{path}:{last}: {nm} is named after its last wipe before the return at {path}:{rln} in {func}')
for p in problems:
    print('UNEXPLAINED ' + p)
if problems:
    print(f'FAIL: {len(problems)} temporary(ies) of {path} not wiped before return (fix the cleanse, or allowlist a public one)')
    sys.exit(1)
print(f'OK: every secret-capable temporary of {path} is wiped before each return ({explained} public site(s) allowlisted)')
PY
then
    mlkem_fails=1
fi
if [ "$mlkem_fails" -ne 0 ]; then
    exit 1
fi
if [ "$fails" -ne 0 ]; then
    echo "FAIL: $fails plain copy site(s) of a secret-like name without a CleanseOnExit guard or allowlist entry"
    exit 1
fi
echo "OK: every plain std::vector of a secret-like name is wiped on exit or allowlisted ($explained site(s))"
