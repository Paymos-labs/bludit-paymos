#!/usr/bin/env bash
set -euo pipefail
shopt -s nullglob

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
PLUGIN_SLUG="paymos"
VERSION="1.0.0"
DEFAULT_OUT="${ROOT_DIR}/dist/${PLUGIN_SLUG}-${VERSION}.zip"
RAW_OUT="${1:-${DEFAULT_OUT}}"

PYTHON_BIN=""
if command -v python3 >/dev/null 2>&1; then
    PYTHON_BIN="python3"
elif command -v python >/dev/null 2>&1; then
    PYTHON_BIN="python"
else
    echo "Error: python3 or python is required to build deterministic ${PLUGIN_SLUG}-${VERSION}.zip" >&2
    exit 1
fi

# Verify metadata.json version matches VERSION before staging
META_VERSION="$("${PYTHON_BIN}" -c 'import json, sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["version"])' "${ROOT_DIR}/metadata.json")"
if [ "${META_VERSION}" != "${VERSION}" ]; then
    echo "Error: metadata.json version (${META_VERSION}) does not match script VERSION (${VERSION})" >&2
    exit 1
fi

case "${RAW_OUT}" in
    /*|[A-Za-z]:/*|[A-Za-z]:\\*)
        OUT_ZIP="${RAW_OUT}"
        ;;
    *)
        OUT_ZIP="$(pwd)/${RAW_OUT}"
        ;;
esac

OUT_DIR="$(dirname "${OUT_ZIP}")"
OUT_BASE="$(basename "${OUT_ZIP}")"
mkdir -p "${OUT_DIR}"
OUT_ZIP="$(cd "${OUT_DIR}" && pwd)/${OUT_BASE}"

reject_symlink() {
    local target="$1"
    if [ -L "${target}" ]; then
        echo "Error: refusing to package symlink: ${target}" >&2
        exit 1
    fi
}

# Reject symlinks on top-level runtime files and directories
for req in \
    "${ROOT_DIR}/plugin.php" \
    "${ROOT_DIR}/metadata.json" \
    "${ROOT_DIR}/LICENSE" \
    "${ROOT_DIR}/README.md" \
    "${ROOT_DIR}/languages" \
    "${ROOT_DIR}/src"; do
    if [ ! -e "${req}" ]; then
        echo "Error: missing required runtime asset: ${req}" >&2
        exit 1
    fi
    reject_symlink "${req}"
done

LANG_FILES=("${ROOT_DIR}"/languages/*.json)
SRC_FILES=("${ROOT_DIR}"/src/*.php)
if [ "${#LANG_FILES[@]}" -eq 0 ] || [ "${#SRC_FILES[@]}" -eq 0 ]; then
    echo "Error: languages/*.json and src/*.php must be non-empty" >&2
    exit 1
fi

for f in "${LANG_FILES[@]}" "${SRC_FILES[@]}"; do
    reject_symlink "${f}"
done

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

STAGE_DIR="${TMP_DIR}/${PLUGIN_SLUG}"
mkdir -p "${STAGE_DIR}/languages" "${STAGE_DIR}/src"

cp "${ROOT_DIR}/plugin.php" "${STAGE_DIR}/plugin.php"
cp "${ROOT_DIR}/metadata.json" "${STAGE_DIR}/metadata.json"
cp "${ROOT_DIR}/LICENSE" "${STAGE_DIR}/LICENSE"
cp "${ROOT_DIR}/README.md" "${STAGE_DIR}/README.md"

for lang_file in "${LANG_FILES[@]}"; do
    cp "${lang_file}" "${STAGE_DIR}/languages/"
done

for src_file in "${SRC_FILES[@]}"; do
    cp "${src_file}" "${STAGE_DIR}/src/"
done

rm -f "${OUT_ZIP}"

"${PYTHON_BIN}" - "${TMP_DIR}" "${PLUGIN_SLUG}" "${OUT_ZIP}" <<'PY'
import pathlib, re, sys, zipfile

tmp = pathlib.Path(sys.argv[1])
slug = sys.argv[2]
out = pathlib.Path(sys.argv[3])
fixed_dt = (2026, 12, 19, 0, 0, 0)

root_stage = tmp / slug
files = []
for path in sorted(root_stage.rglob("*")):
    if path.is_symlink():
        raise SystemExit(f"Error: symlink detected in staged directory: {path}")
    if path.is_file():
        files.append(path)

with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for dir_rel in (f"{slug}/", f"{slug}/languages/", f"{slug}/src/"):
        d_info = zipfile.ZipInfo(dir_rel, date_time=fixed_dt)
        d_info.external_attr = 0o755 << 16
        zf.writestr(d_info, b"")

    for path in files:
        rel = path.relative_to(tmp).as_posix()
        info = zipfile.ZipInfo(rel, date_time=fixed_dt)
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = 0o644 << 16
        zf.writestr(info, path.read_bytes())

# Self-verify built archive structure and zero forbidden files
required = {
    f"{slug}/plugin.php",
    f"{slug}/metadata.json",
    f"{slug}/LICENSE",
    f"{slug}/README.md",
    f"{slug}/languages/en.json",
    f"{slug}/languages/de.json",
    f"{slug}/languages/es.json",
    f"{slug}/languages/ru.json",
    f"{slug}/src/PaymosCatalog.php",
    f"{slug}/src/PaymosClient.php",
    f"{slug}/src/PaymosSecurity.php",
    f"{slug}/src/PaymosSigning.php",
    f"{slug}/src/PaymosWebhook.php",
}
forbidden_re = re.compile(
    r"(?:^|/)(?:\.env(?:\.|$)|\.git(?:/|$)|\.github(?:/|$)|\.DS_Store$|tests(?:/|$)|scripts(?:/|$)|docs(?:/|$)|dist(?:/|$))|\.(?:pem|key|zip)$",
    re.IGNORECASE,
)

with zipfile.ZipFile(out, "r") as zf:
    names = zf.namelist()
    missing = sorted(required - set(names))
    if missing:
        raise SystemExit(f"Error: missing required entries in release archive: {missing}")
    for name in names:
        if not name.startswith(f"{slug}/"):
            raise SystemExit(f"Error: entry outside {slug}/: {name}")
        if forbidden_re.search(name):
            raise SystemExit(f"Error: forbidden file/entry in release archive: {name}")
PY

echo "Built and verified deterministic Bludit plugin archive: ${OUT_ZIP}"
