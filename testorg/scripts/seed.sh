#!/usr/bin/env bash
# Create or reuse scratch org alias sfsec-scratch, deploy the insecure metadata,
# and scan it. Talks only to Dev Hub alias DeveloperSF and alias sfsec-scratch.
# Does not change the default org. Does not print usernames, emails, or org ids.
set -euo pipefail

ORG="sfsec-scratch"
HUB="DeveloperSF"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REPO="$(cd "$ROOT/.." && pwd)"
SFSEC="${REPO}/.venv/bin/sfsec"
REPORTS="${REPO}/reports/scratch"

scrub() {
  local file="$1"
  "${REPO}/.venv/bin/python" - "$file" <<'PY'
import re
import sys
from pathlib import Path

text = Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
text = re.sub(r"https?://\S+", "[url]", text)
text = re.sub(r"[\w.+-]+@[\w.-]+", "[redacted]", text)
text = re.sub(r"\b00D[A-Za-z0-9]{12,18}\b", "[org]", text)
text = re.sub(r"\b005[A-Za-z0-9]{12,18}\b", "[user]", text)
text = re.sub(r"\b[a-z0-9-]+\.(my\.)?salesforce\.com\b", "[host]", text)
lines = [line for line in text.splitlines() if line.strip()]
print("\n".join(lines[-40:]))
PY
}

try_create() {
  local def="$1"
  local log
  log="$(mktemp)"
  echo "creating ${ORG} from ${def}"
  if sf org create scratch \
    --target-dev-hub "${HUB}" \
    --alias "${ORG}" \
    --definition-file "${def}" \
    --duration-days 7 \
    --no-ancestors \
    --wait 20 \
    >"${log}" 2>&1; then
    rm -f "${log}"
    echo "created ${ORG} from ${def}"
    return 0
  fi
  echo "create failed for ${def}"
  scrub "${log}"
  if grep -E -i -q "already|in use|duplicate|taken" "${log}"; then
    echo "removing alias ${ORG} left by a failed or expired scratch org"
    sf org delete scratch --target-org sfsec-scratch --no-prompt >"${log}.del" 2>&1 || scrub "${log}.del"
    rm -f "${log}.del"
    if sf org create scratch \
      --target-dev-hub "${HUB}" \
      --alias "${ORG}" \
      --definition-file "${def}" \
      --duration-days 7 \
      --no-ancestors \
      --wait 20 \
      >"${log}" 2>&1; then
      rm -f "${log}"
      echo "created ${ORG} from ${def} after clearing the alias"
      return 0
    fi
    echo "create failed again for ${def}"
    scrub "${log}"
  fi
  rm -f "${log}"
  return 1
}

cd "${ROOT}"

if sf org display --target-org "${ORG}" --json >/dev/null 2>&1; then
  echo "reusing active scratch org alias ${ORG}"
else
  created=""
  for def in \
    config/project-scratch-def.json \
    config/project-scratch-def-nofeatures.json \
    config/project-scratch-def-min.json
  do
    if try_create "${def}"; then
      created="${def}"
      break
    fi
  done
  if [[ -z "${created}" ]]; then
    echo "could not create ${ORG}"
    exit 1
  fi
fi

echo "deploying force-app to ${ORG}"
sf project deploy start --target-org "${ORG}" --source-dir force-app --wait 20

echo "assigning SFSEC_Vuln_Superuser to the scratch admin"
sf org assign permset --name SFSEC_Vuln_Superuser --target-org "${ORG}" || echo "permset assign to admin returned non-zero; continuing"

extra=0
for alias in sfsec-vuln-1 sfsec-vuln-2; do
  if sf org create user --target-org "${ORG}" --set-alias "${alias}" --json >/dev/null 2>&1; then
    if sf org assign permset --name SFSEC_Vuln_Superuser --target-org "${ORG}" --on-behalf-of "${alias}" >/dev/null 2>&1; then
      extra=$((extra + 1))
    else
      echo "created a user but could not assign the permset"
    fi
  else
    echo "stopped creating extra users after ${extra}"
    break
  fi
done
echo "extra users with SFSEC_Vuln_Superuser: ${extra}"

echo "experience cloud site is best effort and capped at 180 seconds"
"${REPO}/.venv/bin/python" - <<'PY' || true
import subprocess
import sys

cmd = [
    "sf",
    "community",
    "create",
    "--name",
    "SFSEC Vuln",
    "--template-name",
    "Build Your Own (LWR)",
    "--url-path-prefix",
    "sfsecvuln",
    "--target-org",
    "sfsec-scratch",
    "templateParams.AuthenticationType=AUTHENTICATED_WITH_PUBLIC_ACCESS_ENABLED",
]
try:
    completed = subprocess.run(cmd, check=False, timeout=180, capture_output=True, text=True)
except subprocess.TimeoutExpired:
    print("SKIP experience cloud: timed out")
    sys.exit(0)
if completed.returncode == 0:
    print("experience cloud site create returned 0")
else:
    print(f"SKIP experience cloud: exit {completed.returncode}")
PY

mkdir -p "${REPORTS}"
echo "running sfsec doctor"
"${SFSEC}" doctor --target-org "${ORG}"

echo "running sfsec scan"
set +e
"${SFSEC}" scan \
  --target-org "${ORG}" \
  --out "${REPORTS}" \
  --format console,json,html,sarif,csv,md
scan_status=$?
set -e
if [[ "${scan_status}" -ne 0 && "${scan_status}" -ne 1 ]]; then
  echo "scan failed with exit ${scan_status}"
  exit "${scan_status}"
fi
echo "scan exit ${scan_status} (1 means unsuppressed findings at or above the default high threshold)"
echo "scratch org alias: ${ORG}"
echo "reports: ${REPORTS}"
