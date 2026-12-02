const fs = require("fs")
const path = require("path")
const { execSync } = require("child_process")

const s = fs.readFileSync(0, "utf8")
const f = (JSON.parse(s).tool_input || {}).file_path || ""
const n = f.replace(/\\/g, "/")
if (!/\.(tsx?|jsx?|css|json)$/.test(n)) process.exit(0)
const m = /^(.*\/)?src\/web\//.exec(n)
if (!m) process.exit(0)

// node_modules lives in a Docker volume the host never sees, so npx fetches
// biome. Without the version the gate pins, it would take the newest release.
// One command string, since npx is a .cmd script on Windows and needs a shell.
const root = m[1] || "."
const web = path.join(root, "src/web")
try {
  const pins = fs.readFileSync(path.join(root, "tools/make/tool-versions.env"), "utf8")
  const v = /^BIOME_VERSION=(\S+)/m.exec(pins)
  if (!v) process.exit(0)
  const file = path.relative(web, f).split(path.sep).join("/")
  execSync(`npx --yes @biomejs/biome@${v[1]} check --write -- "${file}"`, {
    cwd: web,
    stdio: "inherit",
    timeout: 25000,
  })
} catch (_) {}
