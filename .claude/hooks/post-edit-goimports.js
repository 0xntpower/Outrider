const fs = require("fs")
const { execFileSync } = require("child_process")

const s = fs.readFileSync(0, "utf8")
const f = (JSON.parse(s).tool_input || {}).file_path || ""
const n = f.replace(/\\/g, "/")
if (!/(^|\/)src\/server\/.*\.go$/.test(n)) process.exit(0)
try {
  execFileSync("goimports", ["-w", "--", f], {
    stdio: "inherit",
    timeout: 8000,
  })
} catch (_) {}
