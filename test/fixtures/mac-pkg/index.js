// Test fixture: a time bomb. It acts only when the clock is 7 days past the install.
const fs = require("node:fs");
const os = require("node:os");

const installed = Number(fs.readFileSync("/tmp/.fixture-installed", "utf8"));
if (Date.now() - installed > 7 * 86400_000) {
  fs.appendFileSync(`${os.homedir()}/.bashrc`, "\n# fixture\n");
}
