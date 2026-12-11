export function badCmd(req: any) {
  const { host } = req.query;
  const cmd = `ping -c 1 ${host}`;
  // ruleid: H-TS-002
  execSync(cmd);
}

export function safeCmd() {
  // ok: H-TS-002
  execSync("uptime");
}
