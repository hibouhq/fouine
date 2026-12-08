export function badCmd(req: any) {
  const { host } = req.query;
  const cmd = `ping -c 1 ${host}`;
  // ruleid: FT078
  execSync(cmd);
}

export function safeCmd() {
  // ok: FT078
  execSync("uptime");
}
