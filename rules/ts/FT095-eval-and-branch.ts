export function badEval(userInput: string) {
  // ruleid: FT095
  return eval(userInput);
}

export function safeJson(userInput: string) {
  // ok: FT095
  return JSON.parse(userInput);
}

export function branchSanitize(req: any, flag: boolean) {
  let host = req.query.host;
  if (flag) {
    host = parseInt(host);
  }
  // Sanitized on only one branch -> must-sanitize preserves finding!
  // ruleid: FT078
  execSync(`ping ${host}`);
}
