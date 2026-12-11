export function badEval(userInput: string) {
  // ruleid: H-TS-009
  return eval(userInput);
}

export function safeJson(userInput: string) {
  // ok: H-TS-009
  return JSON.parse(userInput);
}

export function branchSanitize(req: any, flag: boolean) {
  let host = req.query.host;
  if (flag) {
    host = parseInt(host);
  }
  // Sanitized on only one branch -> must-sanitize preserves finding!
  // ruleid: H-TS-002
  execSync(`ping ${host}`);
}
