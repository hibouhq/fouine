import crypto from "crypto";

export function testCases(code: string, tok: string, html: string) {
  // ruleid: H-TS-010
  const fn = new Function(code);

  const tlsBad = {
    // ruleid: H-TS-011
    rejectUnauthorized: false,
  };
  const tlsGood = {
    // ok: H-TS-011
    rejectUnauthorized: true,
  };

  // ruleid: H-TS-012
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";

  // ruleid: H-TS-014
  document.write(html);

  // ruleid: H-TS-015
  crypto.createHash("md5");
  // ok: H-TS-015
  crypto.createHash("sha256");

  // ruleid: H-TS-016
  crypto.createCipher("aes192", "secret");

  // ruleid: H-TS-017
  jwt.decode(tok);

  const jwtOpts = {
    // ruleid: H-TS-018
    algorithms: ["none"],
  };

  const spawnOpts = {
    // ruleid: H-TS-019
    shell: true,
  };

  // ruleid: H-TS-020
  cors({ origin: "*" });

  const cookieOpts = {
    // ruleid: H-TS-021
    httpOnly: false,
  };

  const el = document.createElement("div");
  // ruleid: H-TS-022
  el.innerHTML = `<p>${html}</p>`;
  // ruleid: H-TS-022
  el.innerHTML = `${code}`;
  // ok: H-TS-022
  el.textContent = `<p>${html}</p>`;
  // ok: H-TS-022
  el.innerHTML = `<p>static</p>`;

  // ruleid: H-TS-023
  const r = Math.random();

  // ruleid: H-TS-024
  vm.runInNewContext(code);

  // ruleid: H-TS-025
  window.postMessage(code, "*");
  // ok: H-TS-025
  window.postMessage(code, "https://example.com");

  // ruleid: H-TS-026
  cors({ origin: true, credentials: true });
  // ruleid: H-TS-026
  cors({ credentials: true, origin: true });
  // ok: H-TS-026
  cors({ origin: "https://app.example.invalid", credentials: true });

  const nextImageBad = {
    // ruleid: H-TS-027
    dangerouslyAllowSVG: true,
  };
  const nextImageSafe = {
    // ok: H-TS-027
    dangerouslyAllowSVG: false,
  };

  const helmetBad = {
    // ruleid: H-TS-028
    contentSecurityPolicy: false,
  };
  const helmetSafe = {
    // ok: H-TS-028
    contentSecurityPolicy: true,
  };

  // ruleid: H-TS-029
  Object.setPrototypeOf(nextImageBad, nextImageSafe);
  // ok: H-TS-029
  Object.setPrototypeOf(nextImageSafe, null);

  // ruleid: H-TS-030
  new ApolloServer({ typeDefs, introspection: true });
  // ok: H-TS-030
  new ApolloServer({ typeDefs, introspection: false });

  // ruleid: H-TS-031
  libxmljs.parseXml(code, { noent: true });
  // ok: H-TS-031
  libxmljs.parseXml(code, { noent: false });

  // ruleid: H-TS-032
  res.cookie("sid", code, { httpOnly: false, secure: true });
  // ok: H-TS-032
  res.cookie("sid", code, { httpOnly: true, secure: true });

  return { fn, tlsBad, tlsGood, jwtOpts, spawnOpts, cookieOpts, r, nextImageBad, nextImageSafe, helmetBad, helmetSafe };
}
