import crypto from "crypto";

export function testCases(code: string, tok: string, html: string) {
  // ruleid: FT096
  const fn = new Function(code);

  const tlsBad = {
    // ruleid: FT295
    rejectUnauthorized: false,
  };
  const tlsGood = {
    // ok: FT295
    rejectUnauthorized: true,
  };

  // ruleid: FT296
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";

  // ruleid: FT079w
  document.write(html);

  // ruleid: FT328
  crypto.createHash("md5");
  // ok: FT328
  crypto.createHash("sha256");

  // ruleid: FT327
  crypto.createCipher("aes192", "secret");

  // ruleid: FT347
  jwt.decode(tok);

  const jwtOpts = {
    // ruleid: FT348
    algorithms: ["none"],
  };

  const spawnOpts = {
    // ruleid: FT078s
    shell: true,
  };

  // ruleid: FT942
  cors({ origin: "*" });

  const cookieOpts = {
    // ruleid: FT614
    httpOnly: false,
  };

  return { fn, tlsBad, tlsGood, jwtOpts, spawnOpts, cookieOpts };
}
