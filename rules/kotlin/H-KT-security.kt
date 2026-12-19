import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Random

fun checkKotlin(cmd: String, settings: Any, zis: java.util.zip.ZipInputStream) {
    // ruleid: H-KT-007
    val md5 = MessageDigest.getInstance("MD5")
    // ruleid: H-KT-007
    val sha1 = MessageDigest.getInstance("SHA-1")
    // ok: H-KT-007
    val sha256 = MessageDigest.getInstance("SHA-256")

    // ruleid: H-KT-008
    Runtime.getRuntime().exec(cmd)

    // ruleid: H-KT-009
    val r1 = java.util.Random(123L)
    // ruleid: H-KT-009
    val r2 = Random()
    // ok: H-KT-009
    val sr = SecureRandom()

    // ruleid: H-KT-010
    javaScriptEnabled = true
    // ok: H-KT-010
    javaScriptEnabled = false
    // ruleid: H-KT-010
    setJavaScriptEnabled(true)
    // ok: H-KT-010
    setJavaScriptEnabled(false)

    // ruleid: H-KT-011
    anyHost()
    // ok: H-KT-011
    allowHost("app.example.invalid")

    // ruleid: H-KT-012
    val hv1 = HostnameVerifier { _, _ -> true }
    // ruleid: H-KT-012
    val hv2 = ALLOW_ALL_HOSTNAME_VERIFIER
    // ok: H-KT-012
    val hv3 = HostnameVerifier { host, session -> host == session.peerHost }

    // ruleid: H-KT-013
    allowUniversalAccessFromFileURLs = true
    // ruleid: H-KT-013
    setAllowFileAccessFromFileURLs(true)
    // ok: H-KT-013
    allowUniversalAccessFromFileURLs = false

    // ruleid: H-KT-014
    webView.addJavascriptInterface(bridge, "App")

    // ruleid: H-KT-015
    val m1 = MODE_WORLD_READABLE
    // ruleid: H-KT-015
    val m2 = Context.MODE_WORLD_WRITEABLE
    // ok: H-KT-015
    val m3 = Context.MODE_PRIVATE

    val entry = zis.getNextEntry()
    // ruleid: H-KT-016
    val f1 = File(destDir, entry.name)
    // ok: H-KT-016
    val f2 = File(destDir, "fixed.txt")

    // ruleid: H-KT-017
    parser.parseClaimsJwt(token)
    // ruleid: H-KT-017
    JWT.decode(token)
    // ok: H-KT-017
    parser.parseClaimsJws(token)

    // ruleid: H-KT-018
    xif.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, true)
    // ok: H-KT-018
    xif.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false)

    // ruleid: H-KT-019
    val spec = ConnectionSpec.CLEARTEXT
    // ok: H-KT-019
    val safeSpec = ConnectionSpec.MODERN_TLS
}
