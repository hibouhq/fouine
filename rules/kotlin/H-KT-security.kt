import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Random

fun checkKotlin(cmd: String, settings: Any) {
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
}
