import java.security.MessageDigest

fun kotlinHoldoutBad(cmd: String): MessageDigest {
    Runtime.getRuntime().exec(cmd)
    javaScriptEnabled = true
    return MessageDigest.getInstance("SHA-1")
}
