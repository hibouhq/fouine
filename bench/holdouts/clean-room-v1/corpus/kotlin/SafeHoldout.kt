import java.security.MessageDigest

fun kotlinHoldoutSafe(): MessageDigest {
    javaScriptEnabled = false
    return MessageDigest.getInstance("SHA-256")
}
