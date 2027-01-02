package life.android.security

import life.securitylab.Vault
import javax.net.ssl.SSLException

internal val issuerToken = Regex("[A-Za-z0-9_-]{43}")

internal enum class SignInField(val hint: String) {
    PASSWORD("Нууц үгээ оруулна уу. UTF-8 хэлбэрээр 1024 байтаас хэтрэхгүй байна."),
    SECRET_KEY("Secret Key нь «LA1-» угтвар, зураасаар тусгаарласан таван тэмдэгттэй 8 бүлгээс бүрдэнэ. 0–9 болон A–F ашиглана уу."),
    DEVICE_CODE("Android-д зориулсан 43 тэмдэгттэй зөвшөөрөх кодоо бүтнээр нь оруулна уу."),
}

internal fun submitSignIn(
    password: String, secretKey: String, deviceCode: String, submit: (String, String, String) -> Unit,
): SignInField? {
    val key = secretKey.trim()
    val code = deviceCode.trim()
    if (!Vault.isValidPassword(password)) return SignInField.PASSWORD
    if (!Vault.isValidSecretKey(key)) return SignInField.SECRET_KEY
    if (!issuerToken.matches(code)) return SignInField.DEVICE_CODE
    submit(password, key, code)
    return null
}

internal const val GOOGLE_PROOF_EXPIRED = "Google баталгаажуулалтын хугацаа дууслаа. Google хаягаа дахин сонгоно уу."

internal enum class SignInStep { START, VERIFY_PASSWORD, SUBMIT, SAVE_SESSION }

// Only login/finish can spend the Google proof and the device code. A lost reply
// there is ambiguous, so never automatically replay it with the same grants.
internal fun SecurityState.GoogleVerified.failure(
    step: SignInStep, error: Throwable, now: Long,
): SecurityState {
    val message = when {
        error is LinkageError -> "Нэвтрэхэд шаардлагатай санг ачаалж чадсангүй. Life аппын шинэчлэлтийг шалгана уу."
        error is AuthorityNetworkFailure -> "Баталгаажуулах серверт холбогдож чадсангүй. Сүлжээгээ шалгаад дахин оролдоно уу."
        error is SSLException -> "Баталгаажуулах серверийн аюулгүй холболтыг шалгаж чадсангүй."
        error is AuthorityFailure && error.status == 429 -> "Хэт олон оролдлого хийлээ. Түр хүлээгээд дахин оролдоно уу."
        error is AuthorityFailure && error.status in 500..599 -> "Баталгаажуулах үйлчилгээ түр ажиллахгүй байна."
        step == SignInStep.SAVE_SESSION -> "Нэвтрэх эрхийг утсанд хадгалж чадсангүй."
        step == SignInStep.VERIFY_PASSWORD && error is SecurityException ->
            "Нууц үг болон Secret Key-гээ шалгаад дахин оролдоно уу."
        step == SignInStep.SUBMIT && error is AuthorityFailure && error.status == 401 ->
            "Нэвтрэлтийг баталгаажуулж чадсангүй."
        error is AuthorityFailure -> "Баталгаажуулах серверийн хариуг шалгаж чадсангүй."
        else -> "Нэвтрэлтийг дуусгаж чадсангүй. Дахин оролдоно уу."
    }
    return when {
        step == SignInStep.SUBMIT || step == SignInStep.SAVE_SESSION ->
            SecurityState.Locked("$message Google хаягаа дахин сонгож, Android-д зориулсан шинэ зөвшөөрөх код үүсгэнэ үү.")
        now >= expiresAt -> SecurityState.Locked(GOOGLE_PROOF_EXPIRED)
        else -> copy(message = message)
    }
}
