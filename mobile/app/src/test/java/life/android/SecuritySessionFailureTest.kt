package life.android

import life.android.security.AuthorityFailure
import life.android.security.AuthorityNetworkFailure
import life.android.security.isIssuerOutage
import life.android.security.SecuritySession
import life.android.security.SecurityState
import life.android.security.SignInField
import life.android.security.SignInStep
import life.android.security.failure
import life.android.security.submitSignIn
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.assertNull
import org.junit.Test
import java.io.IOException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import javax.net.ssl.SSLHandshakeException

class SecuritySessionFailureTest {
    @Test
    fun validateExactInputBeforeLeavingTheGoogleVerifiedForm() {
        val key = "LA1" + "-ABCDE".repeat(8)
        val grant = "a".repeat(41) + "_-"
        var submissions = 0
        fun validate(password: String, inputKey: String, code: String) =
            submitSignIn(password, inputKey, code) { actual, trimmedKey, trimmedCode ->
                assertEquals(password, actual)
                assertEquals(key, trimmedKey)
                assertEquals(grant, trimmedCode)
                submissions++
            }
        assertNull(validate(" нууц ", " $key\n", "\t$grant "))
        assertNull(validate("н".repeat(512), key, grant))
        for (bad in listOf("", "\ud800", "н".repeat(513))) {
            assertEquals(SignInField.PASSWORD, validate(bad, key, grant))
        }
        for (bad in listOf(key.dropLast(1), key.lowercase(), key.replace('A', 'А'), key.replace('-', ' '))) {
            assertEquals(SignInField.SECRET_KEY, validate("p", bad, grant))
        }
        for (bad in listOf(grant.drop(1), "$grant!", grant.replace('_', '/'))) {
            assertEquals(SignInField.DEVICE_CODE, validate("p", key, bad))
        }
        assertEquals(2, submissions)
    }

    @Test
    fun aLocalProofFailureOrOutageBeforeSubmissionKeepsOnlyUnspentGoogleVerification() {
        val verified = SecurityState.GoogleVerified(180_000)
        val retry = verified.failure(SignInStep.VERIFY_PASSWORD, SecurityException("sensitive"), 12_000)
        assertTrue(retry is SecurityState.GoogleVerified)
        retry as SecurityState.GoogleVerified
        assertEquals(verified.expiresAt, retry.expiresAt)
        assertTrue(retry.message!!.contains("Secret Key"))
        for (failure in listOf(AuthorityNetworkFailure(SocketTimeoutException("sensitive")),
            AuthorityFailure(503, "authority_unavailable"), AuthorityFailure(429, "try_again_later"),
            SSLHandshakeException("sensitive"), UnsatisfiedLinkError("sensitive"), IllegalArgumentException("sensitive"))) {
            val result = verified.failure(SignInStep.START, failure, 179_999) as SecurityState.GoogleVerified
            assertFalse(result.message!!.contains("sensitive"))
            assertFalse(result.message.contains("Secret Key"))
            assertTrue(verified.failure(SignInStep.START, failure, 180_000) is SecurityState.Locked)
        }
    }

    @Test
    fun finalSubmissionIsNeverReplayedAfterAnAmbiguousFailure() {
        val verified = SecurityState.GoogleVerified(180_000)
        for (failure in listOf(AuthorityNetworkFailure(SocketTimeoutException()), AuthorityFailure(401, "authentication_failed"))) {
            val result = verified.failure(SignInStep.SUBMIT, failure, 15_000) as SecurityState.Locked
            assertTrue(result.message.contains("Google"))
            assertTrue(result.message.contains("Android"))
            assertFalse(result.message.contains("Secret Key"))
        }
        val local = verified.failure(SignInStep.SAVE_SESSION, IOException("sensitive"), 15_000) as SecurityState.Locked
        assertTrue(local.message.contains("хадгалж"))
        assertFalse(local.message.contains("sensitive"))
    }

    @Test
    fun aRejectedAccessOrSpentChallengeDoesNotEraseTheRenewalCredential() {
        for (path in listOf("me", "device/resume/start", "device/resume/finish")) {
            assertFalse(path, AuthorityFailure(401, "authentication_failed", path).rejectsRenewal)
            assertFalse(path, AuthorityFailure(403, "google_reverification_required", path).requiresGoogle)
        }
        for (path in listOf("session/refresh", "device/trust")) {
            assertTrue(path, AuthorityFailure(401, "authentication_failed", path).rejectsRenewal)
            assertFalse(path, AuthorityFailure(401, "invalid_response", path).rejectsRenewal)
            assertFalse(path, AuthorityFailure(404, "not_found", path).rejectsRenewal)
            assertFalse(path, AuthorityFailure(503, "authentication_failed", path).rejectsRenewal)
        }
        assertTrue(AuthorityFailure(403, "google_reverification_required", "session/refresh").requiresGoogle)
        assertFalse(AuthorityFailure(403, "google_reverification_required", "device/trust").requiresGoogle)
    }

    @Test
    fun recognizesIssuerAndNetworkOutages() {
        assertTrue(AuthorityFailure(429, "try_again_later").isIssuerOutage())
        assertTrue(AuthorityFailure(503, "authority_unavailable").isIssuerOutage())
        assertTrue(AuthorityFailure(502, "invalid_response").isIssuerOutage())
        assertTrue(AuthorityNetworkFailure(SocketTimeoutException()).isIssuerOutage())
        assertTrue(AuthorityNetworkFailure(UnknownHostException()).isIssuerOutage())
    }

    @Test
    fun aShortIssuerCappedGrantDoesNotScheduleAnImmediateRefreshLoop() {
        assertEquals(780_000L, SecuritySession.renewalDelay(901_000L, 1_000L))
        assertEquals(60_000L, SecuritySession.renewalDelay(61_000L, 1_000L))
        assertEquals(0L, SecuritySession.renewalDelay(1_000L, 1_001L))
    }

    @Test
    fun rejectsAuthorizationDenialsAndUntrustedResponses() {
        assertFalse(AuthorityFailure(401, "authentication_failed").isIssuerOutage())
        assertFalse(AuthorityFailure(401, "invalid_response").isIssuerOutage())
        assertFalse(AuthorityFailure(403, "google_reverification_required").isIssuerOutage())
        assertFalse(AuthorityFailure(403, "unauthorized").isIssuerOutage())
        assertFalse(AuthorityFailure(200, "invalid_response").isIssuerOutage())
        assertFalse(SSLHandshakeException("issuer certificate validation failed").isIssuerOutage())
        assertFalse(IOException("local credential store failure").isIssuerOutage())
    }
}
