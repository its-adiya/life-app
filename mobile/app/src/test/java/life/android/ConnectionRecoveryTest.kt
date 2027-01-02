package life.android

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import life.android.data.LifeState
import life.android.data.LiveStatus
import life.android.data.MobileSnapshot
import life.android.data.SpendSnapshot
import life.android.data.needsRecovery
import life.android.notify.listenFallback
import life.android.realtime.DocumentSync
import life.android.security.SecurityState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ConnectionRecoveryTest {
    private val failed = LifeState.Failed("unreachable", null, unauthorized = false, serverDown = false)
    private val ready = LifeState.Ready(
        MobileSnapshot(true, 1, "2026-01-01T00:00:00Z", "MNT", SpendSnapshot()),
        fromCache = false, live = LiveStatus.Manual,
    )

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test fun networkReturnCanRecoverWithoutAnInitialPusherSubscription() = runTest {
        var reads = 0
        val sync = DocumentSync(this) { paths -> assertNull(paths); reads++ }
        for (state in listOf(failed, ready.copy(fromCache = true), ready.copy(live = LiveStatus.Offline))) {
            assertTrue(state.needsRecovery())
            repeat(2) { if (state.needsRecovery()) sync.reconnect() }
        }
        advanceUntilIdle()
        assertEquals(1, reads)
        assertFalse(ready.needsRecovery())
        assertFalse(LifeState.Booting.needsRecovery())
        assertFalse(LifeState.Loading(null).needsRecovery())
    }

    @Test fun waitingNotificationDistinguishesAnUnavailableSessionFromAFailedFirstLoad() {
        val active = SecurityState.Active(600_000)
        assertEquals(R.string.listen_restoring, listenFallback(SecurityState.Checking, LifeState.Booting))
        assertEquals(R.string.listen_check_session, listenFallback(SecurityState.Unavailable("private"), ready))
        assertEquals(R.string.listen_check_session, listenFallback(SecurityState.Locked("private"), failed))
        assertEquals(R.string.listen_text, listenFallback(active, LifeState.Loading(null)))
        assertEquals(R.string.listen_retry, listenFallback(active, failed))
        assertNull(listenFallback(active, ready))
    }
}
