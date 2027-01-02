package life.android.notify

import kotlinx.coroutines.launch
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.os.Build
import android.os.IBinder
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import life.android.LifeApp
import life.android.BuildConfig
import life.android.R
import life.android.data.LifeState
import life.android.data.liveOrNull
import life.android.data.snapshotOrNull
import life.android.security.SecurityState

// Keep account details, issuer errors and dashboard contents out of the fallback.
internal fun listenFallback(session: SecurityState, state: LifeState): Int? = when {
    session is SecurityState.Unavailable || session is SecurityState.Locked -> R.string.listen_check_session
    session !is SecurityState.Active -> R.string.listen_restoring
    state is LifeState.Failed && state.cached == null -> R.string.listen_retry
    state.snapshotOrNull() == null -> R.string.listen_text
    else -> null
}

class ListenService : Service() {
    private val scope = kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.Main)

    private val container get() = (application as LifeApp).container
    private val connectivity get() = getSystemService(ConnectivityManager::class.java)
    private val network = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) { container.networkAvailable() }
    }
    private var watchingNetwork = false

    override fun onCreate() {
        super.onCreate()
        if (BuildConfig.SECURITY_V2) {
            watchingNetwork = runCatching { connectivity.registerDefaultNetworkCallback(network) }.isSuccess
            scope.launch {
                combine(container.security.state, container.repository.state, ::listenFallback)
                    .distinctUntilChanged().collect { fallback ->
                        if (container.security.state.value is SecurityState.Locked && !container.canRestoreSession()) stopSelf()
                        else if (active.value && fallback != null) showForeground(fallback)
                        else if (active.value && !container.prefs.keepListening) showForeground(R.string.listen_background)
                        else if (active.value && container.secrets.hasSecret()) {
                            // The fallback shares the dashboard's notification ID,
                            // so restore it even if the totals have not changed.
                            val state = container.repository.state.value
                            state.snapshotOrNull()?.let { container.notifier.updateListen(it, state.liveOrNull(), force = true) }
                        }
                    }
            }
        }
        scope.launch {
            while (true) {
                kotlinx.coroutines.delay(15_000)
                val container = (application as? LifeApp)?.container ?: continue
                if (BuildConfig.SECURITY_V2 && !container.secrets.hasSecret()) continue
                val state = container.repository.state.value
                state.snapshotOrNull()?.let { container.notifier.updateListen(it, state.liveOrNull()) }
            }
        }
    }

    override fun onDestroy() {
        if (watchingNetwork) runCatching { connectivity.unregisterNetworkCallback(network) }
        active.value = false
        scope.cancel()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        ensureChannel()
        if (!showForeground(R.string.listen_background)) {
            stopSelf(startId)
            return START_NOT_STICKY
        }
        val app = application as? LifeApp
        val authorized = !BuildConfig.SECURITY_V2 || app?.container?.secrets?.hasSecret() == true
        if (app == null || (!authorized && !app.container.canRestoreSession()) ||
            (!BuildConfig.SECURITY_V2 && (!app.container.prefs.keepListening || !app.container.notifier.canPost()))
        ) {
            stopSelf(startId)
            return START_NOT_STICKY
        }
        active.value = true
        app.container.checkSession()
        app.container.repository.ensureRealtime()
        val state = container.repository.state.value
        val fallback = if (BuildConfig.SECURITY_V2) listenFallback(container.security.state.value, state) else null
        if (fallback != null) {
            showForeground(fallback)
        } else if (authorized) {
            container.notifier.updateListen(state.snapshotOrNull(), state.liveOrNull(), force = true)
        }
        return START_STICKY
    }

    private fun showForeground(text: Int): Boolean = try {
        // Promote before doing any Keystore, session or network work.
        ServiceCompat.startForeground(this, ExpenseNotifier.LISTEN_ID, fallbackNotification(text),
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        true
    } catch (error: IllegalStateException) {
        Log.w("LifeBackground", "Android deferred foreground promotion (${error.javaClass.simpleName}).")
        false
    } catch (error: SecurityException) {
        Log.w("LifeBackground", "Android denied foreground promotion (${error.javaClass.simpleName}).")
        false
    }

    private fun ensureChannel() {
        if (Build.VERSION.SDK_INT < 26) return
        val manager = getSystemService(NotificationManager::class.java) ?: return
        manager.createNotificationChannel(
            NotificationChannel(
                ExpenseNotifier.CHANNEL_LISTEN,
                getString(R.string.channel_listen_name),
                NotificationManager.IMPORTANCE_LOW,
            ),
        )
    }

    private fun fallbackNotification(text: Int): Notification =
        NotificationCompat.Builder(this, ExpenseNotifier.CHANNEL_LISTEN)
            .setSmallIcon(R.drawable.ic_stat_life)
            .setContentTitle(getString(R.string.listen_title))
            .setContentText(getString(text))
            .setContentIntent(container.notifier.openActivity("home"))
            .setOngoing(true)
            .setSilent(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()

    companion object {
        private val active = kotlinx.coroutines.flow.MutableStateFlow(false)
        internal val running: kotlinx.coroutines.flow.StateFlow<Boolean> = active
        const val ACTION_REPOST = "life.android.REPOST_LISTEN"

        fun start(context: Context) {
            val appCtx = context.applicationContext
            val app = appCtx as? LifeApp
            if (!BuildConfig.SECURITY_V2 && app != null && (!app.container.notifier.canPost() ||
                    appCtx.getSystemService(NotificationManager::class.java)
                        .getNotificationChannel(ExpenseNotifier.CHANNEL_LISTEN)?.importance == NotificationManager.IMPORTANCE_NONE)) {
                return
            }
            val intent = Intent(appCtx, ListenService::class.java)
            try {
                ContextCompat.startForegroundService(appCtx, intent)
            } catch (error: IllegalStateException) {
                Log.w("LifeBackground", "Android deferred the foreground service (${error.javaClass.simpleName}).")
            } catch (error: SecurityException) {
                Log.w("LifeBackground", "Android denied the foreground service (${error.javaClass.simpleName}).")
            }
        }

        fun stop(context: Context) {
            runCatching {
                context.stopService(Intent(context.applicationContext, ListenService::class.java))
            }
        }
    }
}
