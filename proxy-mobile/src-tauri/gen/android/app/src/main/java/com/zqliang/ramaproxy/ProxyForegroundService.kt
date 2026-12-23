package com.zqliang.ramaproxy

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.net.ConnectivityManager
import android.net.Network
import android.util.Log
import java.io.File

class ProxyForegroundService : Service() {
  private external fun nativeRuntimeBridge(dataDir: String, restore: Boolean): Boolean
  private external fun nativeNotifyNetworkAvailable()

  private var networkCallback: ConnectivityManager.NetworkCallback? = null
  @Volatile
  private var systemRestartPending: Boolean = false

  override fun onCreate() {
    super.onCreate()
    Log.i(TAG, "foreground service onCreate")
    createNotificationChannel()
    instance = this
    registerNetworkCallback()
  }

  override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
    val systemRestart = intent == null
    if (systemRestart) {
      systemRestartPending = true
      restoreInProgress = true
      restoreError = null
      Log.w(
        TAG,
        "foreground service restarted by Android without an intent; scheduling Rust runtime restore"
      )
    } else {
      systemRestartPending = false
      restoreInProgress = false
      restoreError = null
    }
    Log.i(
      TAG,
      "foreground service onStartCommand startId=$startId flags=$flags systemRestartPending=$systemRestartPending"
    )
    val notification = buildNotification()
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
      startForeground(
        NOTIFICATION_ID,
        notification,
        ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
      )
    } else {
      startForeground(NOTIFICATION_ID, notification)
    }

    updateRunning(true, systemRestartPending)

    if (systemRestart) {
      scheduleRuntimeRestore()
    } else {
      Log.i(TAG, "foreground service is running")
    }
    return START_STICKY
  }

  private fun scheduleRuntimeRestore() {
    val dataDir = applicationContext.dataDir.absolutePath
    val marker = File(dataDir, RESUME_MARKER_FILE)
    if (!marker.isFile) {
      restoreInProgress = false
      restoreError = "Automatic resume marker is missing; open Rama Proxy to start the proxy again"
      systemRestartPending = true
      updateRunning(true, true)
      updateNotificationIfNeeded()
      Log.w(TAG, "automatic resume marker is missing at ${marker.absolutePath}")
      return
    }

    restoreInProgress = true
    restoreError = null
    val scheduled = try {
      ensureNativeLoaded() && nativeRuntimeBridge(dataDir, true)
    } catch (error: Throwable) {
      restoreError = "Unable to schedule native runtime restore: ${error.message}"
      false
    }

    if (!scheduled) {
      restoreInProgress = false
      systemRestartPending = true
      if (restoreError == null) {
        restoreError = "Unable to schedule native runtime restore"
      }
      updateRunning(true, true)
      updateNotificationIfNeeded()
      Log.w(TAG, restoreError ?: "Unable to schedule native runtime restore")
    }
  }

  @Synchronized
  private fun ensureNativeLoaded(): Boolean {
    if (nativeLoaded) return true
    return try {
      System.loadLibrary("rama_proxy_mobile_lib")
      nativeLoaded = true
      true
    } catch (error: Throwable) {
      restoreError = "Unable to load native runtime: ${error.message}"
      Log.e(TAG, "failed to load native runtime", error)
      false
    }
  }

  private fun updateNotificationIfNeeded() {
    val manager = getSystemService(NotificationManager::class.java)
    manager.notify(NOTIFICATION_ID, buildNotification())
  }

  override fun onDestroy() {
    unregisterNetworkCallback()
    instance = null
    restoreInProgress = false
    updateRunning(false, false)
    Log.i(TAG, "foreground service onDestroy")
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
      stopForeground(STOP_FOREGROUND_REMOVE)
    } else {
      @Suppress("DEPRECATION")
      stopForeground(true)
    }
    super.onDestroy()
  }

  private fun registerNetworkCallback() {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N || networkCallback != null) return
    val connectivityManager =
      applicationContext.getSystemService(CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
    val callback = object : ConnectivityManager.NetworkCallback() {
      override fun onAvailable(network: Network) {
        Log.i(TAG, "default network available; notifying Rust tunnel pool")
        try {
          if (ensureNativeLoaded()) {
            nativeNotifyNetworkAvailable()
          }
        } catch (error: Throwable) {
          Log.w(TAG, "failed to notify native runtime of network availability", error)
        }
      }
    }
    try {
      connectivityManager.registerDefaultNetworkCallback(callback)
      networkCallback = callback
    } catch (error: Throwable) {
      Log.w(TAG, "failed to register default network callback", error)
    }
  }

  private fun unregisterNetworkCallback() {
    val callback = networkCallback ?: return
    networkCallback = null
    val connectivityManager =
      applicationContext.getSystemService(CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
    try {
      connectivityManager.unregisterNetworkCallback(callback)
    } catch (error: Throwable) {
      Log.w(TAG, "failed to unregister default network callback", error)
    }
  }

  override fun onBind(intent: Intent?): IBinder? = null

  private fun createNotificationChannel() {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
    val manager = getSystemService(NotificationManager::class.java)
    val channel = NotificationChannel(
      CHANNEL_ID,
      "Rama Proxy",
      NotificationManager.IMPORTANCE_LOW
    ).apply {
      description = "Keeps the local SOCKS5 proxy running"
      setShowBadge(false)
    }
    manager.createNotificationChannel(channel)
  }

  private fun buildNotification(): Notification {
    val launchIntent = Intent(this, MainActivity::class.java).apply {
      flags = Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
    }
    val pendingIntent = PendingIntent.getActivity(
      this,
      0,
      launchIntent,
      PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
    )

    val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
      Notification.Builder(this, CHANNEL_ID)
    } else {
      Notification.Builder(this)
    }

    val title = when {
      restoreInProgress -> "Rama Proxy is restoring"
      systemRestartPending -> "Rama Proxy needs to be reopened"
      else -> "Rama Proxy is running"
    }
    val content = when {
      restoreInProgress -> "Restoring the local SOCKS5 listener automatically"
      systemRestartPending -> {
        restoreError
          ?: "Android restarted the service; open the app to restore the local SOCKS5 proxy"
      }
      else -> "Local SOCKS5 service is active; device sleep is allowed while idle"
    }

    return builder
      .setSmallIcon(R.mipmap.ic_launcher)
      .setContentTitle(title)
      .setContentText(content)
      .setContentIntent(pendingIntent)
      .setCategory(Notification.CATEGORY_SERVICE)
      .setOnlyAlertOnce(true)
      .setOngoing(true)
      .build()
  }

  companion object {
    private const val TAG = "RamaProxy"
    private const val CHANNEL_ID = "rama_proxy_local_socks5"
    private const val NOTIFICATION_ID = 2001
    private const val RESUME_MARKER_FILE = "resume.intent"

    @Volatile
    private var instance: ProxyForegroundService? = null

    @Volatile
    private var nativeLoaded: Boolean = false

    @Volatile
    private var restoreInProgress: Boolean = false

    @Volatile
    private var restoreError: String? = null

    @JvmStatic
    fun onRuntimeStoppedFromRust() {
      val service = instance
      if (service == null) {
        updateRunning(false, false)
        return
      }
      service.systemRestartPending = true
      updateRunning(true, true)
      service.updateNotificationIfNeeded()
    }

    @JvmStatic
    fun onRuntimeRestoreResultFromRust(success: Boolean, message: String) {
      restoreInProgress = false
      restoreError = if (success) null else message.ifBlank {
        "The local SOCKS5 listener could not be restored automatically"
      }

      val service = instance
      if (service == null) {
        updateRunning(false, false)
        return
      }

      service.systemRestartPending = !success
      updateRunning(true, !success)
      service.updateNotificationIfNeeded()
    }

    @Volatile
    private var running: Boolean = false

    @Volatile
    private var restartedBySystem: Boolean = false

    val isRunning: Boolean
      get() = running

    val isSystemRestarted: Boolean
      get() = restartedBySystem

    val isRestoreInProgress: Boolean
      get() = restoreInProgress

    val restoreErrorMessage: String?
      get() = restoreError

    internal fun updateRunning(
      value: Boolean,
      systemRestarted: Boolean
    ) {
      running = value
      restartedBySystem = systemRestarted
    }
  }
}
