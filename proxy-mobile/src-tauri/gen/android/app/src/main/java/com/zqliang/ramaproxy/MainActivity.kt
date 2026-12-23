package com.zqliang.ramaproxy

import android.os.Bundle
import android.webkit.WebView
import androidx.activity.enableEdgeToEdge
import java.lang.ref.WeakReference

class MainActivity : TauriActivity() {
  private var webViewRef: WeakReference<WebView>? = null

  override fun onCreate(savedInstanceState: Bundle?) {
    enableEdgeToEdge()
    super.onCreate(savedInstanceState)
  }

  override fun onWebViewCreate(webView: WebView) {
    super.onWebViewCreate(webView)
    webViewRef = WeakReference(webView)
  }

  override fun onStart() {
    super.onStart()
    webViewRef?.get()?.let { webView ->
      webView.resumeTimers()
      webView.onResume()
    }
  }

  override fun onStop() {
    // Pause rather than destroy the WebView: Tauri keeps an IPC handle bound to it.
    webViewRef?.get()?.let { webView ->
      webView.onPause()
      webView.pauseTimers()
    }
    super.onStop()
  }

  override fun onDestroy() {
    webViewRef = null
    super.onDestroy()
  }
}
