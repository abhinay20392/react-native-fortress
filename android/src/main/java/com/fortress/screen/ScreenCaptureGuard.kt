package com.fortress.screen

import android.app.Activity
import android.os.Build
import android.view.WindowManager
import com.facebook.react.bridge.ReactApplicationContext
import com.fortress.root.ThreatResult
import java.util.concurrent.atomic.AtomicBoolean

object ScreenCaptureGuard {
  @Volatile
  private var blocked = false

  private val screenshotDetected = AtomicBoolean(false)
  private val recordingDetected = AtomicBoolean(false)

  @Volatile
  private var callbackRegistered = false

  fun isBlocked(): Boolean = blocked

  fun setBlocked(reactContext: ReactApplicationContext, blocked: Boolean) {
    this.blocked = blocked
    val activity: Activity? = reactContext.currentActivity
    activity?.runOnUiThread {
      applyFlagSecure(activity, blocked)
      if (blocked) {
        registerCaptureCallback(activity)
      }
    }
  }

  fun onHostResume(reactContext: ReactApplicationContext) {
    val activity = reactContext.currentActivity ?: return
    activity.runOnUiThread {
      if (blocked) {
        applyFlagSecure(activity, true)
      }
      registerCaptureCallback(activity)
    }
  }

  fun consumeDetectionThreats(): List<ThreatResult> {
    val threats = mutableListOf<ThreatResult>()
    if (screenshotDetected.getAndSet(false)) {
      threats.add(
        ThreatResult(
          type = "screenshot",
          severity = "medium",
          message = "Screenshot detected",
          code = "SCREENSHOT_DETECTED",
          detector = "ScreenCaptureGuard",
          evidence = mapOf("flagSecure" to blocked),
        ),
      )
    }
    if (recordingDetected.getAndSet(false)) {
      threats.add(
        ThreatResult(
          type = "screen_recording",
          severity = "medium",
          message = "Screen recording / capture detected",
          code = "SCREEN_RECORDING",
          detector = "ScreenCaptureGuard",
          evidence = mapOf("flagSecure" to blocked),
        ),
      )
    }
    return threats
  }

  fun attestationSignals(): Map<String, Any?> {
    return mapOf(
      "screenCaptureBlocked" to blocked,
      "screenshotDetectedPending" to screenshotDetected.get(),
      "recordingDetectedPending" to recordingDetected.get(),
    )
  }

  private fun applyFlagSecure(activity: Activity, enable: Boolean) {
    val window = activity.window ?: return
    if (enable) {
      window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    } else {
      window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }
  }

  private fun registerCaptureCallback(activity: Activity) {
    if (callbackRegistered || Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
      return
    }
    try {
      activity.registerScreenCaptureCallback(activity.mainExecutor) {
        screenshotDetected.set(true)
        recordingDetected.set(true)
      }
      callbackRegistered = true
    } catch (_: Exception) {
      // Activity may not support callback in all contexts
    }
  }
}
