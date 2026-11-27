package com.fortress

import android.os.Handler
import android.os.HandlerThread
import android.util.Log
import com.facebook.react.bridge.Arguments
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReadableMap
import com.facebook.react.bridge.WritableMap
import com.fortress.emulator.EmulatorDetector
import com.fortress.environment.EnvironmentDetector
import com.fortress.repackaging.RepackagingDetector
import com.fortress.root.RootDetector
import com.fortress.root.ThreatResult
import com.fortress.screen.ScreenCaptureGuard
import com.fortress.tamper.TamperDetector
import com.fortress.ui.UiBlocker

typealias ThreatEmitter = (ThreatResult) -> Unit

class ThreatOrchestrator(
  private val reactContext: ReactApplicationContext,
  private val emitThreat: ThreatEmitter = { threat ->
    reactContext.emitDeviceEvent(EVENT_NAME, threatToMap(reactContext, threat))
  },
) {
  private val handlerThread = HandlerThread("FortressPoll").apply { start() }
  private val handler = Handler(handlerThread.looper)

  private var pollIntervalMs = 30_000L
  private var monitoring = false
  private var checksRoot = true
  private var checksTamper = true
  private var checksEmulator = false
  private var checksRepackaging = false
  private var checksMockLocation = false
  private var checksDeveloperOptions = false
  private var checksUntrustedInstall = false
  private var checksScreenCapture = false
  private var onCriticalThreat = "log"
  private var exitOn = "high"
  private var mode: String? = null
  private var severityOverrides: Map<String, String> = emptyMap()
  private var allowlist: Set<String> = emptySet()
  private var dedupeEvents = true
  private var lastEmittedFingerprint: String? = null

  val isMonitoring: Boolean
    get() = monitoring

  val configuredPollIntervalMs: Long
    get() = pollIntervalMs

  val configuredMode: String?
    get() = mode

  val configuredExitOn: String
    get() = exitOn

  var lastPollAt: Long = 0
    private set
  var lastThreats: List<ThreatResult> = emptyList()
    private set

  var configured = false
    private set

  private val pollRunnable =
    object : Runnable {
      override fun run() {
        if (!monitoring) {
          return
        }

        val threats = runAllChecks()
        lastPollAt = System.currentTimeMillis()
        lastThreats = threats

        if (threats.isNotEmpty()) {
          respondToThreats(threats)
        } else {
          lastEmittedFingerprint = null
        }

        handler.postDelayed(this, pollIntervalMs)
      }
    }

  fun configure(config: ReadableMap) {
    var nextChecksRepackaging = checksRepackaging
    var expectedCert: String? = null
    var tamperExplicit = false

    if (config.hasKey("mode")) {
      mode = config.getString("mode")
    }

    if (config.hasKey("monitor") && config.getBoolean("monitor")) {
      monitoring = true
    }

    if (config.hasKey("pollIntervalMs")) {
      pollIntervalMs = config.getDouble("pollIntervalMs").toLong().coerceAtLeast(5_000L)
    }

    if (config.hasKey("checks")) {
      val checks = config.getMap("checks")
      if (checks != null) {
        if (checks.hasKey("root")) {
          checksRoot = checks.getBoolean("root")
        }
        if (checks.hasKey("tamper")) {
          checksTamper = checks.getBoolean("tamper")
          tamperExplicit = true
        }
        if (checks.hasKey("emulator")) {
          checksEmulator = checks.getBoolean("emulator")
        }
        if (checks.hasKey("repackaging")) {
          nextChecksRepackaging = checks.getBoolean("repackaging")
        }
        if (checks.hasKey("mockLocation")) {
          checksMockLocation = checks.getBoolean("mockLocation")
        }
        if (checks.hasKey("developerOptions")) {
          checksDeveloperOptions = checks.getBoolean("developerOptions")
        }
        if (checks.hasKey("untrustedInstall")) {
          checksUntrustedInstall = checks.getBoolean("untrustedInstall")
        }
        if (checks.hasKey("screenCapture")) {
          checksScreenCapture = checks.getBoolean("screenCapture")
        }
      }
    }

    if (config.hasKey("expectedSigningCertificateSha256")) {
      expectedCert = config.getString("expectedSigningCertificateSha256")
      RepackagingDetector.configure(expectedCert)
    }

    if (nextChecksRepackaging) {
      val hash = expectedCert?.trim().orEmpty().ifEmpty {
        // Already configured earlier in process lifetime
        if (RepackagingDetector.isEnabled()) "configured" else ""
      }
      if (hash.isEmpty()) {
        throw IllegalArgumentException(
          "checks.repackaging is true but expectedSigningCertificateSha256 is missing",
        )
      }
    }
    checksRepackaging = nextChecksRepackaging

    // Soft mode defaults when tamper was not explicitly set.
    if (!tamperExplicit) {
      when (mode) {
        "dev" -> checksTamper = false
        "prod" -> checksTamper = true
      }
    }

    if (config.hasKey("onCriticalThreat")) {
      onCriticalThreat = config.getString("onCriticalThreat") ?: "log"
    }

    if (config.hasKey("exitOn")) {
      val value = config.getString("exitOn")
      exitOn = if (value == "critical") "critical" else "high"
    }

    if (config.hasKey("scoring")) {
      val scoring = config.getMap("scoring")
      if (scoring != null) {
        ThreatScoring.configure(
          aloneAt = if (scoring.hasKey("aloneAt")) scoring.getString("aloneAt") else null,
          countAtOrAbove =
            if (scoring.hasKey("countAtOrAbove")) scoring.getString("countAtOrAbove") else null,
          countThreshold =
            if (scoring.hasKey("countThreshold")) scoring.getInt("countThreshold") else null,
        )
      }
    }

    if (config.hasKey("threatTuning")) {
      val tuning = config.getMap("threatTuning")
      if (tuning != null) {
        if (tuning.hasKey("allowlist")) {
          allowlist = ThreatTuning.parseAllowlist(tuning.getArray("allowlist"))
        }
        if (tuning.hasKey("severityOverrides")) {
          severityOverrides = ThreatTuning.parseSeverityOverrides(tuning.getMap("severityOverrides"))
        }
        if (tuning.hasKey("dedupeEvents")) {
          dedupeEvents = tuning.getBoolean("dedupeEvents")
        }
      }
    }

    configured = true

    if (monitoring) {
      startPolling()
    }
  }

  fun setMonitoring(enabled: Boolean) {
    monitoring = enabled
    if (enabled) {
      startPolling()
    } else {
      stopPolling()
    }
  }

  fun runIntegrityChecks(): List<ThreatResult> {
    if (!checksRoot) {
      return emptyList()
    }

    return RootDetector.runChecks()
  }

  fun runTamperChecks(): List<ThreatResult> {
    if (!checksTamper) {
      return emptyList()
    }

    return TamperDetector.runChecks()
  }

  fun runEmulatorChecks(): List<ThreatResult> {
    if (!checksEmulator) {
      return emptyList()
    }

    return EmulatorDetector.runChecks()
  }

  fun runRepackagingChecks(): List<ThreatResult> {
    if (!checksRepackaging || !RepackagingDetector.isEnabled()) {
      return emptyList()
    }

    return RepackagingDetector.runChecks(reactContext)
  }

  fun runEnvironmentChecks(): List<ThreatResult> {
    val threats = mutableListOf<ThreatResult>()
    if (checksMockLocation) {
      threats.addAll(EnvironmentDetector.runMockLocationChecks(reactContext))
    }
    if (checksDeveloperOptions) {
      threats.addAll(EnvironmentDetector.runDeveloperOptionsChecks(reactContext))
    }
    if (checksUntrustedInstall) {
      threats.addAll(EnvironmentDetector.runUntrustedInstallChecks(reactContext))
    }
    return threats
  }

  fun runScreenCaptureChecks(): List<ThreatResult> {
    if (!checksScreenCapture) {
      return emptyList()
    }
    ScreenCaptureGuard.onHostResume(reactContext)
    return ScreenCaptureGuard.consumeDetectionThreats()
  }

  fun runAllChecks(): List<ThreatResult> {
    val threats = mutableListOf<ThreatResult>()
    threats.addAll(runIntegrityChecks())
    threats.addAll(runTamperChecks())
    threats.addAll(runEmulatorChecks())
    threats.addAll(runRepackagingChecks())
    threats.addAll(runEnvironmentChecks())
    threats.addAll(runScreenCaptureChecks())
    return ThreatTuning.apply(threats, allowlist, severityOverrides)
  }

  fun collectAttestationSignals(): WritableMap {
    val map = Arguments.createMap()
    val env = EnvironmentDetector.collectSignals(reactContext)
    env.forEach { (key, value) ->
      when (value) {
        null -> map.putNull(key)
        is String -> map.putString(key, value)
        is Int -> map.putInt(key, value)
        is Long -> map.putDouble(key, value.toDouble())
        is Double -> map.putDouble(key, value)
        is Boolean -> map.putBoolean(key, value)
        else -> map.putString(key, value.toString())
      }
    }
    ScreenCaptureGuard.attestationSignals().forEach { (key, value) ->
      when (value) {
        null -> map.putNull(key)
        is String -> map.putString(key, value)
        is Boolean -> map.putBoolean(key, value)
        else -> map.putString(key, value.toString())
      }
    }
    map.putBoolean("checksMockLocation", checksMockLocation)
    map.putBoolean("checksDeveloperOptions", checksDeveloperOptions)
    map.putBoolean("checksUntrustedInstall", checksUntrustedInstall)
    map.putBoolean("checksScreenCapture", checksScreenCapture)

    // Snapshot threats without applying exit/block_ui policy.
    val threats = runAllChecks()
    val threatArray = Arguments.createArray()
    threats.forEach { threat ->
      threatArray.pushMap(threatToMap(reactContext, threat))
    }
    map.putArray("threats", threatArray)
    map.putBoolean("compromised", ThreatScoring.isCompromised(threats))
    map.putInt("confidence", ThreatScoring.confidence(threats))
    return map
  }

  fun isDeviceCompromised(): Boolean {
    return ThreatScoring.isCompromised(runAllChecks())
  }

  fun getThreatConfidence(): Int {
    return ThreatScoring.confidence(runAllChecks())
  }

  /** Apply emit + onCriticalThreat policy (monitoring poll or on-demand runChecks). */
  fun respondToThreats(threats: List<ThreatResult>) {
    if (threats.isEmpty()) {
      lastEmittedFingerprint = null
      return
    }
    handleThreats(threats)
  }

  fun showBlockOverlay(message: String) {
    UiBlocker.show(reactContext, message, force = true)
  }

  fun destroy() {
    stopPolling()
    handlerThread.quitSafely()
  }

  private fun startPolling() {
    handler.removeCallbacks(pollRunnable)
    handler.post(pollRunnable)
  }

  private fun stopPolling() {
    handler.removeCallbacks(pollRunnable)
  }

  private fun meetsExitThreshold(threats: List<ThreatResult>): Boolean {
    return if (exitOn == "critical") {
      threats.any { it.severity == "critical" }
    } else {
      threats.any { it.severity == "high" || it.severity == "critical" }
    }
  }

  private fun handleThreats(threats: List<ThreatResult>) {
    val fingerprint = ThreatTuning.fingerprint(threats)
    val shouldEmit = !dedupeEvents || fingerprint != lastEmittedFingerprint
    if (shouldEmit) {
      lastEmittedFingerprint = fingerprint
      threats.forEach { threat ->
        emitThreat(threat)
      }
    }

    val shouldEnforce = meetsExitThreshold(threats)

    when (onCriticalThreat) {
      "exit" -> {
        if (shouldEnforce) {
          Log.e(TAG, "Threat at/above exitOn=$exitOn — exiting (onCriticalThreat=exit)")
          android.os.Process.killProcess(android.os.Process.myPid())
        }
      }
      "block_ui" -> {
        if (shouldEnforce) {
          Log.e(TAG, "Threat at/above exitOn=$exitOn — showing block_ui overlay")
          UiBlocker.show(reactContext, threats)
        }
      }
      else -> {
        if (shouldEmit) {
          threats.forEach { threat ->
            Log.w(TAG, "Threat [${threat.severity}] ${threat.type}: ${threat.message}")
          }
        }
      }
    }
  }

  companion object {
    const val EVENT_NAME = "onFortressThreat"
    private const val TAG = "Fortress"

    fun threatToMap(
      @Suppress("UNUSED_PARAMETER") reactContext: ReactApplicationContext,
      threat: ThreatResult,
    ): WritableMap {
      val map = Arguments.createMap()
      map.putString("type", threat.type)
      map.putString("severity", threat.severity)
      map.putString("message", threat.message)
      map.putString("platform", "android")
      map.putDouble("timestamp", System.currentTimeMillis().toDouble())
      threat.code?.let { map.putString("code", it) }
      threat.detector?.let { map.putString("detector", it) }
      threat.evidence?.let { evidence ->
        val evidenceMap = Arguments.createMap()
        evidence.forEach { (key, value) ->
          when (value) {
            is String -> evidenceMap.putString(key, value)
            is Int -> evidenceMap.putInt(key, value)
            is Long -> evidenceMap.putDouble(key, value.toDouble())
            is Double -> evidenceMap.putDouble(key, value)
            is Float -> evidenceMap.putDouble(key, value.toDouble())
            is Boolean -> evidenceMap.putBoolean(key, value)
            is List<*> -> {
              val array = Arguments.createArray()
              value.forEach { item ->
                when (item) {
                  is String -> array.pushString(item)
                  is Int -> array.pushInt(item)
                  is Double -> array.pushDouble(item)
                  is Boolean -> array.pushBoolean(item)
                  else -> array.pushString(item?.toString())
                }
              }
              evidenceMap.putArray(key, array)
            }
            else -> evidenceMap.putString(key, value.toString())
          }
        }
        map.putMap("evidence", evidenceMap)
      }
      return map
    }
  }
}
