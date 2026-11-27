package com.fortress.environment

import android.content.Context
import android.location.LocationManager
import android.os.Build
import android.provider.Settings
import com.fortress.root.ThreatResult

object EnvironmentDetector {
  private val MOCK_LOCATION_PACKAGES =
    listOf(
      "com.lexa.fakegps",
      "com.incorporateapps.fakegps.free",
      "com.blogspot.newapphorizons.fakegps",
      "com.evezzon.fakegps",
      "com.gsmartstudio.fakegps",
      "com.lkr.fakelocation",
      "org.meowcat.edxposed.manager",
    )

  fun runMockLocationChecks(context: Context): List<ThreatResult> {
    val signals = mutableListOf<String>()

    try {
      @Suppress("DEPRECATION")
      val mockSetting =
        Settings.Secure.getInt(
          context.contentResolver,
          Settings.Secure.ALLOW_MOCK_LOCATION,
          0,
        )
      if (mockSetting != 0) {
        signals.add("ALLOW_MOCK_LOCATION=1")
      }
    } catch (_: Exception) {
      // ignore
    }

    try {
      val locationManager =
        context.getSystemService(Context.LOCATION_SERVICE) as? LocationManager
      val providers = locationManager?.allProviders.orEmpty()
      if (providers.any { it.contains("mock", ignoreCase = true) }) {
        signals.add("mock_provider_listed")
      }
    } catch (_: Exception) {
      // ignore
    }

    for (pkg in MOCK_LOCATION_PACKAGES) {
      try {
        context.packageManager.getPackageInfo(pkg, 0)
        signals.add("mock_app:$pkg")
      } catch (_: Exception) {
        // not installed
      }
    }

    if (signals.isEmpty()) {
      return emptyList()
    }

    return listOf(
      ThreatResult(
        type = "mock_location",
        severity = "medium",
        message = "Mock location indicators: ${signals.joinToString("; ")}",
        code = "MOCK_LOCATION",
        detector = "EnvironmentDetector",
        evidence = mapOf("signals" to signals),
      ),
    )
  }

  fun runDeveloperOptionsChecks(context: Context): List<ThreatResult> {
    val signals = mutableListOf<String>()

    try {
      val adb =
        Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0)
      if (adb == 1) {
        signals.add("ADB_ENABLED")
      }
    } catch (_: Exception) {
      // ignore
    }

    try {
      val development =
        Settings.Global.getInt(
          context.contentResolver,
          Settings.Global.DEVELOPMENT_SETTINGS_ENABLED,
          0,
        )
      if (development == 1) {
        signals.add("DEVELOPMENT_SETTINGS_ENABLED")
      }
    } catch (_: Exception) {
      // ignore
    }

    if (signals.isEmpty()) {
      return emptyList()
    }

    return listOf(
      ThreatResult(
        type = "developer_options",
        severity = "low",
        message = "Developer / ADB settings enabled: ${signals.joinToString("; ")}",
        code = "DEVELOPER_OPTIONS",
        detector = "EnvironmentDetector",
        evidence = mapOf("signals" to signals),
      ),
    )
  }

  fun runUntrustedInstallChecks(context: Context): List<ThreatResult> {
    val installer =
      try {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
          context.packageManager.getInstallSourceInfo(context.packageName).installingPackageName
        } else {
          @Suppress("DEPRECATION")
          context.packageManager.getInstallerPackageName(context.packageName)
        }
      } catch (_: Exception) {
        null
      }

    val trusted =
      setOf(
        "com.android.vending",
        "com.google.android.packageinstaller",
        "com.google.android.feedback",
        "com.amazon.venezia",
        "com.huawei.appmarket",
        "com.sec.android.app.samsungapps",
      )

    // Null installer is common for sideload / ADB installs.
    val untrusted = installer == null || installer !in trusted
    if (!untrusted) {
      return emptyList()
    }

    return listOf(
      ThreatResult(
        type = "untrusted_installation",
        severity = "medium",
        message =
          if (installer == null) {
            "App installer package is unknown (likely sideload / ADB)"
          } else {
            "App installed from untrusted source: $installer"
          },
        code = "UNTRUSTED_INSTALL",
        detector = "EnvironmentDetector",
        evidence =
          mapOf(
            "installer" to (installer ?: "null"),
          ),
      ),
    )
  }

  fun collectSignals(context: Context): Map<String, Any?> {
    val installer =
      try {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
          context.packageManager.getInstallSourceInfo(context.packageName).installingPackageName
        } else {
          @Suppress("DEPRECATION")
          context.packageManager.getInstallerPackageName(context.packageName)
        }
      } catch (_: Exception) {
        null
      }

    var adbEnabled = false
    var developmentSettings = false
    var mockLocationAllowed = false

    try {
      adbEnabled =
        Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
    } catch (_: Exception) {
    }
    try {
      developmentSettings =
        Settings.Global.getInt(
          context.contentResolver,
          Settings.Global.DEVELOPMENT_SETTINGS_ENABLED,
          0,
        ) == 1
    } catch (_: Exception) {
    }
    try {
      mockLocationAllowed =
        Settings.Secure.getInt(
          context.contentResolver,
          Settings.Secure.ALLOW_MOCK_LOCATION,
          0,
        ) != 0
    } catch (_: Exception) {
    }

    return mapOf(
      "installer" to installer,
      "adbEnabled" to adbEnabled,
      "developmentSettingsEnabled" to developmentSettings,
      "mockLocationAllowed" to mockLocationAllowed,
      "packageName" to context.packageName,
      "sdkInt" to Build.VERSION.SDK_INT,
      "model" to Build.MODEL,
      "manufacturer" to Build.MANUFACTURER,
      "fingerprint" to Build.FINGERPRINT,
    )
  }
}
