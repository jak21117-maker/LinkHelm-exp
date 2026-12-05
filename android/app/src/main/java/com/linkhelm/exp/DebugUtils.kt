package com.linkhelm.exp

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import android.util.Log

object DebugUtils {
    private const val TAG = "VPN_DEBUG"

    fun log(message: String) {
        Log.d(TAG, "[${Thread.currentThread().name}] $message")
    }

    fun error(message: String, e: Throwable? = null) {
        Log.e(TAG, "[${Thread.currentThread().name}] $message", e)
    }

    /**
     * Shared elapsed-realtime alarm scheduling with the two standard
     * fallbacks: on S+ without the exact-alarm permission -> inexact, and a
     * SecurityException between check and call -> inexact. HostService
     * (watchdog + two restart slots) and the VPN restart all funnel here.
     */
    fun scheduleExactOrIdle(
        am: AlarmManager, triggerAtMs: Long, pi: PendingIntent, tag: String
    ) {
        val exact = Build.VERSION.SDK_INT < Build.VERSION_CODES.S ||
            am.canScheduleExactAlarms()
        try {
            if (exact) {
                am.setExactAndAllowWhileIdle(
                    AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAtMs, pi
                )
            } else {
                am.setAndAllowWhileIdle(
                    AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAtMs, pi
                )
            }
        } catch (e: SecurityException) {
            Log.e(tag, "Exact alarm permission missing, using inexact fallback", e)
            try {
                am.setAndAllowWhileIdle(
                    AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAtMs, pi
                )
            } catch (_: Exception) {
            }
        }
    }

    /** One-shot service restart PendingIntent (foreground-service form on O+). */
    fun restartPendingIntent(context: Context, code: Int, intent: Intent): PendingIntent =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            PendingIntent.getForegroundService(
                context, code, intent,
                PendingIntent.FLAG_ONE_SHOT or PendingIntent.FLAG_IMMUTABLE
            )
        } else {
            PendingIntent.getService(
                context, code, intent,
                PendingIntent.FLAG_ONE_SHOT or PendingIntent.FLAG_IMMUTABLE
            )
        }
}
