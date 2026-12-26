package io.umbra.beacon

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import java.io.File

/**
 * The answer of the package installer to an `update` task.
 *
 * The installation is the system's: the session of the task hands the
 * verified application over, and the system answers through this receiver.
 * When the answer is "the user has to confirm", the confirmation the
 * system prepared is launched from here -- the dialog belongs to the
 * platform, and it names the application the way the platform names it.
 * The other answers are written where the operator can read them: taking
 * the place of the implant ends in the broadcast of the replacement,
 * which starts the service again.
 */
class InstallReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val status = intent?.getIntExtra(
            PackageInstaller.EXTRA_STATUS,
            PackageInstaller.STATUS_FAILURE,
        ) ?: PackageInstaller.STATUS_FAILURE
        val text = when (status) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                confirm(context, intent)
                "the system is waiting for the user to confirm the installation"
            }
            PackageInstaller.STATUS_SUCCESS -> "the new application was installed"
            else -> "the installation failed ($status): " +
                (intent?.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE)
                    ?: "no reason given")
        }
        try {
            File(context.filesDir, STATUS_FILE).writeText("update: $text\n")
        } catch (_: Throwable) {
            // The status is a convenience; the replacement broadcast is the fact.
        }
    }

    /** Launch the confirmation the system prepared, in its own window. */
    private fun confirm(context: Context, intent: Intent?) {
        val launch = intent?.getParcelableExtra<Intent>(Intent.EXTRA_INTENT) ?: return
        launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        try {
            context.startActivity(launch)
        } catch (_: Throwable) {
            // The session stays pending; the system asks again when the
            // application next runs.
        }
    }

    companion object {
        /** The action of the install session the task committed. */
        const val ACTION = "io.umbra.beacon.INSTALL_STATUS"

        /** Where the answer of the installer is written. */
        const val STATUS_FILE = "update.status"
    }
}
