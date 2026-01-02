/*
 * Copyright 2026 New Vector Ltd.
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial
 * Please see LICENSE files in the repository root for full details.
 */

package im.vector.app.features.importer

import android.app.Service
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.RemoteException
import dagger.hilt.android.AndroidEntryPoint
import im.vector.app.core.di.ActiveSessionHolder
import kotlinx.coroutines.runBlocking
import timber.log.Timber
import javax.inject.Inject

@AndroidEntryPoint
class ImporterService : Service() {
    private companion object {
        /**
         * Command to the service to get the data.
         */
        const val MSG_GET_DATA = 1

        const val KEY_ERROR_STR = "error"
        const val KEY_USER_ID_STR = "userId"
        const val KEY_IS_VERIFIED_BOOLEAN = "isVerified"
        const val KEY_MASTER_PRIVATE_KEY_STR = "masterPrivateKey"
        const val KEY_USER_PRIVATE_KEY_STR = "userPrivateKey"
        const val KEY_SELF_SIGNING_PRIVATE_KEY_STR = "selfSigningPrivateKey"
        const val KEY_KEY_BACKUP_KEY_STR = "keyBackupKey"
    }

    @Inject lateinit var activeSessionHolder: ActiveSessionHolder
    private val signaturePermissionChecker = SignaturePermissionChecker()

    /**
     * Handler of incoming messages from clients.
     */
    private inner class IncomingHandler : Handler(Looper.getMainLooper()) {
        override fun handleMessage(msg: Message) {
            Timber.w("ImporterService: handling message ${msg.what}")
            val replyTo = msg.replyTo
            if (replyTo == null) {
                Timber.e("ImporterService: no replyTo in the message, cannot answer")
            } else {
                val bundle = Bundle()
                if (signaturePermissionChecker.check(msg.sendingUid, packageManager)) {
                    Timber.w("ImporterService: Authorized caller")
                    when (msg.what) {
                        MSG_GET_DATA -> bundle.putSessionData()
                        else -> bundle.putString(KEY_ERROR_STR, "Unknown command ${msg.what}")
                    }
                } else {
                    Timber.w("ImporterService: Unauthorized caller")
                    bundle.putString(KEY_ERROR_STR, "Unauthorized")
                }
                replyTo.sendResponse(msg.what, bundle)
            }
        }
    }

    private fun Bundle.putSessionData() {
        val session = activeSessionHolder.getSafeActiveSession()
        if (session == null) {
            // Keep an empty Bundle to indicate that there is no session
        } else {
            putString(KEY_USER_ID_STR, session.myUserId)
            val crossSigningService = session.cryptoService().crossSigningService()
            val keysBackupService = session.cryptoService().keysBackupService()
            runBlocking {
                // TODO Use method exposed by the SDK (see https://github.com/matrix-org/matrix-rust-sdk/issues/6037)
                putBoolean(KEY_IS_VERIFIED_BOOLEAN, crossSigningService.isCrossSigningVerified())
                crossSigningService.getCrossSigningPrivateKeys()?.let { privateKeys ->
                    putString(KEY_MASTER_PRIVATE_KEY_STR, privateKeys.master)
                    putString(KEY_SELF_SIGNING_PRIVATE_KEY_STR, privateKeys.selfSigned)
                    putString(KEY_USER_PRIVATE_KEY_STR, privateKeys.user)
                }
                val keyBackupKey = keysBackupService.getKeyBackupRecoveryKeyInfo()?.recoveryKey?.toBase64()
                putString(KEY_KEY_BACKUP_KEY_STR, keyBackupKey)
            }
        }
    }

    private fun Messenger.sendResponse(what: Int, bundle: Bundle) {
        Timber.d("ImporterService: send response to client")
        try {
            val message = Message.obtain(null, what).also {
                it.data = bundle
            }
            send(message)
        } catch (e: RemoteException) {
            // The client is dead.
            Timber.e(e, "ImporterService: The client is dead.")
        }
    }

    /**
     * When binding to the service, we return an interface to our messenger
     * for sending messages to the service.
     */
    override fun onBind(intent: Intent): IBinder? {
        Timber.w("ImporterService: onBind")
        val messenger = Messenger(IncomingHandler())
        return messenger.binder
    }

    override fun onUnbind(intent: Intent?): Boolean {
        Timber.w("ImporterService: onUnbind")
        return super.onUnbind(intent)
    }
}
