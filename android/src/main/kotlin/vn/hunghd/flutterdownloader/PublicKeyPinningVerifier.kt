package vn.hunghd.flutterdownloader

import android.util.Base64
import java.security.MessageDigest
import java.security.cert.X509Certificate
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLSession

class PublicKeyPinningVerifier(
    private val pinnedPublicKeyHashes: Set<String>,
    private val hostnameVerifier: HostnameVerifier = HttpsURLConnection.getDefaultHostnameVerifier()
) : HostnameVerifier {

    override fun verify(hostname: String, session: SSLSession): Boolean {
        if (!hostnameVerifier.verify(hostname, session)) return false
        val leaf = try {
            session.peerCertificates.firstOrNull() as? X509Certificate
        } catch (e: SSLPeerUnverifiedException) {
            null
        } ?: return false
        return publicKeyHash(leaf.publicKey.encoded) in pinnedPublicKeyHashes
    }

    companion object {
        fun publicKeyHash(subjectPublicKeyInfo: ByteArray): String =
            Base64.encodeToString(
                MessageDigest.getInstance("SHA-256").digest(subjectPublicKeyInfo),
                Base64.NO_WRAP
            )
    }
}
