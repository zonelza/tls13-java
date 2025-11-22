package tls13;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * TLS 1.3 ClientHello Message Builder
 */
public class TLSClientHello {

    public static byte[] generateClientRandom() {
        byte[] random = new byte[32];
        new SecureRandom().nextBytes(random);
        return random;
    }

    public static byte[] buildClientHello(
            byte[] clientRandom,
            List<String> cipherSuites,
            List<String> supportedGroups,
            List<String> signatureAlgorithms,
            List<String> signatureAlgorithmsCert,
            byte[] sessionId,
            String keyShareGroup,
            byte[] keySharePublicKey,
            List<TLSExtensions.KeyShareEntry> keyShareEntries,
            List<Integer> supportedVersions,
            String serverName,
            List<String> alpnProtocols,
            List<Integer> pskKeyExchangeModes
    ) {
        // 1. Protocol Version (2 bytes) - TLS 1.2 for compatibility
        byte[] legacyVersion = TLSUtils.toBytesUint16(TLSConstants.TLS_VERSION_1_2);

        // 2. Random (32 bytes)
        byte[] random = clientRandom;

        // 3. Session ID
        byte[] sessionIdData;
        if (sessionId != null && sessionId.length > 0) {
            sessionIdData = TLSUtils.concat(TLSUtils.toBytesUint8(sessionId.length), sessionId);
        } else {
            sessionIdData = TLSUtils.toBytesUint8(0);
        }

        // 4. Cipher Suites
        byte[] cipherSuitesData = new byte[0];
        for (String cs : cipherSuites) {
            cipherSuitesData = TLSUtils.concat(cipherSuitesData, TLSUtils.toBytesUint16(TLSConstants.CIPHER_SUITES.get(cs)));
        }
        byte[] cipherSuitesField = TLSUtils.concat(TLSUtils.toBytesUint16(cipherSuitesData.length), cipherSuitesData);

        // 5. Compression Methods (1 byte length + 1 byte method)
        byte[] compressionMethods = TLSUtils.concat(TLSUtils.toBytesUint8(1), TLSUtils.toBytesUint8(TLSConstants.COMPRESSION_METHOD_NULL));

        // 6. Extensions
        List<byte[]> extensions = new ArrayList<>();

        // supported_versions
        extensions.add(TLSExtensions.buildExtensionSupportedVersions(supportedVersions));

        // supported_groups
        extensions.add(TLSExtensions.buildExtensionSupportedGroups(supportedGroups));

        // signature_algorithms
        extensions.add(TLSExtensions.buildExtensionSignatureAlgorithms(signatureAlgorithms));

        // signature_algorithms_cert
        extensions.add(TLSExtensions.buildExtensionSignatureAlgorithmsCert(signatureAlgorithmsCert));

        // key_share
        if (keyShareEntries != null && !keyShareEntries.isEmpty()) {
            extensions.add(TLSExtensions.buildExtensionKeyShare(keyShareEntries));
        } else if (keyShareGroup != null && keySharePublicKey != null) {
            extensions.add(TLSExtensions.buildExtensionKeyShare(keyShareGroup, keySharePublicKey));
        } else {
            extensions.add(TLSExtensions.buildExtensionKeyShareEmpty());
        }

        // server_name
        if (serverName != null) {
            extensions.add(TLSExtensions.buildExtensionServerName(serverName));
        }

        // ALPN
        if (alpnProtocols != null && !alpnProtocols.isEmpty()) {
            extensions.add(TLSExtensions.buildExtensionAlpn(alpnProtocols));
        }

        // psk_key_exchange_modes
        if (pskKeyExchangeModes != null && !pskKeyExchangeModes.isEmpty()) {
            extensions.add(TLSExtensions.buildExtensionPskKeyExchangeModes(pskKeyExchangeModes));
        }

        byte[] extensionsData = new byte[0];
        for (byte[] ext : extensions) {
            extensionsData = TLSUtils.concat(extensionsData, ext);
        }
        byte[] extensionsField = TLSUtils.concat(TLSUtils.toBytesUint16(extensionsData.length), extensionsData);

        // Body
        byte[] clientHelloBody = TLSUtils.concat(
                legacyVersion,
                random,
                sessionIdData,
                cipherSuitesField,
                compressionMethods,
                extensionsField
        );

        // Handshake Header
        byte[] handshakeType = TLSUtils.toBytesUint8(TLSConstants.HANDSHAKE_TYPE_CLIENT_HELLO);
        byte[] handshakeLength = TLSUtils.toBytesUint24(clientHelloBody.length);

        return TLSUtils.concat(handshakeType, handshakeLength, clientHelloBody);
    }
}
