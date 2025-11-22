package tls13;

import java.util.List;
import java.util.Map;

/**
 * TLS 1.3 ServerHello Message Parser
 */
public class TLSServerHello {

    public static class ServerHello {
        public final int legacyVersion;
        public final byte[] serverRandom;
        public final byte[] sessionId;
        public final int cipherSuite;
        public final int compressionMethod;
        public final List<Integer> supportedVersions;
        public final List<TLSExtensions.KeyShareEntryParsed> keyShare;
        public final List<TLSExtensions.Extension> extensions;

        public ServerHello(int legacyVersion, byte[] serverRandom, byte[] sessionId, int cipherSuite, int compressionMethod, List<Integer> supportedVersions, List<TLSExtensions.KeyShareEntryParsed> keyShare, List<TLSExtensions.Extension> extensions) {
            this.legacyVersion = legacyVersion;
            this.serverRandom = serverRandom;
            this.sessionId = sessionId;
            this.cipherSuite = cipherSuite;
            this.compressionMethod = compressionMethod;
            this.supportedVersions = supportedVersions;
            this.keyShare = keyShare;
            this.extensions = extensions;
        }
    }

    public static ServerHello parseServerHello(byte[] serverHello) {
        // Skip Handshake Header (4 bytes)
        int offset = 4;
        byte[] body = serverHello; // We access body via offset

        // Legacy Version (2 bytes)
        TLSUtils.ReadResult verRes = TLSUtils.fromBytesUint16(body, offset);
        int legacyVersion = verRes.value;
        offset = verRes.newOffset;

        // Server Random (32 bytes)
        byte[] serverRandom = new byte[32];
        System.arraycopy(body, offset, serverRandom, 0, 32);
        offset += 32;

        // Session ID Length (1 byte)
        TLSUtils.ReadResult sessLenRes = TLSUtils.fromBytesUint8(body, offset);
        int sessionIdLen = sessLenRes.value;
        offset = sessLenRes.newOffset;

        // Session ID
        byte[] sessionId = null;
        if (sessionIdLen > 0) {
            sessionId = new byte[sessionIdLen];
            System.arraycopy(body, offset, sessionId, 0, sessionIdLen);
            offset += sessionIdLen;
        }

        // Cipher Suite (2 bytes)
        TLSUtils.ReadResult cipherRes = TLSUtils.fromBytesUint16(body, offset);
        int cipherSuite = cipherRes.value;
        offset = cipherRes.newOffset;

        // Compression Method (1 byte)
        TLSUtils.ReadResult compRes = TLSUtils.fromBytesUint8(body, offset);
        int compressionMethod = compRes.value;
        offset = compRes.newOffset;

        // Extensions Length (2 bytes)
        TLSUtils.ReadResult extLenRes = TLSUtils.fromBytesUint16(body, offset);
        int extensionsLen = extLenRes.value;
        offset = extLenRes.newOffset;

        // Extensions
        byte[] extensionsData = new byte[extensionsLen];
        System.arraycopy(body, offset, extensionsData, 0, extensionsLen);
        List<TLSExtensions.Extension> extensions = TLSExtensions.parseExtensions(extensionsData);

        // Extract key info
        List<Integer> supportedVersions = null;
        List<TLSExtensions.KeyShareEntryParsed> keyShare = null;

        for (TLSExtensions.Extension ext : extensions) {
            if (ext.type == 0x002b) { // supported_versions
                supportedVersions = TLSExtensions.parseExtensionSupportedVersions(ext.data);
            } else if (ext.type == 0x0033) { // key_share
                keyShare = TLSExtensions.parseExtensionKeyShare(ext.data);
            }
        }

        return new ServerHello(legacyVersion, serverRandom, sessionId, cipherSuite, compressionMethod, supportedVersions, keyShare, extensions);
    }
}
