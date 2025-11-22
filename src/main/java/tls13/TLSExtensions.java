package tls13;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * TLS 1.3 Extension Builder and Parser
 */
public class TLSExtensions {

    // ============================================================================
    // Extension Builder Functions
    // ============================================================================

    public static byte[] buildExtensionSupportedVersions(List<Integer> versions) {
        if (versions == null) {
            versions = new ArrayList<>();
            versions.add(TLSConstants.TLS_VERSION_1_3);
        }

        byte[] extType = TLSUtils.toBytesUint16(TLSConstants.EXTENSION_TYPE.get("supported_versions"));

        byte[] versionsData = new byte[0];
        for (int v : versions) {
            versionsData = TLSUtils.concat(versionsData, TLSUtils.toBytesUint16(v));
        }

        byte[] extData = TLSUtils.concat(TLSUtils.toBytesUint8(versionsData.length), versionsData);
        byte[] extLength = TLSUtils.toBytesUint16(extData.length);

        return TLSUtils.concat(extType, extLength, extData);
    }

    public static byte[] buildExtensionSupportedGroups(List<String> groups) {
        byte[] extType = TLSUtils.toBytesUint16(TLSConstants.EXTENSION_TYPE.get("supported_groups"));

        byte[] groupsData = new byte[0];
        for (String g : groups) {
            groupsData = TLSUtils.concat(groupsData, TLSUtils.toBytesUint16(TLSConstants.NAMED_GROUPS.get(g)));
        }

        byte[] extData = TLSUtils.concat(TLSUtils.toBytesUint16(groupsData.length), groupsData);
        byte[] extLength = TLSUtils.toBytesUint16(extData.length);

        return TLSUtils.concat(extType, extLength, extData);
    }

    public static byte[] buildExtensionServerName(String serverName) {
        // IDNA encoding is complex in Java without external libraries if we want full compliance,
        // but for simple ASCII domains it's just ASCII.
        // Java's java.net.IDN can be used.
        String host;
        try {
            host = java.net.IDN.toASCII(serverName);
        } catch (Exception e) {
            host = serverName; // Fallback
        }
        byte[] hostBytes = host.getBytes(StandardCharsets.US_ASCII);

        byte[] extType = TLSUtils.toBytesUint16(TLSConstants.EXTENSION_TYPE.get("server_name"));

        byte[] serverNameEntry = TLSUtils.concat(
                TLSUtils.toBytesUint8(0x00), // host_name type
                TLSUtils.toBytesUint16(hostBytes.length),
                hostBytes
        );

        byte[] serverNameList = TLSUtils.concat(TLSUtils.toBytesUint16(serverNameEntry.length), serverNameEntry);
        byte[] extLength = TLSUtils.toBytesUint16(serverNameList.length);

        return TLSUtils.concat(extType, extLength, serverNameList);
    }

    public static byte[] buildExtensionSignatureAlgorithms(List<String> schemes) {
        byte[] extType = TLSUtils.toBytesUint16(TLSConstants.EXTENSION_TYPE.get("signature_algorithms"));

        byte[] schemesData = new byte[0];
        for (String s : schemes) {
            schemesData = TLSUtils.concat(schemesData, TLSUtils.toBytesUint16(TLSConstants.SIGNATURE_SCHEMES.get(s)));
        }

        byte[] extData = TLSUtils.concat(TLSUtils.toBytesUint16(schemesData.length), schemesData);
        byte[] extLength = TLSUtils.toBytesUint16(extData.length);

        return TLSUtils.concat(extType, extLength, extData);
    }

    public static byte[] buildExtensionSignatureAlgorithmsCert(List<String> schemes) {
        byte[] extType = TLSUtils.toBytesUint16(TLSConstants.EXTENSION_TYPE.get("signature_algorithms_cert"));

        byte[] schemesData = new byte[0];
        for (String s : schemes) {
            schemesData = TLSUtils.concat(schemesData, TLSUtils.toBytesUint16(TLSConstants.SIGNATURE_SCHEMES.get(s)));
        }

        byte[] extData = TLSUtils.concat(TLSUtils.toBytesUint16(schemesData.length), schemesData);
        byte[] extLength = TLSUtils.toBytesUint16(extData.length);

        return TLSUtils.concat(extType, extLength, extData);
    }

    public static byte[] buildExtensionAlpn(List<String> protocols) {
        if (protocols == null || protocols.isEmpty()) {
            throw new IllegalArgumentException("ALPN protocols list cannot be empty");
        }

        byte[] extType = TLSUtils.toBytesUint16(TLSConstants.EXTENSION_TYPE.get("application_layer_protocol_negotiation"));

        byte[] protocolList = new byte[0];
        for (String proto : protocols) {
            byte[] encoded = proto.getBytes(StandardCharsets.US_ASCII);
            if (encoded.length == 0 || encoded.length > 255) {
                throw new IllegalArgumentException("Invalid ALPN protocol: " + proto);
            }
            protocolList = TLSUtils.concat(protocolList, TLSUtils.toBytesUint8(encoded.length), encoded);
        }

        byte[] extData = TLSUtils.concat(TLSUtils.toBytesUint16(protocolList.length), protocolList);
        byte[] extLength = TLSUtils.toBytesUint16(extData.length);

        return TLSUtils.concat(extType, extLength, extData);
    }

    private static byte[] encodeKeyShareEntry(String group, byte[] publicKey) {
        byte[] groupBytes = TLSUtils.toBytesUint16(TLSConstants.NAMED_GROUPS.get(group));
        byte[] keyLength = TLSUtils.toBytesUint16(publicKey.length);
        return TLSUtils.concat(groupBytes, keyLength, publicKey);
    }

    public static class KeyShareEntry {
        public final String group;
        public final byte[] publicKey;

        public KeyShareEntry(String group, byte[] publicKey) {
            this.group = group;
            this.publicKey = publicKey;
        }
    }

    public static byte[] buildExtensionKeyShare(List<KeyShareEntry> entries) {
        byte[] extType = TLSUtils.toBytesUint16(TLSConstants.EXTENSION_TYPE.get("key_share"));

        byte[] entriesBytes = new byte[0];
        for (KeyShareEntry entry : entries) {
            entriesBytes = TLSUtils.concat(entriesBytes, encodeKeyShareEntry(entry.group, entry.publicKey));
        }

        byte[] extData = TLSUtils.concat(TLSUtils.toBytesUint16(entriesBytes.length), entriesBytes);
        byte[] extLength = TLSUtils.toBytesUint16(extData.length);

        return TLSUtils.concat(extType, extLength, extData);
    }

    public static byte[] buildExtensionKeyShare(String group, byte[] publicKey) {
        List<KeyShareEntry> entries = new ArrayList<>();
        entries.add(new KeyShareEntry(group, publicKey));
        return buildExtensionKeyShare(entries);
    }

    public static byte[] buildExtensionPskKeyExchangeModes(List<Integer> modes) {
        if (modes == null || modes.isEmpty()) {
            throw new IllegalArgumentException("psk_key_exchange_modes cannot be empty");
        }

        byte[] extType = TLSUtils.toBytesUint16(TLSConstants.EXTENSION_TYPE.get("psk_key_exchange_modes"));
        byte[] modesData = new byte[0];
        for (int mode : modes) {
            modesData = TLSUtils.concat(modesData, TLSUtils.toBytesUint8(mode));
        }

        byte[] extData = TLSUtils.concat(TLSUtils.toBytesUint8(modesData.length), modesData);
        byte[] extLength = TLSUtils.toBytesUint16(extData.length);

        return TLSUtils.concat(extType, extLength, extData);
    }

    public static byte[] buildExtensionKeyShareEmpty() {
        byte[] extType = TLSUtils.toBytesUint16(TLSConstants.EXTENSION_TYPE.get("key_share"));
        byte[] extData = TLSUtils.toBytesUint16(0);
        byte[] extLength = TLSUtils.toBytesUint16(extData.length);
        return TLSUtils.concat(extType, extLength, extData);
    }

    // ============================================================================
    // Extension Parser Functions
    // ============================================================================

    public static class Extension {
        public final int type;
        public final int length;
        public final byte[] data;

        public Extension(int type, int length, byte[] data) {
            this.type = type;
            this.length = length;
            this.data = data;
        }
    }

    public static List<Extension> parseExtensions(byte[] extensionsData) {
        List<Extension> extensions = new ArrayList<>();
        int offset = 0;

        while (offset < extensionsData.length) {
            TLSUtils.ReadResult typeRes = TLSUtils.fromBytesUint16(extensionsData, offset);
            int extType = typeRes.value;
            offset = typeRes.newOffset;

            TLSUtils.ReadResult lenRes = TLSUtils.fromBytesUint16(extensionsData, offset);
            int extLength = lenRes.value;
            offset = lenRes.newOffset;

            byte[] extData = new byte[extLength];
            System.arraycopy(extensionsData, offset, extData, 0, extLength);
            offset += extLength;

            extensions.add(new Extension(extType, extLength, extData));
        }

        return extensions;
    }

    public static List<Integer> parseExtensionSupportedVersions(byte[] extData) {
        List<Integer> versions = new ArrayList<>();
        if (extData.length < 1) {
            return versions;
        }

        int versionsLen = extData[0] & 0xFF;
        int offset = 1;

        while (offset + 2 <= extData.length) {
            TLSUtils.ReadResult res = TLSUtils.fromBytesUint16(extData, offset);
            versions.add(res.value);
            offset = res.newOffset;
        }

        return versions;
    }

    public static List<Integer> parseExtensionSupportedGroups(byte[] extData) {
        List<Integer> groups = new ArrayList<>();
        TLSUtils.ReadResult lenRes = TLSUtils.fromBytesUint16(extData, 0);
        int offset = lenRes.newOffset;

        while (offset < extData.length) {
            TLSUtils.ReadResult res = TLSUtils.fromBytesUint16(extData, offset);
            groups.add(res.value);
            offset = res.newOffset;
        }

        return groups;
    }

    public static class KeyShareEntryParsed {
        public final int group;
        public final byte[] key;

        public KeyShareEntryParsed(int group, byte[] key) {
            this.group = group;
            this.key = key;
        }
    }

    public static List<KeyShareEntryParsed> parseExtensionKeyShare(byte[] extData) {
        List<KeyShareEntryParsed> entries = new ArrayList<>();

        if (extData == null || extData.length == 0) {
            return entries;
        }

        // HRR: selected_group (2 bytes)
        if (extData.length == 2) {
            TLSUtils.ReadResult res = TLSUtils.fromBytesUint16(extData, 0);
            entries.add(new KeyShareEntryParsed(res.value, null));
            return entries;
        }

        // ClientHello: length-prefixed list
        // Check if it looks like a ClientHello key_share (starts with 2-byte length)
        // But wait, ServerHello key_share is just one entry (group + key_exchange)
        // The Python code distinguishes based on structure.
        // "ServerHello: single entry without length prefix"
        // "ClientHello: length-prefixed list"
        
        // Let's try to parse as ClientHello first (length prefix)
        int totalLen = ((extData[0] & 0xFF) << 8) | (extData[1] & 0xFF);
        if (totalLen + 2 == extData.length) {
            int offset = 2;
            while (offset + 4 <= extData.length) {
                TLSUtils.ReadResult groupRes = TLSUtils.fromBytesUint16(extData, offset);
                int groupId = groupRes.value;
                offset = groupRes.newOffset;

                TLSUtils.ReadResult keyLenRes = TLSUtils.fromBytesUint16(extData, offset);
                int keyLen = keyLenRes.value;
                offset = keyLenRes.newOffset;

                byte[] keyData = new byte[keyLen];
                System.arraycopy(extData, offset, keyData, 0, keyLen);
                offset += keyLen;

                entries.add(new KeyShareEntryParsed(groupId, keyData));
            }
            return entries;
        }

        // ServerHello: single entry without length prefix
        int offset = 0;
        while (offset + 4 <= extData.length) {
            TLSUtils.ReadResult groupRes = TLSUtils.fromBytesUint16(extData, offset);
            int groupId = groupRes.value;
            offset = groupRes.newOffset;

            TLSUtils.ReadResult keyLenRes = TLSUtils.fromBytesUint16(extData, offset);
            int keyLen = keyLenRes.value;
            offset = keyLenRes.newOffset;

            byte[] keyData = new byte[keyLen];
            System.arraycopy(extData, offset, keyData, 0, keyLen);
            offset += keyLen;

            entries.add(new KeyShareEntryParsed(groupId, keyData));
        }

        return entries;
    }
}
