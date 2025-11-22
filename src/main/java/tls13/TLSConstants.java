package tls13;

import java.util.HashMap;
import java.util.Map;

/**
 * TLS 1.3 Constants defined in RFC 8446
 */
public class TLSConstants {

    // Handshake Message Types
    public static final int HANDSHAKE_TYPE_CLIENT_HELLO = 0x01;
    public static final int HANDSHAKE_TYPE_SERVER_HELLO = 0x02;
    public static final int HANDSHAKE_TYPE_NEW_SESSION_TICKET = 0x04;
    public static final int HANDSHAKE_TYPE_END_OF_EARLY_DATA = 0x05;
    public static final int HANDSHAKE_TYPE_ENCRYPTED_EXTENSIONS = 0x08;
    public static final int HANDSHAKE_TYPE_CERTIFICATE = 0x0b;
    public static final int HANDSHAKE_TYPE_CERTIFICATE_REQUEST = 0x0d;
    public static final int HANDSHAKE_TYPE_CERTIFICATE_VERIFY = 0x0f;
    public static final int HANDSHAKE_TYPE_FINISHED = 0x14;
    public static final int HANDSHAKE_TYPE_KEY_UPDATE = 0x18;
    public static final int HANDSHAKE_TYPE_MESSAGE_HASH = 0xfe;

    // TLS Versions
    public static final int TLS_VERSION_1_0 = 0x0301;
    public static final int TLS_VERSION_1_1 = 0x0302;
    public static final int TLS_VERSION_1_2 = 0x0303; // TLS 1.2 (for compatibility)
    public static final int TLS_VERSION_1_3 = 0x0304; // TLS 1.3

    // TLS 1.3 Cipher Suites (RFC 8446)
    public static final Map<String, Integer> CIPHER_SUITES = new HashMap<>();
    public static final Map<Integer, String> CIPHER_SUITES_REVERSE = new HashMap<>();

    static {
        CIPHER_SUITES.put("TLS_AES_256_GCM_SHA384", 0x1302);
        CIPHER_SUITES.put("TLS_CHACHA20_POLY1305_SHA256", 0x1303);
        CIPHER_SUITES.put("TLS_AES_128_GCM_SHA256", 0x1301);
        CIPHER_SUITES.put("TLS_AES_128_CCM_8_SHA256", 0x1305);
        CIPHER_SUITES.put("TLS_AES_128_CCM_SHA256", 0x1304);

        for (Map.Entry<String, Integer> entry : CIPHER_SUITES.entrySet()) {
            CIPHER_SUITES_REVERSE.put(entry.getValue(), entry.getKey());
        }
    }

    // Named Groups (RFC 8446)
    public static final Map<String, Integer> NAMED_GROUPS = new HashMap<>();
    public static final Map<Integer, String> NAMED_GROUPS_REVERSE = new HashMap<>();

    static {
        NAMED_GROUPS.put("x25519", 0x001d);
        NAMED_GROUPS.put("secp256r1", 0x0017);
        NAMED_GROUPS.put("secp384r1", 0x0018);
        NAMED_GROUPS.put("secp521r1", 0x0019);
        NAMED_GROUPS.put("x448", 0x001e);
        NAMED_GROUPS.put("ffdhe2048", 0x0100);
        NAMED_GROUPS.put("ffdhe3072", 0x0101);
        NAMED_GROUPS.put("ffdhe4096", 0x0102);

        for (Map.Entry<String, Integer> entry : NAMED_GROUPS.entrySet()) {
            NAMED_GROUPS_REVERSE.put(entry.getValue(), entry.getKey());
        }
    }

    // Extension Types (RFC 8446)
    public static final Map<String, Integer> EXTENSION_TYPE = new HashMap<>();
    public static final Map<Integer, String> EXTENSION_TYPE_REVERSE = new HashMap<>();

    static {
        EXTENSION_TYPE.put("server_name", 0x0000);
        EXTENSION_TYPE.put("max_fragment_length", 0x0001);
        EXTENSION_TYPE.put("status_request", 0x0005);
        EXTENSION_TYPE.put("supported_groups", 0x000a);
        EXTENSION_TYPE.put("signature_algorithms", 0x000d);
        EXTENSION_TYPE.put("use_srtp", 0x000e);
        EXTENSION_TYPE.put("heartbeat", 0x000f);
        EXTENSION_TYPE.put("application_layer_protocol_negotiation", 0x0010);
        EXTENSION_TYPE.put("signed_certificate_timestamp", 0x0012);
        EXTENSION_TYPE.put("client_certificate_type", 0x0013);
        EXTENSION_TYPE.put("server_certificate_type", 0x0014);
        EXTENSION_TYPE.put("padding", 0x0015);
        EXTENSION_TYPE.put("encrypt_then_mac", 0x0016);
        EXTENSION_TYPE.put("extended_master_secret", 0x0017);
        EXTENSION_TYPE.put("certificate_authorities", 0x0019);
        EXTENSION_TYPE.put("oid_filters", 0x001b);
        EXTENSION_TYPE.put("post_handshake_auth", 0x0019);
        EXTENSION_TYPE.put("signature_algorithms_cert", 0x0032);
        EXTENSION_TYPE.put("key_share", 0x0033);
        EXTENSION_TYPE.put("supported_versions", 0x002b);
        EXTENSION_TYPE.put("psk_key_exchange_modes", 0x002d);
        EXTENSION_TYPE.put("record_size_limit", 0x001f);
        EXTENSION_TYPE.put("preshared_key", 0x0029);

        for (Map.Entry<String, Integer> entry : EXTENSION_TYPE.entrySet()) {
            EXTENSION_TYPE_REVERSE.put(entry.getValue(), entry.getKey());
        }
    }

    // Signature Algorithms (RFC 8446)
    public static final Map<String, Integer> SIGNATURE_SCHEMES = new HashMap<>();
    public static final Map<Integer, String> SIGNATURE_SCHEMES_REVERSE = new HashMap<>();

    static {
        SIGNATURE_SCHEMES.put("rsa_pkcs1_sha256", 0x0401);
        SIGNATURE_SCHEMES.put("rsa_pkcs1_sha384", 0x0501);
        SIGNATURE_SCHEMES.put("rsa_pkcs1_sha512", 0x0601);
        SIGNATURE_SCHEMES.put("ecdsa_secp256r1_sha256", 0x0403);
        SIGNATURE_SCHEMES.put("ecdsa_secp384r1_sha384", 0x0503);
        SIGNATURE_SCHEMES.put("ecdsa_secp521r1_sha512", 0x0603);
        SIGNATURE_SCHEMES.put("rsa_pss_rsae_sha256", 0x0804);
        SIGNATURE_SCHEMES.put("rsa_pss_rsae_sha384", 0x0805);
        SIGNATURE_SCHEMES.put("rsa_pss_rsae_sha512", 0x0806);
        SIGNATURE_SCHEMES.put("ed25519", 0x0807);
        SIGNATURE_SCHEMES.put("ed448", 0x0808);
        SIGNATURE_SCHEMES.put("rsa_pss_pss_sha256", 0x0809);
        SIGNATURE_SCHEMES.put("rsa_pss_pss_sha384", 0x080a);
        SIGNATURE_SCHEMES.put("rsa_pss_pss_sha512", 0x080b);

        for (Map.Entry<String, Integer> entry : SIGNATURE_SCHEMES.entrySet()) {
            SIGNATURE_SCHEMES_REVERSE.put(entry.getValue(), entry.getKey());
        }
    }

    // Compression Methods
    public static final int COMPRESSION_METHOD_NULL = 0x00;
    public static final int COMPRESSION_METHOD_DEFLATE = 0x01;

    // Content Type
    public static final int CONTENT_TYPE_CHANGE_CIPHER_SPEC = 0x14;
    public static final int CONTENT_TYPE_ALERT = 0x15;
    public static final int CONTENT_TYPE_HANDSHAKE = 0x16;
    public static final int CONTENT_TYPE_APPLICATION_DATA = 0x17;
    public static final int CONTENT_TYPE_HEARTBEAT = 0x18;
}
