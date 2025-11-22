package tls13;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * TLS Utility functions for data packing, unpacking and format conversion.
 */
public class TLSUtils {

    // ============================================================================
    // Data Packing Functions
    // ============================================================================

    /**
     * Convert 8-bit unsigned integer to bytes (Big Endian)
     */
    public static byte[] toBytesUint8(int value) {
        return new byte[]{(byte) (value & 0xFF)};
    }

    /**
     * Convert 16-bit unsigned integer to bytes (Big Endian)
     */
    public static byte[] toBytesUint16(int value) {
        byte[] bytes = new byte[2];
        bytes[0] = (byte) ((value >> 8) & 0xFF);
        bytes[1] = (byte) (value & 0xFF);
        return bytes;
    }

    /**
     * Convert 24-bit unsigned integer to bytes (3 bytes, Big Endian)
     */
    public static byte[] toBytesUint24(int value) {
        byte[] bytes = new byte[3];
        bytes[0] = (byte) ((value >> 16) & 0xFF);
        bytes[1] = (byte) ((value >> 8) & 0xFF);
        bytes[2] = (byte) (value & 0xFF);
        return bytes;
    }

    /**
     * Convert 32-bit unsigned integer to bytes (Big Endian)
     */
    public static byte[] toBytesUint32(long value) {
        byte[] bytes = new byte[4];
        bytes[0] = (byte) ((value >> 24) & 0xFF);
        bytes[1] = (byte) ((value >> 16) & 0xFF);
        bytes[2] = (byte) ((value >> 8) & 0xFF);
        bytes[3] = (byte) (value & 0xFF);
        return bytes;
    }

    // ============================================================================
    // Data Unpacking Functions
    // ============================================================================

    public static class ReadResult {
        public final int value;
        public final long longValue;
        public final int newOffset;

        public ReadResult(int value, int newOffset) {
            this.value = value;
            this.longValue = value;
            this.newOffset = newOffset;
        }
        
        public ReadResult(long value, int newOffset) {
            this.value = (int) value;
            this.longValue = value;
            this.newOffset = newOffset;
        }
    }

    /**
     * Read 8-bit unsigned integer from bytes, return (value, new_offset)
     */
    public static ReadResult fromBytesUint8(byte[] data, int offset) {
        int value = data[offset] & 0xFF;
        return new ReadResult(value, offset + 1);
    }

    /**
     * Read 16-bit unsigned integer from bytes, return (value, new_offset)
     */
    public static ReadResult fromBytesUint16(byte[] data, int offset) {
        int value = ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
        return new ReadResult(value, offset + 2);
    }

    /**
     * Read 24-bit unsigned integer from bytes, return (value, new_offset)
     */
    public static ReadResult fromBytesUint24(byte[] data, int offset) {
        int value = ((data[offset] & 0xFF) << 16) |
                    ((data[offset + 1] & 0xFF) << 8) |
                    (data[offset + 2] & 0xFF);
        return new ReadResult(value, offset + 3);
    }

    /**
     * Read 32-bit unsigned integer from bytes, return (value, new_offset)
     */
    public static ReadResult fromBytesUint32(byte[] data, int offset) {
        long value = ((long)(data[offset] & 0xFF) << 24) |
                     ((long)(data[offset + 1] & 0xFF) << 16) |
                     ((long)(data[offset + 2] & 0xFF) << 8) |
                     ((long)(data[offset + 3] & 0xFF));
        return new ReadResult(value, offset + 4);
    }

    // ============================================================================
    // Helper Functions
    // ============================================================================

    /**
     * Convert bytes to hex string
     */
    public static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
    
    public static String bytesToHex(byte[] bytes, int maxLength) {
        String hex = bytesToHex(bytes);
        if (hex.length() > maxLength) {
            return hex.substring(0, maxLength) + "...";
        }
        return hex;
    }
    
    public static byte[] hexToBytes(String s) {
        int len = s.length();
        byte[] data = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            data[i / 2] = (byte) ((Character.digit(s.charAt(i), 16) << 4)
                                 + Character.digit(s.charAt(i+1), 16));
        }
        return data;
    }
    
    public static byte[] concat(byte[]... arrays) {
        int totalLength = 0;
        for (byte[] array : arrays) {
            if (array != null) {
                totalLength += array.length;
            }
        }
        byte[] result = new byte[totalLength];
        int currentIndex = 0;
        for (byte[] array : arrays) {
            if (array != null) {
                System.arraycopy(array, 0, result, currentIndex, array.length);
                currentIndex += array.length;
            }
        }
        return result;
    }
}
