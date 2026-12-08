package util;

import exception.SecurityFailureException;

import java.util.Base64;

/**
 * Utilitário de codificação: converte bytes para Base64 (usado no pacote e no certificado)
 * e para hexadecimal (usado para exibir hashes de forma legível).
 */
public final class EncodingUtil {

    private EncodingUtil() {
    }

    public static String toBase64(byte[] data) {
        return Base64.getEncoder().encodeToString(data);
    }

    public static byte[] fromBase64(String text) throws SecurityFailureException {
        try {
            return Base64.getDecoder().decode(text);
        } catch (IllegalArgumentException e) {
            throw new SecurityFailureException("Campo com Base64 inválido (pacote corrompido).");
        }
    }

    public static String toHex(byte[] data) {
        StringBuilder builder = new StringBuilder();
        for (byte b : data) {
            builder.append(String.format("%02x", b));
        }
        return builder.toString();
    }
}
