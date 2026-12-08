package cryptography;

import exception.SecurityFailureException;
import util.JsonUtil;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Pacote que trafega entre Alice e Bob. Contém a identificação do remetente, o certificado,
 * a chave AES cifrada, o IV, a mensagem cifrada, o hash e a assinatura (tudo em Base64).
 * Pode ser serializado para JSON e reconstruído a partir dele.
 */
public class SecurePacket {

    public static final String SENDER = "sender";
    public static final String CERTIFICATE = "certificate";
    public static final String ENCRYPTED_AES_KEY = "encryptedAesKey";
    public static final String IV = "iv";
    public static final String ENCRYPTED_MESSAGE = "encryptedMessage";
    public static final String SHA256_HASH = "sha256Hash";
    public static final String SIGNATURE = "signature";

    private final Map<String, String> fields = new LinkedHashMap<>();

    public void set(String key, String value) {
        fields.put(key, value);
    }

    /** Devolve o valor do campo ou lança exceção se ele não existir. */
    public String get(String key) throws SecurityFailureException {
        String value = fields.get(key);
        if (value == null) {
            throw new SecurityFailureException("Campo obrigatório ausente no pacote: " + key);
        }
        return value;
    }

    public SecurePacket copy() {
        SecurePacket clone = new SecurePacket();
        clone.fields.putAll(this.fields);
        return clone;
    }

    public String toJson() {
        return JsonUtil.toJson(fields);
    }

    public static SecurePacket fromJson(String json) throws SecurityFailureException {
        SecurePacket packet = new SecurePacket();
        packet.fields.putAll(JsonUtil.fromJson(json));
        return packet;
    }
}
