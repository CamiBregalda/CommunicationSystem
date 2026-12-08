package cryptography;

import exception.SecurityFailureException;
import util.JsonUtil;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Certificado digital simulado, representado em JSON. Associa um titular (subject) a uma chave
 * pública e é assinado por uma Autoridade Certificadora. Todos os campos, exceto a assinatura
 * da CA, compõem o conteúdo assinado.
 */
public class DigitalCertificate {

    private final String serial;
    private final String subject;
    private final String issuer;
    private final String validFrom;
    private final String validTo;
    private final String publicKey;   // Base64
    private final String caSignature; // Base64

    public DigitalCertificate(String serial, String subject, String issuer, String validFrom,
                              String validTo, String publicKey, String caSignature) {
        this.serial = serial;
        this.subject = subject;
        this.issuer = issuer;
        this.validFrom = validFrom;
        this.validTo = validTo;
        this.publicKey = publicKey;
        this.caSignature = caSignature;
    }

    /**
     * Conteúdo canônico sobre o qual a CA assina: campos em ordem fixa separados por "|".
     * Assim, espaços ou quebras de linha do JSON não afetam a assinatura, mas qualquer
     * mudança de valor a invalida.
     */
    public static byte[] buildSignedContent(String serial, String subject, String issuer,
                                            String validFrom, String validTo, String publicKey) {
        String content = serial + "|" + subject + "|" + issuer + "|" + validFrom + "|" + validTo + "|" + publicKey;
        return content.getBytes(StandardCharsets.UTF_8);
    }

    public byte[] getSignedContent() {
        return buildSignedContent(serial, subject, issuer, validFrom, validTo, publicKey);
    }

    public String toJson() {
        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("serial", serial);
        fields.put("subject", subject);
        fields.put("issuer", issuer);
        fields.put("validFrom", validFrom);
        fields.put("validTo", validTo);
        fields.put("publicKey", publicKey);
        fields.put("caSignature", caSignature);
        return JsonUtil.toJson(fields);
    }

    public static DigitalCertificate fromJson(String json) throws SecurityFailureException {
        Map<String, String> fields = JsonUtil.fromJson(json);
        return new DigitalCertificate(
                required(fields, "serial"), required(fields, "subject"), required(fields, "issuer"),
                required(fields, "validFrom"), required(fields, "validTo"),
                required(fields, "publicKey"), required(fields, "caSignature"));
    }

    private static String required(Map<String, String> fields, String key) throws SecurityFailureException {
        String value = fields.get(key);
        if (value == null) {
            throw new SecurityFailureException("Certificado sem o campo obrigatório: " + key);
        }
        return value;
    }

    public String getSerial() { return serial; }
    public String getSubject() { return subject; }
    public String getIssuer() { return issuer; }
    public String getValidFrom() { return validFrom; }
    public String getValidTo() { return validTo; }
    public String getPublicKey() { return publicKey; }
    public String getCaSignature() { return caSignature; }
}
