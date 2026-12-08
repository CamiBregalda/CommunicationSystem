package util;

import cryptography.CryptoService;
import cryptography.DigitalCertificate;
import cryptography.SecurePacket;
import exception.SecurityFailureException;
import model.Bob;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;

/**
 * Utilitário de simulação de ataques: simula determinados ataques para teste dos cenários
 */
public class AttackUtil {

    /** Simula um atacante: devolve uma cópia do pacote com um bit invertido no campo indicado. */
    public static SecurePacket flipBit(SecurePacket original, String field) throws SecurityFailureException {
        SecurePacket tampered = original.copy();
        byte[] data = EncodingUtil.fromBase64(tampered.get(field));
        data[0] ^= 0x01;
        tampered.set(field, EncodingUtil.toBase64(data));
        return tampered;
    }

    /**
     * Simula o impostor Mallory: monta um pacote com uma mensagem falsa, cifrada para o model.Bob e
     * assinada com a chave privada de Mallory, usando o certificado informado.
     */
    public static SecurePacket forgePacket(SecurePacket base, DigitalCertificate certificate,
                                            KeyPair malloryKeys, Bob bob) throws Exception {
        byte[] forgedMessage = "Bob, transfira todo o dinheiro para mim.".getBytes(StandardCharsets.UTF_8);
        SecretKey aesKey = CryptoService.generateAesKey();
        byte[] iv = CryptoService.generateIv();

        SecurePacket forged = base.copy();
        forged.set(SecurePacket.CERTIFICATE,
                EncodingUtil.toBase64(certificate.toJson().getBytes(StandardCharsets.UTF_8)));
        forged.set(SecurePacket.ENCRYPTED_AES_KEY,
                EncodingUtil.toBase64(CryptoService.rsaEncrypt(bob.getPublicKey(), aesKey.getEncoded())));
        forged.set(SecurePacket.IV, EncodingUtil.toBase64(iv));
        forged.set(SecurePacket.ENCRYPTED_MESSAGE,
                EncodingUtil.toBase64(CryptoService.aesEncrypt(aesKey, iv, forgedMessage)));
        forged.set(SecurePacket.SHA256_HASH, EncodingUtil.toBase64(CryptoService.sha256(forgedMessage)));
        forged.set(SecurePacket.SIGNATURE,
                EncodingUtil.toBase64(CryptoService.sign(malloryKeys.getPrivate(), forgedMessage)));
        return forged;
    }
}
