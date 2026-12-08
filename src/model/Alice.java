package model;

import cryptography.CertificateAuthority;
import cryptography.CryptoService;
import cryptography.DigitalCertificate;
import cryptography.SecurePacket;
import util.EncodingUtil;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PublicKey;
import javax.crypto.SecretKey;

/**
 * Remetente da comunicação. Possui um par de chaves RSA e um certificado emitido pela CA.
 * O método send calcula o hash, assina a mensagem, cifra-a com AES, protege a chave AES
 * com a chave pública do Bob e monta o pacote seguro.
 */
public class Alice {

    private static final String NAME = "Alice";

    private final KeyPair keyPair;
    private final DigitalCertificate certificate;

    public Alice(CertificateAuthority certificateAuthority) throws GeneralSecurityException {
        this.keyPair = CryptoService.generateRsaKeyPair();
        this.certificate = certificateAuthority.issue(NAME, keyPair.getPublic());
    }

    public String getName() {
        return NAME;
    }

    public DigitalCertificate getCertificate() {
        return certificate;
    }

    public SecurePacket send(String message, PublicKey bobPublicKey) throws GeneralSecurityException {
        //1. Converte a mensagem em bytes UTF-8
        byte[] messageBytes = message.getBytes(StandardCharsets.UTF_8);
        System.out.println("[Alice] 1. Mensagem original: \"" + message + "\"");

        // 2. Criptografa a mensagem em hash SHA-256
        byte[] hash = CryptoService.sha256(messageBytes);
        System.out.println("[Alice] 2. Hash SHA-256 da mensagem: " + EncodingUtil.toHex(hash));

        // 3. Assina a mensagem com a chave privada da Alice
        byte[] signature = CryptoService.sign(keyPair.getPrivate(), messageBytes);
        System.out.println("[Alice] 3. Assinatura digital (SHA256withRSA, chave privada da Alice): "
                + signature.length + " bytes");

        // 4. Gera uma chave AES-256-GCM aleatória e cifra a mensagem com ela
        SecretKey aesKey = CryptoService.generateAesKey();
        byte[] iv = CryptoService.generateIv();
        byte[] encryptedMessage = CryptoService.aesEncrypt(aesKey, iv, messageBytes);
        System.out.println("[Alice] 4. Mensagem cifrada com AES-256-GCM: " + EncodingUtil.toBase64(encryptedMessage));

        // 5. Cifra a chave AES com a chave pública do Bob (RSA-OAEP)
        byte[] encryptedAesKey = CryptoService.rsaEncrypt(bobPublicKey, aesKey.getEncoded());
        System.out.println("[Alice] 5. Chave AES cifrada com a chave pública do Bob (RSA-OAEP): "
                + encryptedAesKey.length + " bytes");

        SecurePacket packet = new SecurePacket();
        packet.set(SecurePacket.SENDER, NAME);
        packet.set(SecurePacket.CERTIFICATE,
                EncodingUtil.toBase64(certificate.toJson().getBytes(StandardCharsets.UTF_8)));
        packet.set(SecurePacket.ENCRYPTED_AES_KEY, EncodingUtil.toBase64(encryptedAesKey));
        packet.set(SecurePacket.IV, EncodingUtil.toBase64(iv));
        packet.set(SecurePacket.ENCRYPTED_MESSAGE, EncodingUtil.toBase64(encryptedMessage));
        packet.set(SecurePacket.SHA256_HASH, EncodingUtil.toBase64(hash));
        packet.set(SecurePacket.SIGNATURE, EncodingUtil.toBase64(signature));
        System.out.println("[Alice] 6. Pacote montado e enviado.\n");
        return packet;
    }
}
