package model;

import cryptography.CryptoService;
import cryptography.DigitalCertificate;
import cryptography.SecurePacket;
import exception.SecurityFailureException;
import util.EncodingUtil;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PublicKey;
import java.time.LocalDate;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

/**
 * Destinatário da comunicação. Possui um par de chaves RSA e conhece a chave pública da CA
 * em que confia. O método receive valida o certificado, recupera a chave AES, decifra a
 * mensagem e confere o hash e a assinatura, lançando exception.SecurityFailureException se algo falhar.
 */
public class Bob {

    private final KeyPair keyPair;
    private final PublicKey trustedCaPublicKey;

    public Bob(PublicKey trustedCaPublicKey) throws GeneralSecurityException {
        this.keyPair = CryptoService.generateRsaKeyPair();
        this.trustedCaPublicKey = trustedCaPublicKey;
    }

    public PublicKey getPublicKey() {
        return keyPair.getPublic();
    }

    public String receive(SecurePacket packet) throws SecurityFailureException {
        try {
            // 1. Valida o certificado digital do remetente
            String certificateJson = new String(
                    EncodingUtil.fromBase64(packet.get(SecurePacket.CERTIFICATE)), StandardCharsets.UTF_8);
            DigitalCertificate certificate = DigitalCertificate.fromJson(certificateJson);
            validateCertificate(certificate, packet.get(SecurePacket.SENDER));
            System.out.println("[Bob]   1. Certificado de \"" + certificate.getSubject()
                    + "\" válido (assinado pela CA, dentro da validade).");

            PublicKey senderPublicKey = CryptoService.publicKeyFromBase64(certificate.getPublicKey());

            // 2. Decifra a chave AES com a chave privada do Bob
            byte[] aesKeyBytes;
            try {
                aesKeyBytes = CryptoService.rsaDecrypt(keyPair.getPrivate(),
                        EncodingUtil.fromBase64(packet.get(SecurePacket.ENCRYPTED_AES_KEY)));
            } catch (GeneralSecurityException e) {
                throw new SecurityFailureException("FALHA ao decifrar a chave AES (RSA): chave cifrada corrompida.");
            }
            System.out.println("[Bob]   2. Chave AES recuperada com a chave privada do Bob.");

            // 3. Decifra a mensagem (o GCM também detecta adulteração do texto cifrado e do IV)
            byte[] messageBytes;
            try {
                SecretKey aesKey = new SecretKeySpec(aesKeyBytes, "AES");
                messageBytes = CryptoService.aesDecrypt(aesKey,
                        EncodingUtil.fromBase64(packet.get(SecurePacket.IV)),
                        EncodingUtil.fromBase64(packet.get(SecurePacket.ENCRYPTED_MESSAGE)));
            } catch (GeneralSecurityException e) {
                throw new SecurityFailureException("FALHA ao decifrar a mensagem (AES-GCM): conteúdo cifrado ou IV adulterado.");
            }
            System.out.println("[Bob]   3. Mensagem decifrada com AES.");

            // 4. Confere o hash SHA-256
            byte[] calculatedHash = CryptoService.sha256(messageBytes);
            byte[] receivedHash = EncodingUtil.fromBase64(packet.get(SecurePacket.SHA256_HASH));
            if (!CryptoService.constantTimeEquals(calculatedHash, receivedHash)) {
                throw new SecurityFailureException("INTEGRIDADE VIOLADA: o hash SHA-256 calculado difere do hash recebido.");
            }
            System.out.println("[Bob]   4. Hash SHA-256 confere (integridade OK).");

            // 5. Verifica a assinatura digital com a chave pública do certificado
            byte[] signature = EncodingUtil.fromBase64(packet.get(SecurePacket.SIGNATURE));
            if (!CryptoService.verifySignature(senderPublicKey, messageBytes, signature)) {
                throw new SecurityFailureException("AUTENTICIDADE FALHOU: a assinatura digital não corresponde ao remetente.");
            }
            System.out.println("[Bob]   5. Assinatura digital verificada (autenticidade OK).");

            return new String(messageBytes, StandardCharsets.UTF_8);

        } catch (SecurityFailureException e) {
            throw e;
        } catch (Exception e) {
            throw new SecurityFailureException("Pacote malformado: " + e.getMessage());
        }
    }

    /** Verifica assinatura da CA, prazo de validade e correspondência entre titular e remetente. */
    private void validateCertificate(DigitalCertificate certificate, String declaredSender)
            throws SecurityFailureException {
        byte[] caSignature = EncodingUtil.fromBase64(certificate.getCaSignature());
        if (!CryptoService.verifySignature(trustedCaPublicKey, certificate.getSignedContent(), caSignature)) {
            throw new SecurityFailureException("CERTIFICADO INVÁLIDO: assinatura da CA não confere "
                    + "(adulterado ou não emitido pela CA confiável).");
        }

        LocalDate today = LocalDate.now();
        if (today.isBefore(LocalDate.parse(certificate.getValidFrom()))
                || today.isAfter(LocalDate.parse(certificate.getValidTo()))) {
            throw new SecurityFailureException("CERTIFICADO INVÁLIDO: fora do prazo de validade.");
        }

        if (!certificate.getSubject().equals(declaredSender)) {
            throw new SecurityFailureException("CERTIFICADO INVÁLIDO: titular não corresponde ao remetente declarado.");
        }
    }
}
