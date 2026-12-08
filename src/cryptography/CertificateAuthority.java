package cryptography;

import util.EncodingUtil;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PublicKey;
import java.time.LocalDate;

/**
 * Autoridade Certificadora (CA) simulada. Possui um par de chaves RSA próprio e emite
 * certificados assinando-os com sua chave privada. Quem confia na CA conhece apenas
 * a sua chave pública, que serve como âncora de confiança.
 */
public class CertificateAuthority {

    private final String name;
    private final KeyPair keyPair;
    private int nextSerial = 1001;

    public CertificateAuthority(String name) throws GeneralSecurityException {
        this.name = name;
        this.keyPair = CryptoService.generateRsaKeyPair();
    }

    public String getName() {
        return name;
    }

    public PublicKey getPublicKey() {
        return keyPair.getPublic();
    }

    /** Emite um certificado para o titular informado, válido de ontem até daqui a um ano. */
    public DigitalCertificate issue(String subject, PublicKey subjectPublicKey) throws GeneralSecurityException {
        String serial = String.valueOf(nextSerial++);
        String validFrom = LocalDate.now().minusDays(1).toString(); // tolera diferença de relógio
        String validTo = LocalDate.now().plusYears(1).toString();
        String publicKey = EncodingUtil.toBase64(subjectPublicKey.getEncoded());

        byte[] content = DigitalCertificate.buildSignedContent(serial, subject, name, validFrom, validTo, publicKey);
        String signature = EncodingUtil.toBase64(CryptoService.sign(keyPair.getPrivate(), content));

        return new DigitalCertificate(serial, subject, name, validFrom, validTo, publicKey, signature);
    }
}
