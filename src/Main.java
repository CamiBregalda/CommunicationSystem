import cryptography.CertificateAuthority;
import cryptography.CryptoService;
import cryptography.DigitalCertificate;
import cryptography.SecurePacket;
import model.Alice;
import model.Bob;
import util.EncodingUtil;

import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.KeyPair;

import static util.AttackUtil.flipBit;
import static util.AttackUtil.forgePacket;
import static util.MessageUtil.printTitle;
import static util.MessageUtil.tryReceive;

/**
 * Ponto de entrada do programa. Cria a classe cryptography.CertificateAuthority, Alice e Bob e executa a comunicação segura:
 * primeiro o envio normal e depois seis cenários de ataque (pacote adulterado, certificado
 * adulterado e falsificado), mostrando que o Bob acusa o erro em cada um deles.
 */
public class Main {

    public static void main(String[] args) throws Exception {
        System.setOut(new PrintStream(System.out, true, "UTF-8"));

        String message = args.length > 0
                ? String.join(" ", args)
                : "Olá Bob! Esta é uma mensagem secreta da Alice.";

        printTitle("PREPARAÇÃO: geração de chaves RSA e emissão do certificado");
        CertificateAuthority certificateAuthority = new CertificateAuthority("Simulated-CA-UTFPR");
        Alice alice = new Alice(certificateAuthority);
        Bob bob = new Bob(certificateAuthority.getPublicKey());
        System.out.println("CA simulada, Alice e Bob criados (RSA-2048). Certificado da Alice:");
        System.out.println(alice.getCertificate().toJson() + "\n");

        SecurePacket packet = alice.send(message, bob.getPublicKey());
        KeyPair malloryKeys = CryptoService.generateRsaKeyPair();

        // ---------- Cenário 1: fluxo normal ----------
        //successFlow(alice, bob, message);

        // ---------- Cenário 2: mensagem cifrada adulterada ----------
        //tamperedEncryptedMessage(alice, bob, packet);

        // ---------- Cenário 3: hash adulterado ----------
        //tamperedHash(alice, bob, packet);

        // ---------- Cenário 4: assinatura adulterada ----------
        //tamperedSignature(alice, bob, packet);

        // ---------- Cenário 5: certificado adulterado ----------
        //tamperedCertificate(alice, bob, packet);

        // ---------- Cenário 6: impostor com certificado emitido por CA falsa ----------
        //certificateIssuedFakeCA(alice, bob, packet);

        // ---------- Cenário 7: certificado verdadeiro da Alice, assinatura de Mallory ----------
        messageForgedWithGenuineCertificate(alice, bob, packet, malloryKeys);
    }

    // ---------- Cenário 1: fluxo normal ----------
    private static void successFlow(Alice alice, Bob bob, String message) throws Exception {
        printTitle("CENÁRIO 1: envio normal, sem alterações");
        SecurePacket packet = alice.send(message, bob.getPublicKey());
        Files.write(Paths.get("packet.json"), packet.toJson().getBytes(StandardCharsets.UTF_8));
        System.out.println("(Pacote salvo em packet.json)\n");
        tryReceive(bob, packet);
    }

    // ---------- Cenário 2: mensagem cifrada adulterada ----------
    private static void tamperedEncryptedMessage(Alice alice, Bob bob, SecurePacket packet) throws Exception {
        printTitle("CENÁRIO 2: atacante altera a mensagem cifrada");
        tryReceive(bob, flipBit(packet, SecurePacket.ENCRYPTED_MESSAGE));
    }

    // ---------- Cenário 3: hash adulterado ----------
    private static void tamperedHash(Alice alice, Bob bob, SecurePacket packet) throws Exception {
        printTitle("CENÁRIO 3: atacante altera o hash SHA-256");
        tryReceive(bob, flipBit(packet, SecurePacket.SHA256_HASH));
    }

    // ---------- Cenário 4: assinatura adulterada ----------
    private static void tamperedSignature(Alice alice, Bob bob, SecurePacket packet) throws Exception {
        printTitle("CENÁRIO 4: atacante altera a assinatura digital");
        tryReceive(bob, flipBit(packet, SecurePacket.SIGNATURE));
    }

    // ---------- Cenário 5: certificado adulterado ----------
    private static void tamperedCertificate(Alice alice, Bob bob, SecurePacket packet) throws Exception {
        printTitle("CENÁRIO 5: atacante altera o certificado (troca o titular para \"Mallory\")");
        SecurePacket tamperedCertificatePacket = packet.copy();
        String tamperedCertificate = alice.getCertificate().toJson()
                .replace("\"subject\": \"Alice\"", "\"subject\": \"Mallory\"");
        tamperedCertificatePacket.set(SecurePacket.CERTIFICATE,
                EncodingUtil.toBase64(tamperedCertificate.getBytes(StandardCharsets.UTF_8)));
        tamperedCertificatePacket.set(SecurePacket.SENDER, "Mallory");
        tryReceive(bob, tamperedCertificatePacket);
    }

    // ---------- Cenário 6: impostor com certificado emitido por CertificateAuthority falsa ----------
    private static void certificateIssuedFakeCA(Alice alice, Bob bob, SecurePacket packet) throws Exception {
        printTitle("CENÁRIO 6: impostor (Mallory) se passa por Alice com certificado de uma CA falsa");
        KeyPair malloryKeys = CryptoService.generateRsaKeyPair();
        CertificateAuthority fakeCertificateAuthority = new CertificateAuthority("Fake-CA");
        DigitalCertificate forgedCertificate = fakeCertificateAuthority.issue("Alice", malloryKeys.getPublic());
        tryReceive(bob, forgePacket(packet, forgedCertificate, malloryKeys, bob));
    }

    // ---------- Cenário 7: certificado verdadeiro da Alice, assinatura de Mallory ----------
    private static void messageForgedWithGenuineCertificate(Alice alice, Bob bob, SecurePacket packet, KeyPair malloryKeys) throws Exception {
        printTitle("CENÁRIO 7: mensagem forjada assinada por Mallory + certificado verdadeiro da Alice");
        tryReceive(bob, forgePacket(packet, alice.getCertificate(), malloryKeys, bob));
    }
}
