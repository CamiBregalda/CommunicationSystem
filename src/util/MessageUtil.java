package util;

import cryptography.SecurePacket;
import exception.SecurityFailureException;
import model.Bob;


/**
 * Utilitário de mensagem: métodos para a mostra de mensagens no console.
 */
public class MessageUtil {

    /** Faz o Bob receber o pacote e exibe o resultado (sucesso ou o motivo da falha). */
    public static void tryReceive(Bob bob, SecurePacket packet) {
        try {
            String message = bob.receive(packet);
            System.out.println("[Bob]   >>> SUCESSO. Mensagem recebida: \"" + message + "\"\n");
        } catch (SecurityFailureException e) {
            System.out.println("[Bob]   >>> ERRO DE SEGURANÇA: " + e.getMessage() + "\n");
        }
    }

    public static void printTitle(String title) {
        System.out.println("==================================================================");
        System.out.println(title);
        System.out.println("==================================================================");
    }
}
