package exception;

/**
 * Exceção lançada quando uma verificação de segurança falha (certificado inválido,
 * assinatura incorreta, hash divergente, pacote adulterado ou malformado).
 * A mensagem indica a causa exata da falha.
 */
public class SecurityFailureException extends Exception {

    private static final long serialVersionUID = 1L;

    public SecurityFailureException(String message) {
        super(message);
    }
}
