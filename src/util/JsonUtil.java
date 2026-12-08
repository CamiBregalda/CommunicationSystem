package util;

import exception.SecurityFailureException;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Utilitário de JSON simplificado, sem bibliotecas externas. Suporta apenas objetos planos
 * em que todos os valores são strings, o que basta para o pacote seguro e o certificado.
 */
public final class JsonUtil {

    private static final Pattern FIELD_PATTERN =
            Pattern.compile("\"([^\"]+)\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\"");

    private JsonUtil() {
    }

    public static String toJson(Map<String, String> fields) {
        StringBuilder builder = new StringBuilder("{\n");
        int index = 0;
        for (Map.Entry<String, String> entry : fields.entrySet()) {
            builder.append("  \"").append(escape(entry.getKey())).append("\": \"")
                    .append(escape(entry.getValue())).append("\"");
            builder.append(++index < fields.size() ? ",\n" : "\n");
        }
        return builder.append("}").toString();
    }

    public static Map<String, String> fromJson(String json) throws SecurityFailureException {
        Map<String, String> fields = new LinkedHashMap<>();
        Matcher matcher = FIELD_PATTERN.matcher(json);
        while (matcher.find()) {
            fields.put(matcher.group(1), unescape(matcher.group(2)));
        }
        if (fields.isEmpty()) {
            throw new SecurityFailureException("JSON inválido ou vazio.");
        }
        return fields;
    }

    private static String escape(String text) {
        return text.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    private static String unescape(String text) {
        return text.replace("\\\"", "\"").replace("\\\\", "\\");
    }
}
