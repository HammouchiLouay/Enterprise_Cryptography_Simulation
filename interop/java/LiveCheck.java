import com.meridian.securechat.core.HubClient;
import com.meridian.securechat.core.Json;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Drives the Android Java core against a running hub, exactly as the app does.
 * Usage: LiveCheck host port pin sso|saml email password scope base64-utf8-message|-
 * Prints one JSON line: workspace, method, the message it sent (if any) and the channel contents.
 */
public final class LiveCheck {
    public static void main(String[] args) throws Exception {
        HubClient client = new HubClient(args[0], Integer.parseInt(args[1]), args[2]);
        Map<String, Object> session = args[3].equals("saml") ? client.loginPartner(args[4], args[5]) : client.login(args[4], args[5]);
        Map<String, Object> route = null;
        for (Map<String, Object> candidate : client.chatRoutes()) {
            if (args[6].equals(candidate.get("scope"))) route = candidate;
        }
        if (route == null) throw new IllegalArgumentException("No route " + args[6]);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("workspace", client.workspace());
        out.put("method", session.get("method"));
        out.put("level", route.get("level"));
        if (!args[7].equals("-")) {
            boolean confirm = Json.integer(route, "level") == 3 && !"partner".equals(client.workspace());
            String text = new String(java.util.Base64.getDecoder().decode(args[7]), java.nio.charset.StandardCharsets.UTF_8);
            out.put("sent", client.send(route, text, confirm));
        }
        List<Object> messages = client.read(route);
        out.put("messages", messages);
        client.logout();
        System.out.println(Json.writeAscii(out));
    }
}
