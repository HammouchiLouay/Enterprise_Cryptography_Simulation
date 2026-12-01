import com.meridian.securechat.core.Crypto;
import com.meridian.securechat.core.Json;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;

/** Checks the Android Java core against interop/vectors.json. Prints "VECTORS OK <n>". */
public final class VectorCheck {
    private static byte[] hex(String value) {
        byte[] out = new byte[value.length() / 2];
        for (int i = 0; i < out.length; i++) out[i] = (byte) Integer.parseInt(value.substring(2 * i, 2 * i + 2), 16);
        return out;
    }

    private static void check(boolean ok, String what) {
        if (!ok) throw new AssertionError("Mismatch: " + what);
    }

    public static void main(String[] args) throws Exception {
        Map<String, Object> v = Json.object(Json.parse(new String(Files.readAllBytes(Paths.get(args[0])), StandardCharsets.UTF_8)));
        check(Arrays.equals(Crypto.SALT, Json.string(v, "salt_utf8").getBytes(StandardCharsets.US_ASCII)), "salt");
        byte[] clientPublic = hex(Json.string(v, "client_public_hex"));
        byte[] serverPublic = hex(Json.string(v, "server_public_hex"));
        PrivateKey client = Crypto.privateKey(new BigInteger(Json.string(v, "client_private_hex"), 16));
        PrivateKey server = Crypto.privateKey(new BigInteger(Json.string(v, "server_private_hex"), 16));
        PublicKey clientKey = Crypto.decodePoint(clientPublic);
        PublicKey serverKey = Crypto.decodePoint(serverPublic);
        check(Arrays.equals(Crypto.encodePoint(clientKey), clientPublic), "point encoding");
        byte[] shared = hex(Json.string(v, "shared_hex"));
        check(Arrays.equals(Crypto.agree(client, serverKey), shared), "ECDH client side");
        check(Arrays.equals(Crypto.agree(server, clientKey), shared), "ECDH server side");
        byte[] secret = Crypto.sessionSecret(shared, Json.string(v, "workspace"), clientPublic, serverPublic);
        check(Arrays.equals(secret, hex(Json.string(v, "session_secret_hex"))), "session secret");
        try {
            byte[] offCurve = clientPublic.clone();
            offCurve[64] ^= 1;
            Crypto.decodePoint(offCurve);
            throw new AssertionError("Accepted a point that is not on the curve");
        } catch (java.security.GeneralSecurityException expected) {
            // Invalid points are rejected.
        }

        byte[] plaintext = Json.string(v, "plaintext_utf8").getBytes(StandardCharsets.UTF_8);
        int count = 0;
        for (Object item : Json.array(v.get("envelopes"))) {
            Map<String, Object> e = Json.object(item);
            String direction = Json.string(e, "direction");
            String scope = Json.string(e, "scope");
            int level = Json.integer(e, "level");
            String where = direction + " " + scope;
            check(Crypto.label(direction, level, scope).equals(Json.string(e, "label")), "label " + where);
            check(Arrays.equals(Crypto.routeKey(secret, direction, level, scope), hex(Json.string(e, "key_hex"))), "key " + where);
            byte[] box = Base64.getDecoder().decode(Json.string(e, "box_base64"));
            check(Arrays.equals(Crypto.seal(secret, direction, level, scope, plaintext, hex(Json.string(e, "nonce_hex"))), box), "seal " + where);
            check(Arrays.equals(Crypto.open(secret, direction, level, scope, box), plaintext), "open " + where);
            String other = direction.equals("read") ? "ack" : "read";
            try {
                Crypto.open(secret, other, level, scope, box);
                throw new AssertionError("Envelope opened under the wrong direction: " + where);
            } catch (javax.crypto.AEADBadTagException expected) {
                // The label is bound as AAD and selects the key.
            }
            count++;
        }
        System.out.println("VECTORS OK " + count);
    }
}
