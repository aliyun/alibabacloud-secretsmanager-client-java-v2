package com.aliyuncs.kms.secretsmanager.client.v2.mauth.authenticator;

import com.aliyuncs.kms.secretsmanager.client.v2.mauth.utils.JwtUtils;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;

public class AckOIDCAuthenticator implements Authenticator {

    private final String tokenPath;

    public AckOIDCAuthenticator(String tokenPath) {
        this.tokenPath = tokenPath;
    }

    @Override
    public Identity getIdentity() throws Exception {
        String token;
        try {
            token = new String(Files.readAllBytes(Paths.get(tokenPath)), StandardCharsets.UTF_8).trim();
        } catch (IOException e) {
            throw new IOException("ACK OIDC token file not found or unreadable: " + tokenPath
                    + " (set token_path or run inside the cluster)", e);
        }
        if (!JwtUtils.isValidJWT(token)) {
            throw new IllegalArgumentException("invalid JWT format");
        }
        Identity identity = new Identity();
        identity.setIdentityType(Identity.IDENTITY_TYPE_JWT);
        identity.setIdentityValue(token);
        return identity;
    }
}
