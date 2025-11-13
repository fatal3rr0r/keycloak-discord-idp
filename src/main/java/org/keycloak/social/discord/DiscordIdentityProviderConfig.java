package org.keycloak.social.discord;

import org.keycloak.broker.oidc.OAuth2IdentityProviderConfig;
import org.keycloak.models.IdentityProviderModel;

import java.util.Arrays;
import java.util.Collections;
import java.util.Set;
import java.util.stream.Collectors;

public class DiscordIdentityProviderConfig extends OAuth2IdentityProviderConfig {

    public static final String ALLOWED_GUILDS = "allowedGuilds";
    public static final String PROMPT = "prompt";

    public DiscordIdentityProviderConfig(IdentityProviderModel model) {
        super(model);
    }

    public DiscordIdentityProviderConfig() {
    }

    public String getAllowedGuilds() {
        return getConfig().get(ALLOWED_GUILDS);
    }

    public void setAllowedGuilds(String allowedGuilds) {
        getConfig().put(ALLOWED_GUILDS, allowedGuilds);
    }

    public boolean hasAllowedGuilds() {
        String guilds = getConfig().get(ALLOWED_GUILDS);
        return guilds != null && !guilds.trim().isEmpty();
    }

    public Set<String> getAllowedGuildsAsSet() {
        if (!hasAllowedGuilds()) {
            return Collections.emptySet();
        }

        String guilds = getConfig().get(ALLOWED_GUILDS);
        return Arrays.stream(guilds.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .collect(Collectors.toUnmodifiableSet());
    }

    public String getPrompt() {
        return getConfig().get(PROMPT);
    }

    public void setPrompt(String prompt) {
        if (prompt == null) {
            getConfig().remove(PROMPT);
        } else {
            getConfig().put(PROMPT, prompt);
        }
    }
}
