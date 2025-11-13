package org.keycloak.social.discord;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;
import org.keycloak.broker.oidc.AbstractOAuth2IdentityProvider;
import org.keycloak.broker.oidc.mappers.AbstractJsonUserAttributeMapper;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.broker.provider.IdentityBrokerException;
import org.keycloak.broker.provider.util.SimpleHttp;
import org.keycloak.broker.social.SocialIdentityProvider;
import org.keycloak.events.EventBuilder;
import org.keycloak.models.KeycloakSession;
import org.keycloak.services.ErrorPageException;
import org.keycloak.services.messages.Messages;

import java.util.Set;

public class DiscordIdentityProvider
        extends AbstractOAuth2IdentityProvider<DiscordIdentityProviderConfig>
        implements SocialIdentityProvider<DiscordIdentityProviderConfig> {

    private static final Logger log = Logger.getLogger(DiscordIdentityProvider.class);

    public static final String AUTH_URL = "https://discord.com/oauth2/authorize";
    public static final String TOKEN_URL = "https://discord.com/api/oauth2/token";
    public static final String PROFILE_URL = "https://discord.com/api/users/@me";
    public static final String GROUP_URL = "https://discord.com/api/users/@me/guilds";
    public static final String DEFAULT_SCOPE = "identify email";
    public static final String GUILDS_SCOPE = "guilds";

    public DiscordIdentityProvider(KeycloakSession session, DiscordIdentityProviderConfig config) {
        super(session, config);
        config.setAuthorizationUrl(AUTH_URL);
        config.setTokenUrl(TOKEN_URL);
        config.setUserInfoUrl(PROFILE_URL);
    }

    @Override
    protected boolean supportsExternalExchange() {
        return true;
    }

    @Override
    protected String getProfileEndpointForValidation(EventBuilder event) {
        return PROFILE_URL;
    }

    @Override
    protected BrokeredIdentityContext extractIdentityFromProfile(EventBuilder event, JsonNode profile) {
        String id = getJsonProperty(profile, "id");

        // ID externe Discord
        BrokeredIdentityContext user = new BrokeredIdentityContext(id);

        String username = getJsonProperty(profile, "username");
        String discriminator = getJsonProperty(profile, "discriminator");

        if (discriminator != null && !"0".equals(discriminator)) {
            username = username + "#" + discriminator;
        }

        // Username vu côté Discord
        user.setUsername(username);

        // Username stocké dans le UserModel Keycloak (tu peux adapter selon ta stratégie)
        user.setModelUsername(username);

        // Discord n’a pas de prénom/nom séparés, on met tout dans firstName
        user.setFirstName(username);

        // Nécessite le scope "email" + que l’utilisateur l’ait autorisé
        user.setEmail(getJsonProperty(profile, "email"));

        // 🔑 Très important pour le lien de compte
        user.setBrokerUserId(id);          // ID externe pour FederatedIdentityModel
        user.setIdp(this);                 // Provider instance
        user.setIdpConfig(getConfig());    // Config de l’IdP

        // Stocke le JSON brut pour les mappers
        AbstractJsonUserAttributeMapper.storeUserProfileForMapper(user, profile, getConfig().getAlias());

        return user;
    }


    @Override
    protected BrokeredIdentityContext doGetFederatedIdentity(String accessToken) {
        JsonNode profile;
        try {
            profile = SimpleHttp.doGet(PROFILE_URL, session)
                    .header("Authorization", "Bearer " + accessToken)
                    .asJson();
        } catch (Exception e) {
            throw new IdentityBrokerException("Could not obtain user profile from Discord.", e);
        }

        if (getConfig().hasAllowedGuilds()) {
            if (!isAllowedGuild(accessToken)) {
                log.debug("Discord user is not member of any allowed guilds – access denied.");
                throw new ErrorPageException(session, Response.Status.FORBIDDEN, Messages.INVALID_REQUESTER);
            }
        }

        return extractIdentityFromProfile(null, profile);
    }

    protected boolean isAllowedGuild(String accessToken) {
        Set<String> allowedGuilds = getConfig().getAllowedGuildsAsSet();
        if (allowedGuilds.isEmpty()) {
            return false;
        }

        try {
            JsonNode guilds = SimpleHttp.doGet(GROUP_URL, session)
                    .header("Authorization", "Bearer " + accessToken)
                    .asJson();

            if (guilds == null || !guilds.isArray()) {
                log.debug("Discord returned no guilds for current user.");
                return false;
            }

            for (JsonNode guild : guilds) {
                String guildId = getJsonProperty(guild, "id");
                if (guildId != null && allowedGuilds.contains(guildId)) {
                    return true;
                }
            }

            log.debugf("Discord user is not a member of any allowed guilds: %s", allowedGuilds);
            return false;
        } catch (Exception e) {
            throw new IdentityBrokerException("Could not obtain guilds the current user is a member of from Discord.", e);
        }
    }

    @Override
    protected String getDefaultScopes() {
        if (getConfig().hasAllowedGuilds()) {
            // Si on filtre par guilds, Discord impose le scope "guilds"
            return DEFAULT_SCOPE + " " + GUILDS_SCOPE;
        }
        return DEFAULT_SCOPE;
    }
}
