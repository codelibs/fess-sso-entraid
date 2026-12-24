/*
 * Copyright 2012-2025 CodeLibs Project and the Others.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
 * either express or implied. See the License for the specific language
 * governing permissions and limitations under the License.
 */
package org.codelibs.fess.sso.entraid;

import java.io.IOException;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import org.apache.logging.log4j.Level;
import org.codelibs.core.misc.Pair;
import org.codelibs.curl.Curl;
import org.codelibs.curl.CurlResponse;
import org.codelibs.fess.app.web.base.login.ActionResponseCredential;
import org.codelibs.fess.entity.FessUser;
import org.codelibs.fess.exception.SsoLoginException;
import org.codelibs.fess.exception.SsoStateException;
import org.codelibs.fess.helper.ActivityHelper;
import org.codelibs.fess.helper.SystemHelper;
import org.codelibs.fess.mylasta.action.FessUserBean;
import org.codelibs.fess.mylasta.direction.FessConfig;
import org.codelibs.fess.sso.entraid.EntraIdCredential.EntraIdUser;
import org.codelibs.fess.unit.LogCapturingAppender;
import org.codelibs.fess.unit.UnitFessTestCase;
import org.codelibs.fess.util.ComponentUtil;
import org.dbflute.optional.OptionalThing;
import org.dbflute.utflute.mocklet.MockletHttpServletRequest;
import org.junit.jupiter.api.Test;
import org.lastaflute.web.login.credential.LoginCredential;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;

import com.google.common.cache.Cache;
import com.google.common.cache.CacheBuilder;
import com.microsoft.aad.msal4j.ConfidentialClientApplication;
import com.microsoft.aad.msal4j.IAccount;
import com.microsoft.aad.msal4j.IAuthenticationResult;
import com.microsoft.aad.msal4j.ITenantProfile;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.oauth2.sdk.AuthorizationCode;
import com.nimbusds.oauth2.sdk.id.State;
import com.nimbusds.oauth2.sdk.token.BearerAccessToken;
import com.nimbusds.openid.connect.sdk.AuthenticationResponseParser;
import com.nimbusds.openid.connect.sdk.AuthenticationSuccessResponse;
import com.sun.net.httpserver.HttpServer;

public class EntraIdAuthenticatorTest extends UnitFessTestCase {

    /**
     * These tests reset a setting by writing {@code ""} rather than removing it, and
     * {@code ComponentUtil.getSystemProperties()} is held by the container for the life of the
     * surefire fork. Without its own container this class would leave entraid.state.ttl,
     * entraid.default.groups, entraid.response.mode, aad.authority and aad.response.mode
     * permanently present-but-empty for every test class that runs after it -- which is the exact
     * state {@code test_getAuthority_fallsBackWhenTheLegacyKeyIsPresentButBlank} and
     * {@code test_getResponseMode_ignoresABlankLegacyKey} exist to characterise.
     *
     * @return true to create the container for each test
     */
    @Override
    protected boolean isUseOneTimeContainer() {
        return true;
    }

    private void setEntraIdConfig(final String clientId, final String clientSecret, final String tenant) {
        final FessConfig fessConfig = ComponentUtil.getFessConfig();
        fessConfig.setSystemProperty("entraid.client.id", clientId);
        fessConfig.setSystemProperty("entraid.client.secret", clientSecret);
        fessConfig.setSystemProperty("entraid.tenant", tenant);
    }

    @Test
    public void test_getClientApplication_isReusedSoItsTokenCacheSurvives() {
        // A fresh ConfidentialClientApplication starts with an empty TokenCache, and
        // acquireTokenSilently throws NO_TOKEN_IN_CACHE on a miss. Building one per call therefore
        // made silent refresh impossible; the tokens acquired at login have to stay reachable.
        try {
            setEntraIdConfig("11111111-1111-1111-1111-111111111111", "secret-1", "contoso.onmicrosoft.com");
            final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();

            assertSame(authenticator.getClientApplication(), authenticator.getClientApplication());
        } finally {
            setEntraIdConfig("", "", "");
        }
    }

    @Test
    public void test_getClientApplication_publishesTheApplicationAndItsKeyTogether() {
        // The application and the configuration it was built from used to be two separate
        // volatile fields, read one after the other. A reader that landed between the two writes
        // paired the old application with the new key and kept returning the stale one. One
        // reference makes that unrepresentable, and the key it carries is the one the published
        // application was actually built from.
        try {
            setEntraIdConfig("11111111-1111-1111-1111-111111111111", "secret-1", "contoso.onmicrosoft.com");
            final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();

            final ConfidentialClientApplication application = authenticator.getClientApplication();

            assertNotNull(authenticator.clientApplicationHolder);
            assertSame(application, authenticator.clientApplicationHolder.getApplication());
            assertEquals(authenticator.buildClientApplicationKey(), authenticator.clientApplicationHolder.getKey());
        } finally {
            setEntraIdConfig("", "", "");
        }
    }

    @Test
    public void test_getClientApplication_isRebuiltWhenTheConfigurationChanges() {
        // The client id, secret and tenant are editable from the admin screen at runtime.
        try {
            setEntraIdConfig("11111111-1111-1111-1111-111111111111", "secret-1", "contoso.onmicrosoft.com");
            final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
            final ConfidentialClientApplication first = authenticator.getClientApplication();

            setEntraIdConfig("11111111-1111-1111-1111-111111111111", "secret-2", "contoso.onmicrosoft.com");
            final ConfidentialClientApplication afterSecretChange = authenticator.getClientApplication();
            assertTrue("secret change must rebuild", first != afterSecretChange);

            setEntraIdConfig("22222222-2222-2222-2222-222222222222", "secret-2", "contoso.onmicrosoft.com");
            assertTrue("config change must rebuild", afterSecretChange != authenticator.getClientApplication());

            setEntraIdConfig("22222222-2222-2222-2222-222222222222", "secret-2", "fabrikam.onmicrosoft.com");
            assertTrue("config change must rebuild", afterSecretChange != authenticator.getClientApplication());
        } finally {
            setEntraIdConfig("", "", "");
        }
    }

    @Test
    public void test_logout_evictsTheUsersTokensFromTheSharedCache() {
        // MSAL4J's TokenCache is five unbounded LinkedHashMaps with no eviction; the only way
        // anything leaves is removeAccount(). Now that one application is shared for the whole
        // server, never calling it would keep every user who ever logged in resident until restart.
        final List<IAccount> removed = new ArrayList<>();
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator() {
            @Override
            protected void removeAccount(final IAccount account) {
                removed.add(account);
            }

            @Override
            public void scheduleUpdateMemberOf(final EntraIdUser user) {
                // keep the constructor off Microsoft Graph
            }
        };
        ComponentUtil.register(authenticator, EntraIdAuthenticator.class.getCanonicalName());
        final TestAccount account = new TestAccount();
        final EntraIdUser user = new EntraIdCredential(new TestAuthenticationResult(account)).getUser();

        assertNull(authenticator.logout(new FessUserBean(user)));

        assertEquals(1, removed.size());
        assertSame(account, removed.get(0));
    }

    /** An authenticator that records the evictions instead of reaching MSAL4J for them. */
    private EntraIdAuthenticator newAuthenticatorRecordingEvictions(final List<IAccount> evicted, final int maxCachedAccounts) {
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator() {
            @Override
            protected void removeAccount(final IAccount account) {
                synchronized (cachedAccounts) {
                    cachedAccounts.remove(account.homeAccountId());
                }
                evicted.add(account);
            }
        };
        authenticator.setMaxCachedAccounts(maxCachedAccounts);
        return authenticator;
    }

    @Test
    public void test_trackAccount_overwritesRatherThanGrowingForTheSameAccount() {
        // MSAL4J keys its cache by home account id, so a user who logs in repeatedly replaces
        // their own tokens. The bound is distinct accounts, not logins, and this is what says so.
        final EntraIdAuthenticator authenticator = newAuthenticatorRecordingEvictions(new ArrayList<>(), 10);
        final TestAccount account = new TestAccount("account-a");

        for (int i = 0; i < 100; i++) {
            authenticator.trackAccount(new TestAuthenticationResult(account));
        }

        assertEquals(1, authenticator.cachedAccounts.size());
    }

    @Test
    public void test_trackAccount_evictsTheAccountThatWentLongestWithoutAToken() {
        // Nothing leaves MSAL4J's cache on its own -- no size bound, no expiry, and an expired
        // access token is filtered on read rather than removed -- so without this a server that
        // never sees a Logout keeps every account resident until it restarts.
        final List<IAccount> evicted = new ArrayList<>();
        final EntraIdAuthenticator authenticator = newAuthenticatorRecordingEvictions(evicted, 2);

        authenticator.trackAccount(new TestAuthenticationResult(new TestAccount("account-a")));
        authenticator.trackAccount(new TestAuthenticationResult(new TestAccount("account-b")));
        authenticator.trackAccount(new TestAuthenticationResult(new TestAccount("account-c")));

        assertEquals(1, evicted.size());
        assertEquals("account-a", evicted.get(0).homeAccountId());
        assertEquals(Set.of("account-b", "account-c"), authenticator.cachedAccounts.keySet());
    }

    @Test
    public void test_trackAccount_keepsTheAccountThatIsStillAcquiring() {
        // Access order, not insertion order. A session that has been alive for days keeps
        // acquiring, and evicting it first -- which is what insertion order would do -- would
        // throw away exactly the account most likely to still be in use.
        final List<IAccount> evicted = new ArrayList<>();
        final EntraIdAuthenticator authenticator = newAuthenticatorRecordingEvictions(evicted, 2);

        final TestAccount oldest = new TestAccount("account-a");
        authenticator.trackAccount(new TestAuthenticationResult(oldest));
        authenticator.trackAccount(new TestAuthenticationResult(new TestAccount("account-b")));
        authenticator.trackAccount(new TestAuthenticationResult(oldest));
        authenticator.trackAccount(new TestAuthenticationResult(new TestAccount("account-c")));

        assertEquals(1, evicted.size());
        assertEquals("account-b", evicted.get(0).homeAccountId());
        assertEquals(Set.of("account-a", "account-c"), authenticator.cachedAccounts.keySet());
    }

    @Test
    public void test_trackAccount_ignoresAnAcquisitionWithNothingToTrack() {
        final EntraIdAuthenticator authenticator = newAuthenticatorRecordingEvictions(new ArrayList<>(), 2);

        authenticator.trackAccount(null);
        authenticator.trackAccount(new TestAuthenticationResult(null));
        authenticator.trackAccount(new TestAuthenticationResult(new TestAccount("")));

        assertTrue(authenticator.cachedAccounts.isEmpty());
    }

    @Test
    public void test_removeAccount_freesTheSlotSoALogoutIsNotJustAnMsalCall() {
        // A user who logs out must stop counting against the bound, otherwise a server with a
        // steady turnover evicts live sessions to make room for accounts that already left.
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        authenticator.setMaxCachedAccounts(2);
        final TestAccount account = new TestAccount("account-a");
        authenticator.trackAccount(new TestAuthenticationResult(account));
        assertEquals(1, authenticator.cachedAccounts.size());

        // Entra ID is unconfigured here, so the MSAL4J call behind this fails and is swallowed.
        // The slot has to be freed regardless of whether that call got anywhere.
        setEntraIdConfig("", "", "");
        authenticator.removeAccount(account);

        assertTrue(authenticator.cachedAccounts.isEmpty());
    }

    @Test
    public void test_logout_ignoresAUserThatIsNotAnEntraIdUser() {
        // SPNEGO, SAML and LDAP users reach the same logout hook.
        final List<IAccount> removed = new ArrayList<>();
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator() {
            @Override
            protected void removeAccount(final IAccount account) {
                removed.add(account);
            }
        };

        assertNull(authenticator.logout(new FessUserBean(new TestFessUser())));
        assertTrue(removed.isEmpty());
    }

    /** A FessUser that is not an EntraIdUser, standing in for the other authenticators. */
    private static class TestFessUser implements org.codelibs.fess.entity.FessUser {
        private static final long serialVersionUID = 1L;

        @Override
        public String getName() {
            return "not-an-entraid-user";
        }

        @Override
        public String[] getRoleNames() {
            return new String[0];
        }

        @Override
        public String[] getGroupNames() {
            return new String[0];
        }

        @Override
        public String[] getPermissions() {
            return new String[0];
        }
    }

    private static class TestAccount implements IAccount {
        private static final long serialVersionUID = 1L;
        private final String homeAccountId;
        private final String username;

        TestAccount() {
            this("home-account-id");
        }

        TestAccount(final String homeAccountId) {
            this(homeAccountId, "taro@contoso.onmicrosoft.com");
        }

        TestAccount(final String homeAccountId, final String username) {
            this.homeAccountId = homeAccountId;
            this.username = username;
        }

        @Override
        public String homeAccountId() {
            return homeAccountId;
        }

        @Override
        public String environment() {
            return "login.microsoftonline.com";
        }

        @Override
        public String username() {
            return username;
        }

        @Override
        public Map<String, ITenantProfile> getTenantProfiles() {
            return Collections.emptyMap();
        }
    }

    private static class TestAuthenticationResult implements IAuthenticationResult {
        private static final long serialVersionUID = 1L;
        private final IAccount account;
        private final Date expiresOn;
        private final String accessToken;
        private final String idToken;

        TestAuthenticationResult(final IAccount account) {
            this(account, new Date(Long.MAX_VALUE));
        }

        TestAuthenticationResult(final IAccount account, final Date expiresOn) {
            this(account, expiresOn, "access-token", "id-token");
        }

        TestAuthenticationResult(final IAccount account, final Date expiresOn, final String accessToken) {
            this(account, expiresOn, accessToken, "id-token");
        }

        TestAuthenticationResult(final IAccount account, final String idToken) {
            this(account, new Date(Long.MAX_VALUE), "access-token", idToken);
        }

        TestAuthenticationResult(final IAccount account, final Date expiresOn, final String accessToken, final String idToken) {
            this.account = account;
            this.expiresOn = expiresOn;
            this.accessToken = accessToken;
            this.idToken = idToken;
        }

        @Override
        public String accessToken() {
            return accessToken;
        }

        @Override
        public String idToken() {
            return idToken;
        }

        @Override
        public IAccount account() {
            return account;
        }

        @Override
        public ITenantProfile tenantProfile() {
            return null;
        }

        @Override
        public String environment() {
            return "login.microsoftonline.com";
        }

        @Override
        public String scopes() {
            return "https://graph.microsoft.com/.default";
        }

        @Override
        public Date expiresOnDate() {
            return expiresOn;
        }
    }

    @Test
    public void test_getClientApplication_isBuiltOnceUnderConcurrentAccess() throws Exception {
        try {
            setEntraIdConfig("11111111-1111-1111-1111-111111111111", "secret-1", "contoso.onmicrosoft.com");
            final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
            final int threads = 8;
            final CountDownLatch start = new CountDownLatch(1);
            final List<ConfidentialClientApplication> seen = Collections.synchronizedList(new ArrayList<>());
            final List<Thread> workers = new ArrayList<>();
            for (int i = 0; i < threads; i++) {
                final Thread t = new Thread(() -> {
                    try {
                        start.await();
                    } catch (final InterruptedException e) {
                        Thread.currentThread().interrupt();
                        return;
                    }
                    seen.add(authenticator.getClientApplication());
                });
                workers.add(t);
                t.start();
            }
            start.countDown();
            for (final Thread t : workers) {
                t.join(10000L);
            }

            assertEquals(threads, seen.size());
            // Two instances means two token caches, and a login cached in one is invisible to the
            // other when its refresh comes round.
            seen.forEach(app -> assertSame(seen.get(0), app));
        } finally {
            setEntraIdConfig("", "", "");
        }
    }

    /** Lets a test move the clock that state expiry is measured against. */
    private final AtomicLong clock = new AtomicLong(1_000_000L);

    private EntraIdAuthenticator newAuthenticatorWithControlledClock() {
        ComponentUtil.register(new SystemHelper() {
            @Override
            public long getCurrentTimeAsLong() {
                return clock.get();
            }
        }, "systemHelper");
        return new EntraIdAuthenticator();
    }

    @Test
    public void test_maskSecret() {
        // Long values keep a short prefix so two different codes can still be told apart
        // in a log, without the value itself being usable.
        assertEquals("abcdefgh***", EntraIdAuthenticator.maskSecret("abcdefghijklmnopqrstuvwxyz"));
        // Values shorter than the prefix are not padded out.
        assertEquals("abc***", EntraIdAuthenticator.maskSecret("abc"));
        assertEquals("abcdefgh***", EntraIdAuthenticator.maskSecret("abcdefgh"));
        // Null and empty must not blow up: these are logged on paths where the identity
        // provider may simply not have sent the field.
        assertNull(EntraIdAuthenticator.maskSecret(null));
        assertEquals("", EntraIdAuthenticator.maskSecret(""));
    }

    @Test
    public void test_maskParams_masksCredentialsAndKeepsDiagnostics() {
        final Map<String, List<String>> params = new LinkedHashMap<>();
        params.put("code", List.of("0.AXkAauthorizationcodevalue"));
        params.put("id_token", List.of("eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.payload.sig"));
        params.put("state", List.of("2b1f5c3e-0000-0000-0000-000000000000"));
        params.put("error", List.of("access_denied"));
        params.put("error_description", List.of("AADSTS65004: User declined to consent."));

        final Map<String, List<String>> masked = EntraIdAuthenticator.maskParams(params);

        // Credentials are truncated.
        assertEquals(List.of("0.AXkAau***"), masked.get("code"));
        assertEquals(List.of("eyJ0eXAi***"), masked.get("id_token"));
        // The state ties the callback to the session until it is answered, so it is truncated too.
        assertEquals(List.of("2b1f5c3e***"), masked.get("state"));
        // Everything needed to diagnose a failed login is kept verbatim.
        assertEquals(List.of("access_denied"), masked.get("error"));
        assertEquals(List.of("AADSTS65004: User declined to consent."), masked.get("error_description"));
        // The key set is unchanged, so the log still shows which artifacts arrived.
        assertEquals(params.keySet(), masked.keySet());
        // The caller's map is not modified.
        assertEquals(List.of("0.AXkAauthorizationcodevalue"), params.get("code"));
    }

    @Test
    public void test_maskParams_isCaseInsensitiveOnKeys() {
        final Map<String, List<String>> params = new LinkedHashMap<>();
        params.put("Code", List.of("0.AXkAauthorizationcodevalue"));
        params.put("ACCESS_TOKEN", List.of("accesstokenvalue12345"));

        final Map<String, List<String>> masked = EntraIdAuthenticator.maskParams(params);

        assertEquals(List.of("0.AXkAau***"), masked.get("Code"));
        assertEquals(List.of("accessto***"), masked.get("ACCESS_TOKEN"));
    }

    @Test
    public void test_stateData_toStringMasksTheNonce() {
        final String text = new EntraIdAuthenticator.StateData("8f0c2a1d-0000-0000-0000-000000000000", 123L).toString();

        assertFalse(text, text.contains("8f0c2a1d-0000-0000-0000-000000000000"));
        assertTrue(text, text.contains("8f0c2a1d***"));
        assertTrue(text, text.contains("123"));
    }

    @Test
    public void test_debugLog_doesNotCarryTheStateOrTheNonce() {
        // The login is driven from the authorization request to the callback with DEBUG on: none of
        // the lines along the way may hold the whole state or nonce, only their truncated prefix.
        ComponentUtil.register(new SystemHelper(), "systemHelper");
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        // A second login evicts the first state, so the eviction line is written too.
        authenticator.setMaxStates(1);
        final MockletHttpServletRequest request = getMockRequest();
        request.setMethod("GET");
        final LogCapturingAppender logs = LogCapturingAppender.attach(EntraIdAuthenticator.class);
        try {
            final String firstUrl = authenticator.getAuthUrl(request);
            final String secondUrl = authenticator.getAuthUrl(request);
            final String firstState = firstUrl.replaceFirst("(?s).*[&?]state=([^&]*).*", "$1");
            final String firstNonce = firstUrl.replaceFirst("(?s).*&nonce=([^&]*).*", "$1");
            final String state = secondUrl.replaceFirst("(?s).*[&?]state=([^&]*).*", "$1");
            final String nonce = secondUrl.replaceFirst("(?s).*&nonce=([^&]*).*", "$1");
            request.setParameter("state", state);
            request.setParameter("error", "access_denied");
            try {
                authenticator.processAuthenticationData(request);
                fail("expected SsoStateException");
            } catch (final SsoStateException e) {
                // the error response of the callback
            }

            // Every level and any attached throwable, not only the DEBUG messages.
            final List<String> rendered = logs.renderedEvents();
            for (final String secret : List.of(firstState, firstNonce, state, nonce)) {
                assertFalse(secret + " in " + rendered, rendered.stream().anyMatch(m -> m.contains(secret)));
            }
            final List<String> debug = logs.messagesAt(Level.DEBUG);
            // The lines are still written, with enough of each value to follow one login through the log.
            assertTrue(debug.toString(), debug.stream()
                    .anyMatch(m -> m.startsWith("redirect to: ") && m.contains("&client_id=") && m.endsWith(
                            "&state=" + EntraIdAuthenticator.maskSecret(state) + "&nonce=" + EntraIdAuthenticator.maskSecret(nonce))));
            assertTrue(debug.toString(), debug.contains("Removing surplus state: " + EntraIdAuthenticator.maskSecret(firstState)));
            assertTrue(debug.toString(),
                    debug.stream().anyMatch(m -> m.startsWith("Loading state: ") && m.contains(EntraIdAuthenticator.maskSecret(nonce))));
            assertTrue(debug.toString(), debug.stream()
                    .anyMatch(m -> m.startsWith("Parse: ") && m.contains("state=[" + EntraIdAuthenticator.maskSecret(state) + "]")));
        } finally {
            logs.detach();
        }
    }

    @Test
    public void test_getAuthUrl_requestsQueryResponseMode() {
        ComponentUtil.register(new SystemHelper(), "systemHelper");
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();

        final String authUrl = authenticator.getAuthUrl(getMockRequest());

        // form_post makes Entra ID reply with a cross-site POST, which does not carry a
        // SameSite=Lax session cookie -- and Fess sets SameSite=Lax on JSESSIONID by default
        // (tomcat.sameSiteCookies). Without the session there is no stored state, so the
        // callback can never be validated. query mode replies with a top-level GET instead.
        assertTrue(authUrl.contains("response_mode=query"));
        assertFalse(authUrl.contains("response_mode=form_post"));
        // The rest of the authorization request is unchanged.
        assertTrue(authUrl.contains("response_type=code"));
        assertTrue(authUrl.contains("&state="));
        assertTrue(authUrl.contains("&nonce="));
    }

    @Test
    public void test_getAuthUrl_alwaysUsesTheV2Endpoint() {
        // msal4j hardcodes oauth2/v2.0/token as the token endpoint of an AAD authority, so a code
        // minted at the v1.0 /oauth2/authorize could never be redeemed. The setter is kept so an
        // out-of-tree fess_sso+entraidAuthenticator.xml still loads, but it no longer selects a
        // login that always fails.
        ComponentUtil.register(new SystemHelper(), "systemHelper");
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        authenticator.setUseV2Endpoint(false);

        final String authUrl = authenticator.getAuthUrl(getMockRequest());

        assertTrue(authUrl.contains("/oauth2/v2.0/authorize?"));
        assertFalse(authUrl.contains("resource=https%3a%2f%2fgraph.microsoft.com"));
        assertTrue(authUrl.contains("response_mode=query"));
    }

    @Test
    public void test_getAuthUrl_requestsTheOidcScopesUpFront() {
        ComponentUtil.register(new SystemHelper(), "systemHelper");
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();

        final String authUrl = authenticator.getAuthUrl(getMockRequest());

        // msal4j already prepends these to the token request (OAuthAuthorizationGrant's
        // COMMON_SCOPES), so asking for them at the authorization endpoint too keeps consent and
        // the token exchange asking for the same thing.
        final String scope = URLDecoder.decode(authUrl.replaceFirst("(?s).*[?&]scope=([^&]*).*", "$1"), StandardCharsets.UTF_8);
        assertEquals("openid profile offline_access https://graph.microsoft.com/.default", scope);
    }

    @Test
    public void test_getAuthUrl_encodesTheScopeParameter() {
        ComponentUtil.register(new SystemHelper(), "systemHelper");
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();

        final String authUrl = authenticator.getAuthUrl(getMockRequest());

        // A multi-valued scope is space separated, which cannot be sent raw.
        assertFalse(authUrl.contains("scope=openid profile"));
        assertTrue(authUrl.contains("&client_id="));
    }

    @Test
    public void test_containsAuthenticationData_acceptsQueryModeCallback() {
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        final MockletHttpServletRequest request = getMockRequest();
        request.setMethod("GET");
        request.setParameter("code", "0.AXkAauthorizationcodevalue");
        request.setParameter("state", "2b1f5c3e-0000-0000-0000-000000000000");

        assertTrue(authenticator.containsAuthenticationData(request));
    }

    @Test
    public void test_containsAuthenticationData_acceptsFormPostCallback() {
        // An existing deployment that already set tomcat.sameSiteCookies=none keeps working.
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        final MockletHttpServletRequest request = getMockRequest();
        request.setMethod("POST");
        request.setParameter("code", "0.AXkAauthorizationcodevalue");

        assertTrue(authenticator.containsAuthenticationData(request));
    }

    @Test
    public void test_containsAuthenticationData_acceptsErrorCallback() {
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        final MockletHttpServletRequest request = getMockRequest();
        request.setMethod("GET");
        request.setParameter("error", "access_denied");

        assertTrue(authenticator.containsAuthenticationData(request));
    }

    @Test
    public void test_getLoginCredential_surfacesUnexpectedFailures() {
        // A swallowed failure leaves the operator with nothing above DEBUG to work from.
        // SsoAction logs SsoLoginException at WARN and shows the SSO error message, which is
        // what the OpenID Connect authenticator already relies on.
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator() {
            @Override
            protected LoginCredential processAuthenticationData(final HttpServletRequest request) {
                throw new IllegalStateException("graph is down");
            }
        };
        final MockletHttpServletRequest request = getMockRequest();
        request.setMethod("GET");
        request.setParameter("code", "0.AXkAauthorizationcodevalue");
        request.getSession();

        try {
            authenticator.getLoginCredential();
            fail("expected SsoLoginException");
        } catch (final SsoLoginException e) {
            assertEquals("graph is down", e.getCause().getMessage());
        }
    }

    @Test
    public void test_getLoginCredential_propagatesSsoLoginExceptionUnwrapped() {
        final SsoLoginException thrown = new SsoLoginException("could not validate state");
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator() {
            @Override
            protected LoginCredential processAuthenticationData(final HttpServletRequest request) {
                throw thrown;
            }
        };
        final MockletHttpServletRequest request = getMockRequest();
        request.setMethod("GET");
        request.setParameter("code", "0.AXkAauthorizationcodevalue");
        request.getSession();

        try {
            authenticator.getLoginCredential();
            fail("expected SsoLoginException");
        } catch (final SsoLoginException e) {
            assertSame(thrown, e);
        }
    }

    @Test
    public void test_getLoginCredential_doesNotRedirectACallbackThatLostItsSession() {
        // Redirecting a callback that arrived without a session sends the user straight back
        // here without a session again, which is the infinite loop this change is about.
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        final MockletHttpServletRequest request = getMockRequest();
        request.setMethod("GET");
        request.setParameter("code", "0.AXkAauthorizationcodevalue");
        request.setParameter("state", "2b1f5c3e-0000-0000-0000-000000000000");
        assertNull(request.getSession(false));

        assertNull(authenticator.getLoginCredential());
    }

    @Test
    public void test_getLoginCredential_restartsTheLoginWhenTheSessionMerelyExpired() {
        // The browser did send a session id, so it stores and returns cookies; the container just
        // no longer knows that session. 15.7 recovered by bouncing back to Entra ID, and dropping
        // the user on the local login form instead leaves them stuck -- that form has no SSO link.
        // This cannot loop: getAuthUrl creates a session, so the next callback either finds it or
        // arrives with no session id at all, which is the branch the sibling test pins.
        ComponentUtil.register(new SystemHelper(), "systemHelper");
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        final MockletHttpServletRequest request = getMockRequest();
        request.setMethod("GET");
        request.setParameter("code", "0.AXkAauthorizationcodevalue");
        request.setParameter("state", "2b1f5c3e-0000-0000-0000-000000000000");
        request.addCookie(new Cookie("jsessionid", "AB1C2D3E4F5061728394A5B6C7D8E9F0"));
        assertNull(request.getSession(false));
        assertNotNull(request.getRequestedSessionId());
        assertFalse(request.isRequestedSessionIdValid());

        try {
            setEntraIdConfig("11111111-1111-1111-1111-111111111111", "secret-1", "contoso.onmicrosoft.com");

            final LoginCredential credential = authenticator.getLoginCredential();

            assertTrue(credential instanceof ActionResponseCredential);
        } finally {
            setEntraIdConfig("", "", "");
        }
    }

    @Test
    public void test_getLoginCredential_reportsAnUnconfiguredTenantInsteadOfRedirecting() {
        // Unconfigured, Fess used to redirect to
        // https://login.microsoftonline.com//oauth2/v2.0/authorize?...&client_id= and log nothing,
        // so the only symptom was a Microsoft error page.
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        final MockletHttpServletRequest request = getMockRequest();
        request.setMethod("GET");
        setEntraIdConfig("", "", "");

        try {
            authenticator.getLoginCredential();
            fail("expected SsoStateException");
        } catch (final SsoStateException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("entraid.tenant"));
            assertTrue(e.getMessage(), e.getMessage().contains("entraid.client.id"));
            assertTrue(e.getMessage(), e.getMessage().contains("entraid.client.secret"));
        }
    }

    @Test
    public void test_getLoginCredential_reportsThePartiallyConfiguredKeysOnly() {
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        final MockletHttpServletRequest request = getMockRequest();
        request.setMethod("GET");

        try {
            setEntraIdConfig("11111111-1111-1111-1111-111111111111", "secret-1", "");

            authenticator.getLoginCredential();
            fail("expected SsoStateException");
        } catch (final SsoStateException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("entraid.tenant"));
            assertFalse(e.getMessage(), e.getMessage().contains("entraid.client.id"));
        } finally {
            setEntraIdConfig("", "", "");
        }
    }

    @Test
    public void test_getLoginCredential_thrownEagerlyRatherThanFromTheRedirectSupplier() {
        // SsoAction runs the ActionResponseCredential supplier outside the block that catches
        // SsoLoginException, so a throw from inside the lambda reaches the generic error page
        // instead of the SSO error message. The check therefore has to happen before the
        // credential is built, not when it is executed.
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        final MockletHttpServletRequest request = getMockRequest();
        request.setMethod("GET");
        setEntraIdConfig("", "", "");

        try {
            authenticator.getLoginCredential();
            fail("expected SsoLoginException before any credential was returned");
        } catch (final SsoLoginException e) {
            // SsoAction logs an SsoStateException as one line: the endpoint is anonymous, so a
            // stack trace per request would let any client fill the log of an unconfigured server.
            assertTrue(e.toString(), e instanceof SsoStateException);
        }
    }

    @Test
    public void test_getAuthUrl_issuesAnUnguessableState() {
        // org.codelibs.core.net.UuidUtil is hex(localIP) + hex(identityHashCode(RANDOM)) +
        // hex((int) (currentTimeMillis() >> 32)) + hex(SecureRandom.nextInt()): the first 16 hex
        // characters never change within a JVM and the timestamp word moves every ~49.7 days, so
        // under 32 bits actually vary per call. RFC 6749 section 10.12 wants the state
        // unguessable.
        ComponentUtil.register(new SystemHelper(), "systemHelper");
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        final Set<String> states = new HashSet<>();
        final Set<String> prefixes = new HashSet<>();
        for (int i = 0; i < 200; i++) {
            final String state = URLDecoder.decode(
                    authenticator.getAuthUrl(newAuthUrlRequest()).replaceFirst("(?s).*[&?]state=([^&]*).*", "$1"), StandardCharsets.UTF_8);
            states.add(state);
            prefixes.add(state.replace("-", "").substring(0, 16));
        }

        assertEquals(200, states.size());
        // The whole point: a fixed leading half is what UuidUtil produced.
        assertTrue("distinct prefixes: " + prefixes.size(), prefixes.size() > 190);
    }

    @Test
    public void test_getAuthUrl_issuesADistinctNoncePerRequest() {
        ComponentUtil.register(new SystemHelper(), "systemHelper");
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        final Set<String> nonces = new HashSet<>();
        for (int i = 0; i < 50; i++) {
            nonces.add(authenticator.getAuthUrl(newAuthUrlRequest()).replaceFirst("(?s).*&nonce=([^&]*).*", "$1"));
        }

        assertEquals(50, nonces.size());
    }

    @Test
    public void test_createGroupCache_isBounded() {
        // Every sibling cache in Fess caps its size; this one only had an expiry, so a tenant with
        // many groups grew it without bound until the TTL came round.
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        assertTrue(authenticator.maxGroupCacheSize > 0);
        authenticator.setMaxGroupCacheSize(2);

        final Cache<String, Pair<String[], String[]>> cache = authenticator.createGroupCache();
        for (int i = 0; i < 10; i++) {
            cache.put("group-" + i, new Pair<>(new String[0], new String[0]));
        }
        cache.cleanUp();

        assertTrue("size=" + cache.size(), cache.size() <= 2);
    }

    @Test
    public void test_containsAuthenticationData_ignoresRequestWithoutArtifacts() {
        // A plain visit to /sso must still start a fresh login instead of being treated
        // as a callback.
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        final MockletHttpServletRequest request = getMockRequest();
        request.setMethod("GET");

        assertFalse(authenticator.containsAuthenticationData(request));
    }

    @Test
    public void test_graphTimeouts_haveBoundedDefaults() {
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        // curl4j leaves both timeouts at -1 unless told otherwise, and -1 means "never give up".
        // Any non-positive default would put an unbounded Graph call back on the login path.
        assertTrue(authenticator.graphConnectTimeout > 0);
        assertTrue(authenticator.graphReadTimeout > 0);
    }

    @Test
    public void test_createGraphRequest_stopsWaitingOnAnUnresponsiveEndpoint() throws Exception {
        // A server that accepts the connection and then never answers. Without a read timeout
        // this call never returns, and on the login path that blocks the request thread.
        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
            authenticator.setGraphReadTimeout(300);
            final String url = "http://" + server.getInetAddress().getHostAddress() + ":" + server.getLocalPort() + "/v1.0/me/memberOf";

            final long start = System.currentTimeMillis();
            try (CurlResponse response = authenticator.createGraphRequest(Curl.get(url), "access-token").execute()) {
                fail("expected the request to time out");
            } catch (final Exception expected) {
                // curl4j wraps the SocketTimeoutException
            }
            final long elapsed = System.currentTimeMillis() - start;
            // Well under the 30s default, so an ignored setter fails here instead of just being slow.
            assertTrue("took " + elapsed + "ms", elapsed < 5000L);
        }
    }

    @Test
    public void test_storeStateInSession_dropsExpiredStatesOnWrite() {
        // Expired states used to be cleared only when a callback arrived. A user who keeps
        // starting logins without finishing one grew the session map without bound.
        final EntraIdAuthenticator authenticator = newAuthenticatorWithControlledClock();
        final HttpSession session = getMockRequest().getSession();

        authenticator.storeStateInSession(session, "state-1", "nonce-1");
        assertEquals(1, authenticator.getStateMap(session).size());

        // getStateTtl() defaults to 3600 and is compared in seconds.
        clock.addAndGet(3601L * 1000L);
        authenticator.storeStateInSession(session, "state-2", "nonce-2");

        final Map<String, EntraIdAuthenticator.StateData> stateMap = authenticator.getStateMap(session);
        assertEquals(1, stateMap.size());
        assertTrue(stateMap.containsKey("state-2"));
    }

    @Test
    public void test_removeExpiredStates_masksTheStateInTheDebugLog() {
        final EntraIdAuthenticator authenticator = newAuthenticatorWithControlledClock();
        final HttpSession session = getMockRequest().getSession();
        authenticator.storeStateInSession(session, "expired-state-value", "nonce-1");
        clock.addAndGet(3601L * 1000L);

        final LogCapturingAppender logs = LogCapturingAppender.attach(EntraIdAuthenticator.class);
        try {
            authenticator.storeStateInSession(session, "state-2", "nonce-2");

            final List<String> debug = logs.messagesAt(Level.DEBUG);
            assertTrue(debug.toString(), debug.contains("Removing old state: expired-***"));
            assertFalse(debug.toString(), debug.stream().anyMatch(m -> m.contains("expired-state-value")));
        } finally {
            logs.detach();
        }
    }

    @Test
    public void test_storeStateInSession_capsTheNumberOfLiveStates() {
        final EntraIdAuthenticator authenticator = newAuthenticatorWithControlledClock();
        authenticator.setMaxStates(3);
        final HttpSession session = getMockRequest().getSession();

        for (int i = 0; i < 20; i++) {
            clock.addAndGet(1000L);
            authenticator.storeStateInSession(session, "state-" + i, "nonce-" + i);
        }

        final Map<String, EntraIdAuthenticator.StateData> stateMap = authenticator.getStateMap(session);
        assertEquals(3, stateMap.size());
        // The most recent attempts are the ones a user can still complete.
        assertTrue(stateMap.containsKey("state-19"));
        assertTrue(stateMap.containsKey("state-18"));
        assertTrue(stateMap.containsKey("state-17"));
    }

    @Test
    public void test_getStateMap_migratesALegacyHashMap() {
        // A session created before this change holds a plain HashMap under the same key.
        final EntraIdAuthenticator authenticator = newAuthenticatorWithControlledClock();
        final HttpSession session = getMockRequest().getSession();
        final Map<String, EntraIdAuthenticator.StateData> legacy = new HashMap<>();
        legacy.put("legacy-state", new EntraIdAuthenticator.StateData("legacy-nonce", clock.get()));
        session.setAttribute("entraidStates", legacy);

        final Map<String, EntraIdAuthenticator.StateData> stateMap = authenticator.getStateMap(session);

        assertTrue(stateMap instanceof ConcurrentHashMap);
        assertEquals("legacy-nonce", stateMap.get("legacy-state").getNonce());
        // The migrated map is the one stored back on the session, so later writes are not lost.
        assertSame(stateMap, session.getAttribute("entraidStates"));
    }

    @Test
    public void test_getStateMap_isCreatedOnceUnderConcurrentAccess() throws Exception {
        final EntraIdAuthenticator authenticator = newAuthenticatorWithControlledClock();
        final HttpSession session = getMockRequest().getSession();
        final int threads = 8;
        final CountDownLatch start = new CountDownLatch(1);
        final List<Map<String, EntraIdAuthenticator.StateData>> seen = Collections.synchronizedList(new ArrayList<>());
        final List<Thread> workers = new ArrayList<>();
        for (int i = 0; i < threads; i++) {
            final Thread t = new Thread(() -> {
                try {
                    start.await();
                } catch (final InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                }
                seen.add(authenticator.getStateMap(session));
            });
            workers.add(t);
            t.start();
        }
        start.countDown();
        for (final Thread t : workers) {
            t.join(10000L);
        }

        assertEquals(threads, seen.size());
        // Every caller must share one map, otherwise a state stored by one request is invisible
        // to the request that has to validate it.
        seen.forEach(m -> assertSame(seen.get(0), m));
    }

    @Test
    public void test_removeStateFromSession_stillDropsExpiredStates() {
        final EntraIdAuthenticator authenticator = newAuthenticatorWithControlledClock();
        final HttpSession session = getMockRequest().getSession();
        authenticator.storeStateInSession(session, "state-1", "nonce-1");

        clock.addAndGet(3601L * 1000L);

        assertNull(authenticator.removeStateFromSession(session, "state-1"));
        assertEquals(0, authenticator.getStateMap(session).size());
    }

    @Test
    public void test_removeStateFromSession_returnsAndConsumesALiveState() {
        final EntraIdAuthenticator authenticator = newAuthenticatorWithControlledClock();
        final HttpSession session = getMockRequest().getSession();
        authenticator.storeStateInSession(session, "state-1", "nonce-1");

        final EntraIdAuthenticator.StateData stateData = authenticator.removeStateFromSession(session, "state-1");

        assertNotNull(stateData);
        assertEquals("nonce-1", stateData.getNonce());
        // A state is single use.
        assertNull(authenticator.removeStateFromSession(session, "state-1"));
    }

    /**
     * An authenticator whose user type lookup never reaches Microsoft Graph. The tests that drive
     * {@code updateMemberOf} replace the membership lookup themselves; without this the user type
     * lookup beside it would go to graph.microsoft.com with a made-up token. It answers "not a
     * member", which is an answer: the state those tests assert is decided by the memberships
     * alone.
     */
    private static class GraphlessAuthenticator extends EntraIdAuthenticator {
        @Override
        protected Boolean processUserType(final EntraIdUser user, final String url) {
            return Boolean.FALSE;
        }
    }

    /**
     * An authenticator whose Graph access is replaced by a scripted one, so the caching and
     * recursion around it can be exercised without a tenant.
     */
    private static class ScriptedAuthenticator extends GraphlessAuthenticator {
        private final Map<String, String[]> parents = new HashMap<>();
        private final List<String> lookups = new ArrayList<>();
        private final Set<String> failing = new HashSet<>();

        @Override
        protected String[] getMemberGroupIds(final EntraIdUser user, final String id) throws IOException {
            lookups.add(id);
            if (failing.contains(id)) {
                throw new IOException("simulated Graph failure for " + id);
            }
            return parents.getOrDefault(id, new String[0]);
        }

        @Override
        protected boolean processGroup(final EntraIdUser user, final List<String> groupList, final List<String> roleList, final String id) {
            groupList.add(id);
            return true;
        }
    }

    private ScriptedAuthenticator newScriptedAuthenticator() {
        final ScriptedAuthenticator authenticator = new ScriptedAuthenticator();
        authenticator.groupCache = CacheBuilder.newBuilder().build();
        return authenticator;
    }

    @Test
    public void test_getParentGroup_cachesASuccessfulLookup() {
        final ScriptedAuthenticator authenticator = newScriptedAuthenticator();
        authenticator.parents.put("group-a", new String[] { "group-b" });

        final Pair<String[], String[]> first = authenticator.getParentGroup(null, "group-a", 0);
        final Pair<String[], String[]> second = authenticator.getParentGroup(null, "group-a", 0);

        assertEquals(1, first.getFirst().length);
        assertEquals("group-b", first.getFirst()[0]);
        assertEquals(1, second.getFirst().length);
        // "group-a" is looked up once; "group-b" is walked once while loading it.
        assertEquals(1, authenticator.lookups.stream().filter("group-a"::equals).count());
    }

    @Test
    public void test_getParentGroup_doesNotServeAnEntryBuiltFromAnotherPermissionFieldSetting() {
        // The cached pair holds the permission values entraid.permission.fields selected, not the
        // raw Graph answer. Keyed by group id alone, a change to the setting was ignored for
        // nested groups until the entry expired -- while direct memberships, which are read from
        // Graph on every login, picked it up at once. Narrowing the setting is the case that
        // matters: displayName is neither domain-qualified nor unique, and removing it once it has
        // matched the wrong documents must not keep granting it for another ten minutes.
        final ScriptedAuthenticator authenticator = newScriptedAuthenticator();
        authenticator.parents.put("group-a", new String[] { "group-b" });
        final FessConfig fessConfig = ComponentUtil.getFessConfig();
        try {
            fessConfig.setSystemProperty("entraid.permission.fields", "mail");
            authenticator.getParentGroup(null, "group-a", 0);
            assertEquals(1, authenticator.lookups.stream().filter("group-a"::equals).count());

            fessConfig.setSystemProperty("entraid.permission.fields", "mail,displayName");
            authenticator.getParentGroup(null, "group-a", 0);

            // Read again rather than served from the entry the old setting produced.
            assertEquals(2, authenticator.lookups.stream().filter("group-a"::equals).count());
            // The entry the first setting produced is still addressable under its own key, so the
            // two settings do not evict each other.
            fessConfig.setSystemProperty("entraid.permission.fields", "mail");
            assertNotNull(authenticator.groupCache.getIfPresent(authenticator.buildGroupCacheKey("group-a")));
        } finally {
            fessConfig.setSystemProperty("entraid.permission.fields", "");
        }
    }

    @Test
    public void test_getParentGroup_doesNotCacheAFailedLookup() {
        // A throttled or briefly unreachable Graph used to leave an empty result in the cache,
        // so the user silently lost their parent-group permissions for the whole cache TTL.
        final ScriptedAuthenticator authenticator = newScriptedAuthenticator();
        authenticator.failing.add("group-a");

        final Pair<String[], String[]> failed = authenticator.getParentGroup(null, "group-a", 0);
        assertEquals(0, failed.getFirst().length);
        assertNull(authenticator.groupCache.getIfPresent(authenticator.buildGroupCacheKey("group-a")));

        authenticator.failing.remove("group-a");
        authenticator.parents.put("group-a", new String[] { "group-b" });

        final Pair<String[], String[]> recovered = authenticator.getParentGroup(null, "group-a", 0);
        assertEquals(1, recovered.getFirst().length);
        assertEquals("group-b", recovered.getFirst()[0]);
    }

    @Test
    public void test_getParentGroup_cachesAGenuineEmptyResult() {
        // A group with no parents is a real answer, not a transient failure, so it is cached.
        // getMemberGroupIds maps Graph's Request_ResourceNotFound onto this same empty result.
        final ScriptedAuthenticator authenticator = newScriptedAuthenticator();

        final Pair<String[], String[]> result = authenticator.getParentGroup(null, "group-a", 0);

        assertEquals(0, result.getFirst().length);
        assertNotNull(authenticator.groupCache.getIfPresent(authenticator.buildGroupCacheKey("group-a")));
    }

    @Test
    public void test_getParentGroup_doesNotRecurseOnceTheParentWasResolved() {
        // Characterisation: processGroup() unconditionally adds the id it was asked about, so the
        // `!groupList.contains(value)` guard in loadParentGroup is false on every success path and
        // the nested-group recursion never runs. maxGroupDepth therefore has no effect here. This
        // is consistent with Graph's getMemberGroups already being transitive, but it means the
        // recursion is not what resolves nested groups -- pinning it so a change is deliberate.
        final ScriptedAuthenticator authenticator = newScriptedAuthenticator();
        authenticator.parents.put("group-a", new String[] { "group-b" });
        authenticator.parents.put("group-b", new String[] { "group-c" });

        final Pair<String[], String[]> result = authenticator.getParentGroup(null, "group-a", 0);

        assertEquals(1, result.getFirst().length);
        assertEquals("group-b", result.getFirst()[0]);
        assertFalse(authenticator.lookups.contains("group-b"));
    }

    @Test
    public void test_getParentGroup_survivesAnUncheckedFailureFromTheLoader() {
        // Guava wraps an unchecked exception from the loader in UncheckedExecutionException,
        // which is not an ExecutionException, so it used to escape the catch entirely. The Graph
        // JSON parser throws CurlException, a RuntimeException, on a non-JSON error body.
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator() {
            @Override
            protected String[] getMemberGroupIds(final EntraIdUser user, final String id) {
                throw new IllegalStateException("non-JSON error body");
            }
        };
        authenticator.groupCache = CacheBuilder.newBuilder().build();

        final Pair<String[], String[]> result = authenticator.getParentGroup(null, "group-a", 0);

        assertEquals(0, result.getFirst().length);
        assertEquals(0, result.getSecond().length);
        assertNull(authenticator.groupCache.getIfPresent(authenticator.buildGroupCacheKey("group-a")));
    }

    @Test
    public void test_applyGraphThrottle_honoursTheRetryAfterGraphSent() {
        // curl4j does not throw on a non-2xx response -- CurlRequest hands back the error stream --
        // so a Graph 429 arrives as an ordinary parsed body and the status code is the only place
        // the throttling is visible.
        final EntraIdAuthenticator authenticator = newAuthenticatorWithControlledClock();
        final CurlResponse response = new CurlResponse();
        response.setHttpStatusCode(429);
        response.setHeaders(Map.of("Retry-After", List.of("120")));

        authenticator.applyGraphThrottle(response);

        assertEquals(clock.get() + 120_000L, authenticator.graphThrottledUntil);
        assertTrue(authenticator.isGraphThrottled());

        clock.addAndGet(120_000L);
        assertFalse("the backoff has to lapse on its own", authenticator.isGraphThrottled());
    }

    @Test
    public void test_applyGraphThrottle_alsoBacksOffOnServiceUnavailable() {
        final EntraIdAuthenticator authenticator = newAuthenticatorWithControlledClock();
        final CurlResponse response = new CurlResponse();
        response.setHttpStatusCode(503);

        authenticator.applyGraphThrottle(response);

        // No Retry-After: the default backoff applies rather than none at all.
        assertEquals(clock.get() + 60_000L, authenticator.graphThrottledUntil);
    }

    @Test
    public void test_applyGraphThrottle_ignoresAnOrdinaryResponse() {
        final EntraIdAuthenticator authenticator = newAuthenticatorWithControlledClock();
        final CurlResponse ok = new CurlResponse();
        ok.setHttpStatusCode(200);
        final CurlResponse forbidden = new CurlResponse();
        forbidden.setHttpStatusCode(403);

        authenticator.applyGraphThrottle(ok);
        authenticator.applyGraphThrottle(forbidden);

        assertEquals(0L, authenticator.graphThrottledUntil);
        assertFalse(authenticator.isGraphThrottled());
    }

    @Test
    public void test_parseRetryAfterSeconds_fallsBackAndStaysBounded() {
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();

        assertEquals(30L, authenticator.parseRetryAfterSeconds(" 30 "));
        assertEquals(60L, authenticator.parseRetryAfterSeconds(null));
        assertEquals(60L, authenticator.parseRetryAfterSeconds(""));
        assertEquals(60L, authenticator.parseRetryAfterSeconds("0"));
        // RFC 9110 also allows an HTTP-date; Graph sends delay-seconds, so this is a fallback.
        assertEquals(60L, authenticator.parseRetryAfterSeconds("Wed, 21 Oct 2026 07:28:00 GMT"));
        // An unbounded value would leave nested groups unresolved for the rest of the day.
        assertEquals(3600L, authenticator.parseRetryAfterSeconds("999999"));
    }

    @Test
    public void test_getParentGroup_skipsTheWalkWhileGraphIsThrottling() {
        // 15.7 cached an empty result for the cache TTL, which #3223 removed because it silently
        // took the parent group permissions away for ten minutes. The backoff replaces it: the
        // walk is skipped while Graph asked us to wait, nothing is written to the cache, and it
        // resumes by itself.
        final ScriptedAuthenticator authenticator = newScriptedAuthenticator();
        ComponentUtil.register(new SystemHelper() {
            @Override
            public long getCurrentTimeAsLong() {
                return clock.get();
            }
        }, "systemHelper");
        authenticator.parents.put("group-a", new String[] { "group-b" });
        authenticator.graphThrottledUntil = clock.get() + 60_000L;

        final Pair<String[], String[]> throttled = authenticator.getParentGroup(null, "group-a", 0);

        assertEquals(0, throttled.getFirst().length);
        assertTrue(authenticator.lookups.isEmpty());
        assertNull(authenticator.groupCache.getIfPresent(authenticator.buildGroupCacheKey("group-a")), "a skipped walk must not be cached");

        clock.addAndGet(60_000L);
        final Pair<String[], String[]> recovered = authenticator.getParentGroup(null, "group-a", 0);

        assertEquals(1, recovered.getFirst().length);
        assertEquals("group-b", recovered.getFirst()[0]);
    }

    @Test
    public void test_getParentGroup_stillServesACachedAnswerWhileThrottling() {
        // The backoff exists to stop Graph being called, not to throw away memberships that were
        // already resolved.
        final ScriptedAuthenticator authenticator = newScriptedAuthenticator();
        ComponentUtil.register(new SystemHelper() {
            @Override
            public long getCurrentTimeAsLong() {
                return clock.get();
            }
        }, "systemHelper");
        authenticator.parents.put("group-a", new String[] { "group-b" });
        assertEquals(1, authenticator.getParentGroup(null, "group-a", 0).getFirst().length);

        authenticator.graphThrottledUntil = clock.get() + 60_000L;

        assertEquals(1, authenticator.getParentGroup(null, "group-a", 0).getFirst().length);
    }

    @Test
    public void test_getStateTtl_defaultsToOneHourInSeconds() {
        // removeExpiredStates compares (now - created) / 1000 against this value, so the unit is
        // seconds. The javadoc used to say milliseconds.
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        assertEquals(3600L, authenticator.getStateTtl());
    }

    @Test
    public void test_getStateTtl_fallsBackWhenTheConfiguredValueIsNotANumber() {
        // A typo in conf/system.properties used to fail the login with a NumberFormatException
        // rather than a message anyone could act on.
        ComponentUtil.getFessConfig().setSystemProperty("entraid.state.ttl", "one hour");
        try {
            final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
            assertEquals(3600L, authenticator.getStateTtl());
        } finally {
            ComponentUtil.getFessConfig().setSystemProperty("entraid.state.ttl", "");
        }
    }

    @Test
    public void test_getStateTtl_fallsBackWhenTheConfiguredValueIsNotPositive() {
        // Long.parseLong accepts "0" and "-1", so these used to be taken at face value.
        // removeExpiredStates then dropped every state one second after it was created, and the
        // user -- who spends longer than that signing in at Microsoft -- came back to
        // "could not validate state" on every attempt. Nothing in the log named the setting, so
        // the server looked broken rather than misconfigured.
        final FessConfig fessConfig = ComponentUtil.getFessConfig();
        for (final String value : new String[] { "0", "-1" }) {
            final LogCapturingAppender logs = LogCapturingAppender.attach(EntraIdAuthenticator.class);
            try {
                fessConfig.setSystemProperty("entraid.state.ttl", value);

                assertEquals(3600L, new EntraIdAuthenticator().getStateTtl());
                assertTrue(logs.warnings().toString(),
                        logs.warnings().stream().anyMatch(m -> m.contains("entraid.state.ttl") && m.contains(value)));
            } finally {
                logs.detach();
                fessConfig.setSystemProperty("entraid.state.ttl", "");
            }
        }
    }

    @Test
    public void test_getPermissionFieldValue_ignoresAFieldThatIsNotAString() {
        // entraid.permission.fields is a list of Graph field names, and the documentation does not
        // say the field has to hold a string. securityEnabled and groupTypes are the two most
        // plausible wrong answers -- they are on every group object -- and both used to throw
        // ClassCastException out of the middle of processDirectMemberOf, where the catch turned a
        // single mistyped field name into "no group permissions at all" for the whole tenant.
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        final Map<String, Object> group = new HashMap<>();
        group.put("displayName", "Engineering");
        group.put("securityEnabled", Boolean.TRUE);
        group.put("groupTypes", Arrays.asList("Unified"));

        final LogCapturingAppender logs = LogCapturingAppender.attach(EntraIdAuthenticator.class);
        try {
            assertEquals("Engineering", authenticator.getPermissionFieldValue(group, "displayName"));
            assertNull(authenticator.getPermissionFieldValue(group, "securityEnabled"));
            assertNull(authenticator.getPermissionFieldValue(group, "groupTypes"));
            // Absent is not a misconfiguration worth a warning: a group without a mail address is
            // the normal case for a security group.
            assertNull(authenticator.getPermissionFieldValue(group, "mail"));

            assertEquals(logs.warnings().toString(), 2L,
                    logs.warnings().stream().filter(m -> m.contains("entraid.permission.fields")).count());
            assertTrue(logs.warnings().toString(), logs.warnings().stream().anyMatch(m -> m.contains("securityEnabled")));
            assertTrue(logs.warnings().toString(), logs.warnings().stream().anyMatch(m -> m.contains("groupTypes")));
        } finally {
            logs.detach();
        }
    }

    @Test
    public void test_getPermissionFieldValue_warnsOncePerFieldName() {
        // The read runs once per group per login, so warning every time would bury the rest of the
        // log under a message that says the same thing.
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        final Map<String, Object> group = new HashMap<>();
        group.put("securityEnabled", Boolean.TRUE);

        final LogCapturingAppender logs = LogCapturingAppender.attach(EntraIdAuthenticator.class);
        try {
            for (int i = 0; i < 5; i++) {
                assertNull(authenticator.getPermissionFieldValue(group, "securityEnabled"));
            }
            assertEquals(logs.warnings().toString(), 1L, logs.warnings().stream().filter(m -> m.contains("securityEnabled")).count());
        } finally {
            logs.detach();
        }
    }

    @Test
    public void test_getStateTtl_keepsAPositiveValue() {
        // The guard must not round a deliberately short expiry up to the default.
        final FessConfig fessConfig = ComponentUtil.getFessConfig();
        try {
            fessConfig.setSystemProperty("entraid.state.ttl", "1");
            assertEquals(1L, new EntraIdAuthenticator().getStateTtl());
        } finally {
            fessConfig.setSystemProperty("entraid.state.ttl", "");
        }
    }

    @Test
    public void test_addGroupOrRoleName() {
        EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        List<String> list = new ArrayList<>();

        list.clear();
        authenticator.addGroupOrRoleName(list, "test", true);
        assertEquals(1, list.size());
        assertEquals("test", list.get(0));

        list.clear();
        authenticator.addGroupOrRoleName(list, "test", false);
        assertEquals(1, list.size());
        assertEquals("test", list.get(0));

        list.clear();
        authenticator.addGroupOrRoleName(list, "test@codelibs.org", true);
        assertEquals(2, list.size());
        assertEquals("test@codelibs.org", list.get(0));
        assertEquals("test", list.get(1));

        list.clear();
        authenticator.addGroupOrRoleName(list, "test@codelibs.org", false);
        assertEquals(1, list.size());
        assertEquals("test@codelibs.org", list.get(0));

        list.clear();
        authenticator.addGroupOrRoleName(list, "test@codelibs.org@hoge.com", true);
        assertEquals(2, list.size());
        assertEquals("test@codelibs.org@hoge.com", list.get(0));
        assertEquals("test", list.get(1));

    }

    @Test
    public void test_setGroupCacheExpiry_isHonouredByTheCacheItBuilds() {
        // The setter is what a fess_sso+entraidAuthenticator.xml writes, so it has to reach the
        // builder rather than just a field nothing reads.
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        authenticator.setGroupCacheExpiry(0L);

        final Cache<String, Pair<String[], String[]>> expiringCache = authenticator.createGroupCache();
        expiringCache.put("group-a", new Pair<>(new String[0], new String[0]));
        expiringCache.cleanUp();
        assertNull(expiringCache.getIfPresent("group-a"));

        authenticator.setGroupCacheExpiry(600L);
        final Cache<String, Pair<String[], String[]>> livingCache = authenticator.createGroupCache();
        livingCache.put("group-a", new Pair<>(new String[0], new String[0]));
        livingCache.cleanUp();
        assertNotNull(livingCache.getIfPresent("group-a"));
    }

    @Test
    public void test_getParentGroup_withDepthLimit() {
        EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        authenticator.setMaxGroupDepth(2);

        // Test that depth limit returns empty arrays when depth is exceeded
        // With depth limit set to 2, depth 10 should return empty arrays
        Pair<String[], String[]> result = authenticator.getParentGroup(null, "test-id", 10);
        assertNotNull(result);
        assertEquals(0, result.getFirst().length);
        assertEquals(0, result.getSecond().length);
    }

    @Test
    public void test_getParentGroup_exactlyAtDepthLimit() {
        EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        authenticator.setMaxGroupDepth(5);

        // Test with depth exactly at the limit - should return empty arrays
        Pair<String[], String[]> result = authenticator.getParentGroup(null, "test-id", 5);
        assertNotNull(result);
        assertEquals(0, result.getFirst().length);
        assertEquals(0, result.getSecond().length);
    }

    @Test
    public void test_getParentGroup_oneBeforeDepthLimit() {
        // The sibling tests above pin the depth check returning early. This one has to prove the
        // opposite -- that one below the limit the lookup really is attempted -- so it needs a
        // cache and a scripted Graph. Without them getParentGroup throws NullPointerException on
        // the null groupCache, which the version of this test inherited from 15.7 swallowed along
        // with everything else.
        final ScriptedAuthenticator authenticator = newScriptedAuthenticator();
        authenticator.setMaxGroupDepth(5);
        authenticator.parents.put("test-id", new String[] { "parent-id" });

        final Pair<String[], String[]> result = authenticator.getParentGroup(null, "test-id", 4);

        assertEquals(1, result.getFirst().length);
        assertEquals("parent-id", result.getFirst()[0]);
        assertTrue(authenticator.lookups.contains("test-id"));
    }

    @Test
    public void test_processParentGroup_callsOverloadWithDepth() {
        // maxGroupDepth is 1, so the walk happens only if the overload starts at depth 0. Passing
        // anything else through would make this silently do nothing.
        final ScriptedAuthenticator authenticator = newScriptedAuthenticator();
        authenticator.setMaxGroupDepth(1);
        authenticator.parents.put("test-id", new String[] { "parent-id" });
        final List<String> groupList = new ArrayList<>();
        final List<String> roleList = new ArrayList<>();

        authenticator.processParentGroup(null, groupList, roleList, "test-id");

        assertTrue(authenticator.lookups.contains("test-id"));
        assertEquals(1, groupList.size());
        assertEquals("parent-id", groupList.get(0));
        assertEquals(0, roleList.size());
    }

    @Test
    public void test_processParentGroup_respectsDepthLimit() {
        EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        authenticator.setMaxGroupDepth(2);

        List<String> groupList = new ArrayList<>();
        List<String> roleList = new ArrayList<>();

        // Test with depth exceeding limit - should return immediately
        authenticator.processParentGroup(null, groupList, roleList, "test-id", 5);

        // Lists should remain empty as depth limit prevents processing
        assertEquals(0, groupList.size());
        assertEquals(0, roleList.size());
    }

    @SuppressWarnings("deprecation")
    @Test
    public void test_setUseV2Endpoint_isKeptAsANoOpForOutOfTreeDiFiles() {
        // Removing the public setter would break a fess_sso+entraidAuthenticator.xml that still
        // sets the property, so it stays -- but it no longer changes anything.
        ComponentUtil.register(new SystemHelper(), "systemHelper");
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();

        authenticator.setUseV2Endpoint(true);
        final String afterTrue = authenticator.getAuthUrl(getMockRequest());
        authenticator.setUseV2Endpoint(false);
        final String afterFalse = authenticator.getAuthUrl(getMockRequest());

        assertTrue(afterTrue.contains("/oauth2/v2.0/authorize?"));
        assertTrue(afterFalse.contains("/oauth2/v2.0/authorize?"));
    }

    @Test
    public void test_defaultMaxGroupDepth() {
        EntraIdAuthenticator authenticator = new EntraIdAuthenticator();

        // Test that default max depth (10) prevents deep recursion
        // Depth 100 should exceed default and return empty
        Pair<String[], String[]> result = authenticator.getParentGroup(null, "test-id", 100);
        assertNotNull(result);
        assertEquals(0, result.getFirst().length);
        assertEquals(0, result.getSecond().length);
    }

    // ========== Tests for lazy loading implementation ==========

    /**
     * Test that processDirectMemberOf method exists with correct signature.
     */
    @Test
    public void test_processDirectMemberOf_methodExists() throws Exception {
        Method method = EntraIdAuthenticator.class.getDeclaredMethod("processDirectMemberOf", EntraIdUser.class, List.class, List.class,
                List.class, String.class);
        assertNotNull(method, "processDirectMemberOf method should exist");
    }

    /**
     * Test that updateMemberOf still exists and is public.
     */
    @Test
    public void test_updateMemberOf_methodExists() throws Exception {
        Method method = EntraIdAuthenticator.class.getMethod("updateMemberOf", EntraIdUser.class);
        assertNotNull(method, "updateMemberOf method should exist");
        assertTrue("updateMemberOf should be public", java.lang.reflect.Modifier.isPublic(method.getModifiers()));
    }

    /**
     * Test processDirectMemberOf collects group IDs for parent lookup.
     */
    @Test
    public void test_processDirectMemberOf_collectsGroupIds() throws Exception {
        // The parsing loop had no coverage at all: the version of this test inherited from 15.7
        // pointed at an unreachable URL and then asserted that three lists it had just created
        // were not null.
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        final EntraIdUser user = newUserWithoutGraph();
        final List<String> groupList = new ArrayList<>();
        final List<String> roleList = new ArrayList<>();
        final List<String> groupIdsForParentLookup = new ArrayList<>();

        try (GraphStub graph = new GraphStub(200, Map.of(),
                "{\"value\":[{\"@odata.type\":\"#microsoft.graph.group\",\"id\":\"group-1\",\"mail\":\"sales@contoso.com\"},"
                        + "{\"@odata.type\":\"#microsoft.graph.directoryRole\",\"id\":\"role-1\"}]}")) {
            assertTrue(authenticator.processDirectMemberOf(user, groupList, roleList, groupIdsForParentLookup, graph.url()));
        }

        // entraid.permission.fields defaults to "mail" and entraid.use.ds to true, so the mail
        // address contributes both itself and its local part.
        assertEquals(List.of("group-1", "sales@contoso.com", "sales"), groupList);
        assertEquals(List.of("role-1"), roleList);
        // Only groups are walked for parents; a directory role has none.
        assertEquals(List.of("group-1"), groupIdsForParentLookup);
    }

    /**
     * Test that default groups and roles are read from configuration, new key first.
     */
    @Test
    public void test_defaultGroupsAndRoles_readTheLegacyAzureAdKeys() {
        final FessConfig fessConfig = ComponentUtil.getFessConfig();
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        try {
            assertEquals(Collections.emptyList(), authenticator.getDefaultGroupList());
            assertEquals(Collections.emptyList(), authenticator.getDefaultRoleList());

            // Blank entries are dropped and the rest trimmed, so a hand-edited list still works.
            fessConfig.setSystemProperty("aad.default.groups", " everyone , , guests ");
            fessConfig.setSystemProperty("aad.default.roles", " guest ");
            assertEquals(List.of("everyone", "guests"), authenticator.getDefaultGroupList());
            assertEquals(List.of("guest"), authenticator.getDefaultRoleList());

            // The renamed key wins over the legacy one.
            fessConfig.setSystemProperty("entraid.default.groups", "staff");
            fessConfig.setSystemProperty("entraid.default.roles", "member");
            assertEquals(List.of("staff"), authenticator.getDefaultGroupList());
            assertEquals(List.of("member"), authenticator.getDefaultRoleList());
        } finally {
            fessConfig.setSystemProperty("aad.default.groups", "");
            fessConfig.setSystemProperty("aad.default.roles", "");
            fessConfig.setSystemProperty("entraid.default.groups", "");
            fessConfig.setSystemProperty("entraid.default.roles", "");
        }
    }

    /**
     * Test that the client application settings fall back to the legacy Azure AD keys.
     */
    @Test
    public void test_clientConfiguration_fallsBackToTheLegacyAzureAdKeys() {
        final FessConfig fessConfig = ComponentUtil.getFessConfig();
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        try {
            fessConfig.setSystemProperty("aad.client.id", "legacy-client-id");
            fessConfig.setSystemProperty("aad.client.secret", "legacy-secret");
            fessConfig.setSystemProperty("aad.tenant", "legacy-tenant");
            fessConfig.setSystemProperty("aad.state.ttl", "120");
            fessConfig.setSystemProperty("aad.authority", "https://login.microsoftonline.us/");

            assertEquals("legacy-client-id", authenticator.getClientId());
            assertEquals("legacy-secret", authenticator.getClientSecret());
            assertEquals("legacy-tenant", authenticator.getTenant());
            assertEquals(120L, authenticator.getStateTtl());
            assertEquals("https://login.microsoftonline.us/", authenticator.getAuthority());
        } finally {
            fessConfig.setSystemProperty("aad.client.id", "");
            fessConfig.setSystemProperty("aad.client.secret", "");
            fessConfig.setSystemProperty("aad.tenant", "");
            fessConfig.setSystemProperty("aad.state.ttl", "");
            fessConfig.setSystemProperty("aad.authority", "");
        }
    }

    /**
     * Test that processParentGroup handles null user gracefully when depth limit is reached.
     */
    @Test
    public void test_processParentGroup_nullUser_depthExceeded() {
        EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        authenticator.setMaxGroupDepth(5);

        List<String> groupList = new ArrayList<>();
        List<String> roleList = new ArrayList<>();

        // With depth >= maxGroupDepth, should return immediately without error
        authenticator.processParentGroup(null, groupList, roleList, "test-id", 10);

        assertEquals("groupList should remain empty", 0, groupList.size());
        assertEquals("roleList should remain empty", 0, roleList.size());
    }

    /**
     * Test addGroupOrRoleName with null value handling.
     */
    @Test
    public void test_addGroupOrRoleName_withEmptyValue() {
        EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        List<String> list = new ArrayList<>();

        // Empty string should still be added
        authenticator.addGroupOrRoleName(list, "", true);
        assertEquals(1, list.size());
        assertEquals("", list.get(0));
    }

    // ===================================================================================
    //                                                        Regressions guarded from 15.7
    //                                                        ==============================

    @Test
    public void test_updateMemberOf_keepsTheResolvedGroupsWhenGraphReportsAnError() {
        // godHandPrologue refreshes the user on every action request, so updateMemberOf can run
        // long after login. A throttled or newly unauthorised Graph used to leave the user with
        // the configured defaults alone, silently taking away every permission they logged in
        // with, until some later call happened to succeed.
        final EntraIdAuthenticator authenticator = new GraphlessAuthenticator() {
            @Override
            protected boolean processDirectMemberOf(final EntraIdUser user, final List<String> groupList, final List<String> roleList,
                    final List<String> groupIdsForParentLookup, final String url) {
                return false;
            }
        };
        final EntraIdUser user = newUserWithoutGraph();
        user.setGroups(new String[] { "group-a", "group-b" });
        user.setRoles(new String[] { "role-a" });
        // What makes this a re-resolution rather than a first one. Not inferable from the
        // memberships any more: the constructor seeds the configured defaults.
        user.markResolutionCompleted();

        authenticator.updateMemberOf(user);

        assertEquals(2, user.getGroupNames().length);
        assertEquals("group-a", user.getGroupNames()[0]);
        assertEquals(1, user.getRoleNames().length);
    }

    @Test
    public void test_updateMemberOf_degradesToTheDefaultsWhenTheFirstLookupFails() {
        // The default, and what 15.7 did. Failing the login instead turns a Graph 429/503, a
        // transport failure, the 15.8 graphConnectTimeout/graphReadTimeout expiring, or a
        // GroupMember.Read.All permission that was never granted, into a refusal for every user
        // in the tenant for as long as the condition lasts.
        final EntraIdAuthenticator authenticator = newAuthenticatorWhoseLookupFails();
        final EntraIdUser user = newUserWithoutGraph();
        final FessConfig fessConfig = ComponentUtil.getFessConfig();
        final LogCapturingAppender logs = LogCapturingAppender.attach(EntraIdAuthenticator.class);
        try {
            fessConfig.setSystemProperty("entraid.default.groups", "everyone");
            fessConfig.setSystemProperty("entraid.default.roles", "guest");

            authenticator.updateMemberOf(user);

            assertEquals(1, user.getGroupNames().length);
            assertEquals("everyone", user.getGroupNames()[0]);
            assertEquals(1, user.getRoleNames().length);
            assertEquals("guest", user.getRoleNames()[0]);
            // Degrading silently would leave the operator with a tenant of under-permissioned
            // sessions and nothing in the log to explain them.
            assertTrue(logs.warnings().toString(),
                    logs.warnings().stream().anyMatch(m -> m.contains(user.getName()) && m.contains("configured defaults")));
        } finally {
            logs.detach();
            fessConfig.setSystemProperty("entraid.default.groups", "");
            fessConfig.setSystemProperty("entraid.default.roles", "");
        }
    }

    @Test
    public void test_updateMemberOf_keepsWhatWasCollectedBeforeTheFailure() {
        // processDirectMemberOf pages through /me/memberOf and adds as it goes, so a failure on a
        // later page leaves the earlier ones in the list. The result is always a superset of the
        // configured defaults, which are seeded before the lookup runs.
        final EntraIdAuthenticator authenticator = new GraphlessAuthenticator() {
            @Override
            protected boolean processDirectMemberOf(final EntraIdUser user, final List<String> groupList, final List<String> roleList,
                    final List<String> groupIdsForParentLookup, final String url) {
                groupList.add("group-from-the-first-page");
                return false;
            }
        };
        final EntraIdUser user = newUserWithoutGraph();
        final FessConfig fessConfig = ComponentUtil.getFessConfig();
        try {
            fessConfig.setSystemProperty("entraid.default.groups", "everyone");

            authenticator.updateMemberOf(user);

            assertEquals(List.of("everyone", "group-from-the-first-page"), List.of(user.getGroupNames()));
        } finally {
            fessConfig.setSystemProperty("entraid.default.groups", "");
        }
    }

    /** An authenticator whose direct membership lookup always reports a failure. */
    private EntraIdAuthenticator newAuthenticatorWhoseLookupFails() {
        return new GraphlessAuthenticator() {
            @Override
            protected boolean processDirectMemberOf(final EntraIdUser user, final List<String> groupList, final List<String> roleList,
                    final List<String> groupIdsForParentLookup, final String url) {
                return false;
            }
        };
    }

    @Test
    public void test_updateMemberOf_appliesTheDefaultsWhenTheLookupFindsNoMemberships() {
        // A user who genuinely belongs to nothing is a successful answer, not a failure, and the
        // configured defaults are exactly what they are meant to get.
        final EntraIdAuthenticator authenticator = new GraphlessAuthenticator() {
            @Override
            protected boolean processDirectMemberOf(final EntraIdUser user, final List<String> groupList, final List<String> roleList,
                    final List<String> groupIdsForParentLookup, final String url) {
                return true;
            }
        };
        final EntraIdUser user = newUserWithoutGraph();
        final FessConfig fessConfig = ComponentUtil.getFessConfig();
        try {
            fessConfig.setSystemProperty("entraid.default.groups", "everyone");
            fessConfig.setSystemProperty("entraid.default.roles", "guest");

            authenticator.updateMemberOf(user);

            assertEquals(1, user.getGroupNames().length);
            assertEquals("everyone", user.getGroupNames()[0]);
            assertEquals(1, user.getRoleNames().length);
            assertEquals("guest", user.getRoleNames()[0]);
        } finally {
            fessConfig.setSystemProperty("entraid.default.groups", "");
            fessConfig.setSystemProperty("entraid.default.roles", "");
        }
    }

    @Test
    public void test_processDirectMemberOf_reportsATransportFailureInsteadOfLettingItEscape() {
        // curl4j reports a transport failure as CurlException, which is unchecked, so
        // catch (IOException) alone let it escape as an unhandled RuntimeException -- out of the
        // EntraIdUser constructor and past every caller. The same one-line widening is applied to
        // processGroup, whose Graph URL is not injectable and so is covered by inspection only.
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        authenticator.setGraphConnectTimeout(500);
        authenticator.setGraphReadTimeout(500);
        final EntraIdUser user = newUserWithoutGraph();
        final int deadPort;
        try (ServerSocket socket = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            deadPort = socket.getLocalPort();
        } catch (final IOException e) {
            throw new IllegalStateException(e);
        }

        final boolean resolved = authenticator.processDirectMemberOf(user, new ArrayList<>(), new ArrayList<>(), new ArrayList<>(),
                "http://127.0.0.1:" + deadPort + "/v1.0/me/memberOf");

        assertFalse(resolved);
    }

    @Test
    public void test_processDirectMemberOf_reportsAHostileBodyInsteadOfLettingItEscape() throws Exception {
        // "value" is cast to List<Map<String, Object>>, so a body whose value is an object throws
        // ClassCastException. catch (IOException | CurlException) did not cover it, and it escaped
        // updateMemberOf and the EntraIdUser constructor to the generic error page instead of
        // degrading to the configured defaults.
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        final EntraIdUser user = newUserWithoutGraph();

        try (GraphStub graph = new GraphStub(200, Map.of(), "{\"value\":{\"id\":\"group-1\"}}")) {
            assertFalse(authenticator.processDirectMemberOf(user, new ArrayList<>(), new ArrayList<>(), new ArrayList<>(), graph.url()));
        }
    }

    @Test
    public void test_processDirectMemberOf_recordsTheBackoffAThrottledGraphAskedFor() throws Exception {
        // applyGraphThrottle had exactly one call site, inside getMemberGroupIds -- the
        // asynchronous parent group walk. A 429 answered to the synchronous login lookup was
        // therefore neither recorded nor honoured, and the walk went on issuing one request, and
        // one stack trace, per group against a Graph that had already asked us to wait.
        final EntraIdAuthenticator authenticator = newAuthenticatorWithControlledClock();
        final EntraIdUser user = newUserWithoutGraph();

        try (GraphStub graph = new GraphStub(429, Map.of("Retry-After", "120"), "{\"error\":{\"code\":\"TooManyRequests\"}}")) {
            assertFalse(authenticator.processDirectMemberOf(user, new ArrayList<>(), new ArrayList<>(), new ArrayList<>(), graph.url()));
        }

        assertEquals(clock.get() + 120_000L, authenticator.graphThrottledUntil);
        assertTrue(authenticator.isGraphThrottled());
    }

    @Test
    public void test_processGroup_recordsTheBackoffAThrottledGraphAskedFor() throws Exception {
        // processGroup was the one Microsoft Graph call in this class that never recorded the
        // backoff, and it is the call most likely to meet a 429 first: the parent group walk
        // issues one per member id, against one getMemberGroupIds per group. The gap did not
        // close by itself either -- a 429 whose body is JSON parses, so groupList.add(id) runs
        // and the `!groupList.contains(value)` guard in loadParentGroup then skips the recursion,
        // which is the only other thing on that path that would have reached Graph.
        final EntraIdAuthenticator authenticator = newAuthenticatorWithControlledClock();
        final EntraIdUser user = newUserWithoutGraph();
        final List<String> groupList = new ArrayList<>();

        try (GraphStub graph = new GraphStub(429, Map.of("Retry-After", "120"), "{\"error\":{\"code\":\"TooManyRequests\"}}")) {
            authenticator.processGroup(user, groupList, new ArrayList<>(), "group-a", graph.url());
        }

        assertEquals(clock.get() + 120_000L, authenticator.graphThrottledUntil);
        assertTrue(authenticator.isGraphThrottled());
        // The membership itself is unaffected: the id came from getMemberGroups, which is
        // authoritative, and only the permission fields are missing from this degraded answer.
        assertEquals(List.of("group-a"), groupList);
    }

    @Test
    public void test_processGroup_leavesTheBackoffAloneOnAnOrdinaryAnswer() throws Exception {
        final EntraIdAuthenticator authenticator = newAuthenticatorWithControlledClock();
        final EntraIdUser user = newUserWithoutGraph();
        final List<String> groupList = new ArrayList<>();

        try (GraphStub graph = new GraphStub(200, Map.of(), "{\"id\":\"group-a\",\"mail\":\"group-a@example.com\"}")) {
            authenticator.processGroup(user, groupList, new ArrayList<>(), "group-a", graph.url());
        }

        assertEquals(0L, authenticator.graphThrottledUntil);
        assertFalse(authenticator.isGraphThrottled());
        // Not asserting the permission fields here: entraid.permission.fields is a system
        // property, and those live for the whole JVM, so a sibling test could decide it.
        assertEquals("group-a", groupList.get(0));
    }

    @Test
    public void test_processDirectMemberOf_stillAsksWhileGraphIsThrottling() throws Exception {
        // The backoff keeps the asynchronous parent group walk off a throttled Graph. A login has
        // no such luxury: skipping the lookup would hand out the configured defaults alone for the
        // whole backoff, so it has to try -- the tenant may well have recovered already.
        final EntraIdAuthenticator authenticator = newAuthenticatorWithControlledClock();
        final EntraIdUser user = newUserWithoutGraph();
        authenticator.graphThrottledUntil = clock.get() + 60_000L;
        assertTrue(authenticator.isGraphThrottled());
        final List<String> groupList = new ArrayList<>();

        try (GraphStub graph =
                new GraphStub(200, Map.of(), "{\"value\":[{\"@odata.type\":\"#microsoft.graph.group\",\"id\":\"group-1\"}]}")) {
            assertTrue(authenticator.processDirectMemberOf(user, groupList, new ArrayList<>(), new ArrayList<>(), graph.url()));
        }

        assertEquals(List.of("group-1"), groupList);
    }

    @Test
    public void test_processDirectMemberOf_followsTheNextLinkAcrossPages() throws Exception {
        // A tenant with more direct memberships than Graph returns in one page answers with
        // @odata.nextLink, and the recursion that follows it had never been executed: the stub
        // served one fixed answer, so every test stopped after the first page.
        final EntraIdAuthenticator authenticator = newAuthenticatorWithControlledClock();
        final EntraIdUser user = newUserWithoutGraph();
        final List<String> groupList = new ArrayList<>();
        final List<String> groupIdsForParentLookup = new ArrayList<>();

        try (GraphStub graph = new GraphStub(List.of(
                new StubResponse(200, Map.of(),
                        "{\"value\":[{\"@odata.type\":\"#microsoft.graph.group\",\"id\":\"group-1\"}],\"@odata.nextLink\":\"${url}\"}"),
                new StubResponse(200, Map.of(), "{\"value\":[{\"@odata.type\":\"#microsoft.graph.group\",\"id\":\"group-2\"}]}")))) {
            assertTrue(authenticator.processDirectMemberOf(user, groupList, new ArrayList<>(), groupIdsForParentLookup, graph.url()));
            assertEquals(2, graph.requestCount());
        }

        assertEquals(List.of("group-1", "group-2"), groupList);
        // Both pages feed the parent group walk, not just the one the first request answered with.
        assertEquals(List.of("group-1", "group-2"), groupIdsForParentLookup);
    }

    @Test
    public void test_processDirectMemberOf_reportsAFailureOnALaterPage() throws Exception {
        // Whatever the earlier pages collected stays in the lists. updateMemberOf is what decides
        // between keeping it, writing it with the configured defaults and refusing the login, so
        // this must not be resolved here by returning true for a partial answer.
        final EntraIdAuthenticator authenticator = newAuthenticatorWithControlledClock();
        final EntraIdUser user = newUserWithoutGraph();
        final List<String> groupList = new ArrayList<>();

        try (GraphStub graph = new GraphStub(List.of(
                new StubResponse(200, Map.of(),
                        "{\"value\":[{\"@odata.type\":\"#microsoft.graph.group\",\"id\":\"group-1\"}],\"@odata.nextLink\":\"${url}\"}"),
                new StubResponse(500, Map.of(), "{\"error\":{\"code\":\"generalException\"}}")))) {
            assertFalse(authenticator.processDirectMemberOf(user, groupList, new ArrayList<>(), new ArrayList<>(), graph.url()));
            assertEquals(2, graph.requestCount());
        }

        assertEquals(List.of("group-1"), groupList);
    }

    @Test
    public void test_processUserType_answersTrueForAMemberOnly() throws Exception {
        // userType is "Member" or "Guest", and null on some older accounts. Only an explicit
        // Member is one: anything else must not grant the local part of the name.
        final EntraIdAuthenticator authenticator = newAuthenticatorWithControlledClock();
        final EntraIdUser user = newUserWithoutGraph();

        try (GraphStub graph = new GraphStub(200, Map.of(), "{\"userType\":\"Member\"}")) {
            assertEquals(Boolean.TRUE, authenticator.processUserType(user, graph.url()));
        }
        for (final String body : new String[] { "{\"userType\":\"Guest\"}", "{\"userType\":null}", "{}", "{\"userType\":\"member\"}" }) {
            try (GraphStub graph = new GraphStub(200, Map.of(), body)) {
                assertEquals(body, Boolean.FALSE, authenticator.processUserType(user, graph.url()));
            }
        }
    }

    @Test
    public void test_processUserType_reportsAnErrorAsUnknown() throws Exception {
        // An error is no answer, so it must not be mistaken for "not a member" -- that would take
        // the local part away from a member on every throttled token renewal -- nor for a member.
        final EntraIdAuthenticator authenticator = newAuthenticatorWithControlledClock();
        final EntraIdUser user = newUserWithoutGraph();
        final LogCapturingAppender logs = LogCapturingAppender.attach(EntraIdAuthenticator.class);
        try (GraphStub graph = new GraphStub(403, Map.of(), "{\"error\":{\"code\":\"Authorization_RequestDenied\"}}")) {
            assertNull(authenticator.processUserType(user, graph.url()));
            assertEquals(1, logs.warnings().size(), logs.warnings().toString());
            assertTrue(logs.warnings().toString(), logs.warnings().get(0).contains("user type of " + user.getName()));
        } finally {
            logs.detach();
        }
    }

    @Test
    public void test_processUserType_reportsATransportFailureAsUnknown() {
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        authenticator.setGraphConnectTimeout(500);
        authenticator.setGraphReadTimeout(500);
        final EntraIdUser user = newUserWithoutGraph();
        final int deadPort;
        try (ServerSocket socket = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            deadPort = socket.getLocalPort();
        } catch (final IOException e) {
            throw new IllegalStateException(e);
        }

        assertNull(authenticator.processUserType(user, "http://127.0.0.1:" + deadPort + "/v1.0/me"));
    }

    @Test
    public void test_processUserType_recordsTheBackoffAThrottledGraphAskedFor() throws Exception {
        final EntraIdAuthenticator authenticator = newAuthenticatorWithControlledClock();
        final EntraIdUser user = newUserWithoutGraph();

        try (GraphStub graph = new GraphStub(429, Map.of("Retry-After", "120"), "{\"error\":{\"code\":\"TooManyRequests\"}}")) {
            assertNull(authenticator.processUserType(user, graph.url()));
        }

        assertEquals(clock.get() + 120_000L, authenticator.graphThrottledUntil);
    }

    /**
     * An authenticator whose membership lookup answers {@code membersResolved} with no groups and
     * whose user type lookup answers {@code userType}, so that a test can drive both outcomes of
     * {@code updateMemberOf} without Microsoft Graph.
     */
    private EntraIdAuthenticator newAuthenticatorWithUserType(final AtomicReference<Boolean> userType,
            final AtomicBoolean membersResolved) {
        return new EntraIdAuthenticator() {
            @Override
            protected boolean processDirectMemberOf(final EntraIdUser user, final List<String> groupList, final List<String> roleList,
                    final List<String> groupIdsForParentLookup, final String url) {
                return membersResolved.get();
            }

            @Override
            protected Boolean processUserType(final EntraIdUser user, final String url) {
                assertTrue(url, url.endsWith("/me?$select=userType"));
                return userType.get();
            }
        };
    }

    @Test
    public void test_updateMemberOf_recordsWhetherTheAccountIsAMember() {
        final AtomicReference<Boolean> userType = new AtomicReference<>(Boolean.TRUE);
        final EntraIdAuthenticator authenticator = newAuthenticatorWithUserType(userType, new AtomicBoolean(true));
        final EntraIdUser user = newUserWithoutGraph();
        assertFalse(user.isMember());

        authenticator.updateMemberOf(user);
        assertTrue(user.isMember());

        userType.set(Boolean.FALSE);
        authenticator.updateMemberOf(user);
        assertFalse(user.isMember());
    }

    @Test
    public void test_updateMemberOf_leavesAnUnknownUserTypeAsNotAMemberAndReportsIt() {
        // The first lookup failing must not grant anything: until Graph has said Member, the
        // account is treated as a guest. A member then holds fewer permissions than it should,
        // which is what FAILED is there to say, even though every membership resolved.
        final EntraIdAuthenticator authenticator = newAuthenticatorWithUserType(new AtomicReference<>(null), new AtomicBoolean(true));
        final EntraIdUser user = newUserWithoutGraph();

        authenticator.updateMemberOf(user);

        assertFalse(user.isMember());
        assertFalse(user.isUserTypeKnown());
        assertEquals(FessUser.PermissionState.FAILED, user.getPermissionState());
    }

    @Test
    public void test_updateMemberOf_reportsAGuestAnswerAsResolved() {
        // "Guest" is an answer: nothing is missing from the permissions of a guest.
        final EntraIdAuthenticator authenticator =
                newAuthenticatorWithUserType(new AtomicReference<>(Boolean.FALSE), new AtomicBoolean(true));
        final EntraIdUser user = newUserWithoutGraph();

        authenticator.updateMemberOf(user);

        assertFalse(user.isMember());
        assertTrue(user.isUserTypeKnown());
        assertEquals(FessUser.PermissionState.RESOLVED, user.getPermissionState());
    }

    @Test
    public void test_updateMemberOf_reportsTheFirstAnswerOnceALaterLookupGivesIt() {
        // A first lookup that failed leaves the user FAILED; the next resolution that gets an
        // answer -- on token renewal -- resolves it.
        final AtomicReference<Boolean> userType = new AtomicReference<>(null);
        final EntraIdAuthenticator authenticator = newAuthenticatorWithUserType(userType, new AtomicBoolean(true));
        final EntraIdUser user = newUserWithoutGraph();
        authenticator.updateMemberOf(user);
        assertEquals(FessUser.PermissionState.FAILED, user.getPermissionState());

        userType.set(Boolean.TRUE);
        authenticator.updateMemberOf(user);

        assertTrue(user.isMember());
        assertEquals(FessUser.PermissionState.RESOLVED, user.getPermissionState());
    }

    @Test
    public void test_updateMemberOf_keepsTheLastAnswerWhenTheUserTypeLookupFails() {
        // The same rule as for the memberships: a token renewal that meets a throttled Graph keeps
        // what was resolved before instead of taking it away until a later call succeeds.
        final AtomicReference<Boolean> userType = new AtomicReference<>(Boolean.TRUE);
        final EntraIdAuthenticator authenticator = newAuthenticatorWithUserType(userType, new AtomicBoolean(true));
        final EntraIdUser user = newUserWithoutGraph();
        authenticator.updateMemberOf(user);

        assertEquals(FessUser.PermissionState.RESOLVED, user.getPermissionState());

        userType.set(null);
        authenticator.updateMemberOf(user);

        assertTrue(user.isMember());
        // The last answer stands, so nothing is missing and the state is not changed.
        assertEquals(FessUser.PermissionState.RESOLVED, user.getPermissionState());
    }

    @Test
    public void test_updateMemberOf_recordsAGuestEvenWhenTheMembershipLookupFails() {
        // A re-resolution whose /me/memberOf fails returns before writing the memberships, and so
        // before the permission reset that follows them. An answer that the account is no longer
        // a member is written all the same, and the permissions computed before it are dropped.
        ComponentUtil.register(new SystemHelper(), "systemHelper");
        final AtomicReference<Boolean> userType = new AtomicReference<>(Boolean.TRUE);
        final AtomicBoolean membersResolved = new AtomicBoolean(true);
        final EntraIdAuthenticator authenticator = newAuthenticatorWithUserType(userType, membersResolved);
        final EntraIdUser user = newUserWithoutGraph();
        authenticator.updateMemberOf(user);
        assertTrue(user.isMember());
        assertTrue(List.of(user.getPermissions()).contains("1taro"));

        userType.set(Boolean.FALSE);
        membersResolved.set(false);
        authenticator.updateMemberOf(user);

        assertFalse(user.isMember());
        assertFalse(List.of(user.getPermissions()).contains("1taro"));
    }

    @Test
    public void test_getMemberGroupIds_returnsTheParentIdsGraphAnswered() throws Exception {
        // toMemberGroupIds is covered directly, but the request around it -- the POST, the
        // securityEnabledOnly body and the applyGraphThrottle call ahead of the parser -- was
        // never executed, because this was the one Graph call in the class with no URL seam.
        final EntraIdAuthenticator authenticator = newAuthenticatorWithControlledClock();
        final EntraIdUser user = newUserWithoutGraph();

        try (GraphStub graph = new GraphStub(200, Map.of(), "{\"value\":[\"parent-a\",\"parent-b\"]}")) {
            assertEquals(List.of("parent-a", "parent-b"), List.of(authenticator.getMemberGroupIds(user, "group-a", graph.url())));
        }

        assertEquals(0L, authenticator.graphThrottledUntil);
    }

    @Test
    public void test_getMemberGroupIds_recordsTheBackoffBeforeReadingTheBody() throws Exception {
        // applyGraphThrottle runs ahead of the parser on purpose: a throttled reply is not
        // required to be JSON, and the parser throws on one that is not. Recording the backoff
        // afterwards would lose it for exactly the responses it exists to handle, so the body
        // here is deliberately not JSON.
        final EntraIdAuthenticator authenticator = newAuthenticatorWithControlledClock();
        final EntraIdUser user = newUserWithoutGraph();

        try (GraphStub graph = new GraphStub(429, Map.of("Retry-After", "120", "Content-Type", "text/plain"), "Too Many Requests")) {
            try {
                authenticator.getMemberGroupIds(user, "group-a", graph.url());
                fail("an unreadable throttled reply must not be mistaken for an answer");
            } catch (final IOException | RuntimeException e) {
                // Expected: getParentGroup turns this into an uncached empty result.
            }
        }

        assertEquals(clock.get() + 120_000L, authenticator.graphThrottledUntil);
        assertTrue(authenticator.isGraphThrottled());
    }

    @Test
    public void test_removeAccount_doesNotLetALogoutFailBecauseTheCacheCouldNotBePruned() {
        // getClientApplication throws when Entra ID is not configured -- which is the state a
        // server is left in after the settings are cleared while a session is still live -- and
        // LogoutAction has nothing to catch it with.
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        setEntraIdConfig("", "", "");

        authenticator.removeAccount(new TestAccount());
    }

    /**
     * One scripted answer from {@link GraphStub}. {@code Content-Type: application/json} is sent
     * unless {@code headers} overrides it, because that is what Microsoft Graph answers with and
     * what the response parser expects.
     *
     * @param statusCode The HTTP status to answer with.
     * @param headers The headers to add, which may override the default {@code Content-Type}.
     * @param body The body to answer with. See {@link GraphStub} for the {@code ${url}} token.
     */
    private record StubResponse(int statusCode, Map<String, String> headers, String body) {
    }

    /**
     * A local stand-in for the Microsoft Graph endpoint. curl4j does not throw on a non-2xx
     * response, so the status code and the headers are only observable through a real request.
     *
     * <p>The scripted answers are served one per request, in order, and the last one is repeated
     * once the script runs out. {@code ${url}} in a body is replaced by the stub's own URL, which
     * is what lets a paged answer point its {@code @odata.nextLink} back at the stub: the URL is
     * only known once the server has bound a port, so a test cannot write it into the body itself.
     *
     * <p>The single context is registered under the {@code /me/memberOf} path for every method,
     * which is why the methods driven through it all take their URL as a parameter.
     */
    private static final class GraphStub implements AutoCloseable {
        private final HttpServer server;
        private final String url;
        private final List<StubResponse> responses;
        private final AtomicInteger requestCount = new AtomicInteger();

        GraphStub(final int statusCode, final Map<String, String> headers, final String body) throws IOException {
            this(List.of(new StubResponse(statusCode, headers, body)));
        }

        GraphStub(final List<StubResponse> responses) throws IOException {
            this.responses = responses;
            server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
            // Resolved before the handler is registered rather than after: the body substitution
            // below reads it, and a blank final read from a lambda does not compile.
            url = "http://" + server.getAddress().getAddress().getHostAddress() + ":" + server.getAddress().getPort() + "/v1.0/me/memberOf";
            server.createContext("/v1.0/me/memberOf", exchange -> {
                final StubResponse response = responses.get(Math.min(requestCount.getAndIncrement(), responses.size() - 1));
                final byte[] bytes = response.body().replace("${url}", url).getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                response.headers().forEach((name, value) -> exchange.getResponseHeaders().set(name, value));
                exchange.sendResponseHeaders(response.statusCode(), bytes.length);
                try (OutputStream out = exchange.getResponseBody()) {
                    out.write(bytes);
                }
            });
            server.start();
        }

        String url() {
            return url;
        }

        int requestCount() {
            return requestCount.get();
        }

        @Override
        public void close() {
            server.stop(0);
        }
    }

    @Test
    public void test_updateMemberOf_replacesTheGroupsWhenGraphAnswers() {
        final EntraIdAuthenticator authenticator = new GraphlessAuthenticator() {
            @Override
            protected boolean processDirectMemberOf(final EntraIdUser user, final List<String> groupList, final List<String> roleList,
                    final List<String> groupIdsForParentLookup, final String url) {
                groupList.add("group-c");
                return true;
            }
        };
        final EntraIdUser user = newUserWithoutGraph();
        user.setGroups(new String[] { "group-a" });

        authenticator.updateMemberOf(user);

        assertEquals(1, user.getGroupNames().length);
        assertEquals("group-c", user.getGroupNames()[0]);
    }

    /**
     * Counts the notifications the {@link ActivityHelper} stub below receives. A no-op stub
     * registered only to avoid a NullPointerException leaves the notification untested -- deleting
     * the {@code permissionChanged} call from {@code updateMemberOf} kept the whole suite green --
     * so {@code test_updateMemberOf_notifiesTheActivityLogOncePerCompletedResolution} asserts on
     * this instead.
     */
    private final AtomicInteger permissionChangedCount = new AtomicInteger();

    /**
     * Builds a user without letting its constructor reach Microsoft Graph. The tests below drive
     * {@code updateMemberOf} directly, so the registered component only has to stay quiet.
     */
    private EntraIdUser newUserWithoutGraph() {
        ComponentUtil.register(new EntraIdAuthenticator() {
            @Override
            public void scheduleUpdateMemberOf(final EntraIdUser user) {
                // keep the constructor off Microsoft Graph
            }
        }, EntraIdAuthenticator.class.getCanonicalName());
        // updateMemberOf calls ComponentUtil.getActivityHelper().permissionChanged(...) itself
        // once it lands, and test_app.xml does not register one. Most of the tests below only care
        // about the EntraIdUser's own state, but the notification is the operator's record that a
        // user's permissions changed, so it is counted rather than swallowed.
        ComponentUtil.register(new ActivityHelper() {
            @Override
            public void permissionChanged(final OptionalThing<FessUserBean> user) {
                permissionChangedCount.incrementAndGet();
            }
        }, "activityHelper");
        return new EntraIdCredential(new TestAuthenticationResult(new TestAccount())).getUser();
    }

    @Test
    public void test_toMemberGroupIds_treatsADeniedPermissionAsAnAnswerSoItCanBeCached() throws Exception {
        // A Graph permission that was never granted will not appear within the cache TTL.
        // Throwing left nothing cached, so every login re-issued one failing request, and one
        // stack trace, per direct group.
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        final Map<String, Object> contentMap = new HashMap<>();
        contentMap.put("error", Map.of("code", "Authorization_RequestDenied", "message", "Insufficient privileges"));

        assertEquals(0, authenticator.toMemberGroupIds(contentMap, "group-a").length);
    }

    @Test
    public void test_toMemberGroupIds_treatsAMissingGroupAsAnAnswer() throws Exception {
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        final Map<String, Object> contentMap = new HashMap<>();
        contentMap.put("error", Map.of("code", "Request_ResourceNotFound", "message", "not found"));

        assertEquals(0, authenticator.toMemberGroupIds(contentMap, "group-a").length);
    }

    @Test
    public void test_toMemberGroupIds_throwsOnATransientFailure() {
        // Throttling must stay uncached so the parents are resolved on the next attempt.
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        final Map<String, Object> contentMap = new HashMap<>();
        contentMap.put("error", Map.of("code", "TooManyRequests", "message", "throttled"));

        try {
            authenticator.toMemberGroupIds(contentMap, "group-a");
            fail("a throttled response must not be mistaken for an answer");
        } catch (final IOException e) {
            assertTrue(e.getMessage().contains("group-a"));
        }
    }

    @Test
    public void test_toMemberGroupIds_throwsWhenTheErrorIsNotAnObject() {
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        final Map<String, Object> contentMap = new HashMap<>();
        contentMap.put("error", "invalid_grant");

        try {
            authenticator.toMemberGroupIds(contentMap, "group-a");
            fail("an unparsable error must not be mistaken for an answer");
        } catch (final IOException e) {
            assertTrue(e.getMessage().contains("group-a"));
        }
    }

    @Test
    public void test_toMemberGroupIds_returnsTheValues() throws Exception {
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        final Map<String, Object> contentMap = new HashMap<>();
        contentMap.put("value", List.of("parent-a", "parent-b"));

        assertEquals(2, authenticator.toMemberGroupIds(contentMap, "group-a").length);
    }

    @Test
    public void test_refresh_doesNotTouchGraphWhileTheTokenIsStillFresh() {
        // FessBaseAction.godHandPrologue calls refresh() on every action request. Once the MSAL4J
        // application became shared, acquireTokenSilently started succeeding, and every success
        // ran updateMemberOf -- a synchronous Microsoft Graph call on the request thread.
        final AtomicBoolean touched = new AtomicBoolean(false);
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator() {
            @Override
            public void scheduleUpdateMemberOf(final EntraIdUser user) {
                touched.set(true);
            }

            @Override
            public IAuthenticationResult refreshTokenSilently(final EntraIdUser user) {
                touched.set(true);
                return null;
            }
        };
        ComponentUtil.register(authenticator, EntraIdAuthenticator.class.getCanonicalName());
        ComponentUtil.register(new SystemHelper(), "systemHelper");
        final long now = ComponentUtil.getSystemHelper().getCurrentTimeAsLong();
        final EntraIdUser user =
                new EntraIdCredential(new TestAuthenticationResult(new TestAccount(), new Date(now + 60 * 60 * 1000L))).getUser();
        touched.set(false);

        assertTrue(user.refresh());
        assertFalse(touched.get());
    }

    @Test
    public void test_refresh_acquiresSilentlyOnceTheTokenIsCloseToExpiring() {
        final AtomicBoolean refreshed = new AtomicBoolean(false);
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator() {
            @Override
            public void scheduleUpdateMemberOf(final EntraIdUser user) {
                // keep the constructor and the refresh off Microsoft Graph
            }

            @Override
            public IAuthenticationResult refreshTokenSilently(final EntraIdUser user) {
                refreshed.set(true);
                return null;
            }
        };
        ComponentUtil.register(authenticator, EntraIdAuthenticator.class.getCanonicalName());
        ComponentUtil.register(new SystemHelper(), "systemHelper");
        final long now = ComponentUtil.getSystemHelper().getCurrentTimeAsLong();
        final EntraIdUser user =
                new EntraIdCredential(new TestAuthenticationResult(new TestAccount(), new Date(now + 30 * 1000L))).getUser();

        assertTrue(user.refresh());
        assertTrue(refreshed.get());
    }

    @Test
    public void test_refresh_reportsAnExpiredToken() {
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator() {
            @Override
            public void scheduleUpdateMemberOf(final EntraIdUser user) {
                // keep the constructor off Microsoft Graph
            }
        };
        ComponentUtil.register(authenticator, EntraIdAuthenticator.class.getCanonicalName());
        ComponentUtil.register(new SystemHelper(), "systemHelper");
        final long now = ComponentUtil.getSystemHelper().getCurrentTimeAsLong();
        final EntraIdUser user = new EntraIdCredential(new TestAuthenticationResult(new TestAccount(), new Date(now - 1000L))).getUser();

        assertFalse(user.refresh());
    }

    @Test
    public void test_getAuthUrl_usesTheConfiguredResponseMode() {
        // 15.7 hard-coded form_post and 15.8 hard-codes query. A deployment that sets
        // tomcat.sameSiteCookies=none may prefer form_post to keep the authorization code out of
        // the callback URL, so the mode has to be selectable rather than compiled in.
        final FessConfig fessConfig = ComponentUtil.getFessConfig();
        ComponentUtil.register(new SystemHelper(), "systemHelper");
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        final HttpServletRequest request = newAuthUrlRequest();
        try {
            assertTrue(authenticator.getAuthUrl(request).contains("&response_mode=query&"));

            fessConfig.setSystemProperty("entraid.response.mode", "form_post");
            assertTrue(authenticator.getAuthUrl(request).contains("&response_mode=form_post&"));
        } finally {
            fessConfig.setSystemProperty("entraid.response.mode", "");
        }
    }

    @Test
    public void test_getResponseMode_fallsBackWhenTheConfiguredValueIsNotAResponseMode() {
        final FessConfig fessConfig = ComponentUtil.getFessConfig();
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        try {
            fessConfig.setSystemProperty("entraid.response.mode", "fragment");
            assertEquals("query", authenticator.getResponseMode());
        } finally {
            fessConfig.setSystemProperty("entraid.response.mode", "");
        }
    }

    @Test
    public void test_getResponseMode_readsTheLegacyAzureAdKey() {
        final FessConfig fessConfig = ComponentUtil.getFessConfig();
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        try {
            fessConfig.setSystemProperty("aad.response.mode", " form_post ");
            assertEquals("form_post", authenticator.getResponseMode());
        } finally {
            fessConfig.setSystemProperty("aad.response.mode", "");
        }
    }

    @Test
    public void test_validateState_reportsACallbackThatMatchesNoLogin() {
        // The SSO endpoint is anonymous, so anyone can send a state this server never issued.
        // SsoAction logs SsoStateException without a stack trace so that cannot fill the log.
        ComponentUtil.register(new SystemHelper(), "systemHelper");
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        final HttpSession session = newAuthUrlRequest().getSession();
        try {
            authenticator.validateState(session, "never-issued");
            fail("expected SsoStateException");
        } catch (final SsoStateException e) {
            assertEquals("could not validate state", e.getMessage());
        }
    }

    @Test
    public void test_validateAuthRespMatchesCodeFlow_reportsUnexpectedArtifactsAsARejectedRequest() throws Exception {
        // The callback carries a state this server issued, but the artifacts are not the ones of
        // the code flow. Anyone can send that, so it is not logged with a stack trace.
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        final AuthenticationSuccessResponse implicitResponse = new AuthenticationSuccessResponse(new URI("http://localhost:8080/sso/"),
                null, null, new BearerAccessToken(), new State("state"), null, null);
        try {
            authenticator.validateAuthRespMatchesCodeFlow(implicitResponse);
            fail("expected SsoStateException");
        } catch (final SsoStateException e) {
            assertEquals("unexpected set of artifacts received", e.getMessage());
        }
    }

    @Test
    public void test_processAuthenticationData_reportsAnErrorResponseAsARejectedRequest() {
        // An error response (access_denied, consent_required, ...) is sent by the browser of
        // whoever started the login, so it is not a fault of this server.
        ComponentUtil.register(new SystemHelper(), "systemHelper");
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        final MockletHttpServletRequest request = getMockRequest();
        request.setMethod("GET");
        final String state = URLDecoder.decode(authenticator.getAuthUrl(request).replaceFirst("(?s).*[&?]state=([^&]*).*", "$1"),
                StandardCharsets.UTF_8);
        request.setParameter("state", state);
        request.setParameter("error", "access_denied");
        request.setParameter("error_description", "The user cancelled the login.\r\nforged log line");

        try {
            authenticator.processAuthenticationData(request);
            fail("expected SsoStateException");
        } catch (final SsoStateException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("access_denied"));
            // the description comes from the caller, and SsoAction writes the message as one log line
            assertFalse(e.getMessage(), e.getMessage().matches("(?s).*[\\r\\n].*"));
            assertTrue(e.getMessage(), e.getMessage().contains("forged log line"));
        }
    }

    @Test
    public void test_validateNonce_reportsAMismatchAsAStateFailure() {
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        try {
            authenticator.validateNonce(new EntraIdAuthenticator.StateData("expected-nonce", 0L),
                    new TestAuthenticationResult(new TestAccount(), plainIdToken("some-other-nonce")));
            fail("expected SsoStateException");
        } catch (final SsoStateException e) {
            assertEquals("could not validate nonce", e.getMessage());
        }
    }

    @Test
    public void test_validateNonce_masksTheNonceInTheDebugLog() {
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        final LogCapturingAppender logs = LogCapturingAppender.attach(EntraIdAuthenticator.class);
        try {
            authenticator.validateNonce(new EntraIdAuthenticator.StateData("expected-nonce", 0L),
                    new TestAuthenticationResult(new TestAccount(), plainIdToken("expected-nonce")));

            final List<String> debug = logs.messagesAt(Level.DEBUG);
            assertTrue(debug.toString(), debug.contains("nonce=expected***"));
            assertFalse(debug.toString(), debug.stream().anyMatch(m -> m.contains("expected-nonce")));
        } finally {
            logs.detach();
        }
    }

    @Test
    public void test_validateNonce_acceptsTheNonceItIssued() throws Exception {
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        authenticator.validateNonce(new EntraIdAuthenticator.StateData("expected-nonce", 0L),
                new TestAuthenticationResult(new TestAccount(), plainIdToken("expected-nonce")));
    }

    @Test
    public void test_validateNonce_keepsTheStackTraceOfAnUnreadableIdToken() {
        // Only reachable once the authorization code was redeemed, so this is a fault an operator
        // has to be able to diagnose -- not a callback someone sent us. It must not be reduced to
        // the stack-free SsoStateException log line.
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        try {
            authenticator.validateNonce(new EntraIdAuthenticator.StateData("expected-nonce", 0L),
                    new TestAuthenticationResult(new TestAccount(), "not-a-jwt"));
            fail("expected SsoLoginException");
        } catch (final SsoStateException e) {
            fail("an unreadable ID token must keep its cause: " + e);
        } catch (final SsoLoginException e) {
            assertNotNull(e.getCause());
        }
    }

    /** Builds an unsigned JWT carrying the given nonce; validateNonce only reads the claims. */
    private String plainIdToken(final String nonce) {
        final java.util.Base64.Encoder encoder = java.util.Base64.getUrlEncoder().withoutPadding();
        return encoder.encodeToString("{\"alg\":\"none\"}".getBytes(StandardCharsets.UTF_8)) + "."
                + encoder.encodeToString(("{\"nonce\":\"" + nonce + "\"}").getBytes(StandardCharsets.UTF_8)) + ".";
    }

    private static final String CLIENT_ID = "11111111-1111-1111-1111-111111111111";

    private static final String TENANT_ID = "72f988bf-86f1-41af-91ab-2d7cd011db47";

    private static final String OTHER_TENANT_ID = "9188040d-6c67-4c5b-b112-36a304b66dad";

    /** The current time of the ID token tests, in seconds since the epoch. */
    private static final long NOW = 1_800_000_000L;

    /** The claims of an ID token that Entra ID issues to this client for a user of {@link #TENANT_ID}. */
    private static JWTClaimsSet.Builder validIdTokenClaims() {
        return new JWTClaimsSet.Builder().issuer("https://login.microsoftonline.com/" + TENANT_ID + "/v2.0")
                .audience(CLIENT_ID)
                .claim("tid", TENANT_ID)
                .claim("nonce", "expected-nonce")
                .subject("subject")
                .issueTime(new Date((NOW - 10) * 1000L))
                .notBeforeTime(new Date((NOW - 10) * 1000L))
                .expirationTime(new Date((NOW + 3600) * 1000L));
    }

    /** Asserts that the claims are refused with a message naming the reason and none of the given token values. */
    private void assertIdTokenRefused(final EntraIdAuthenticator authenticator, final JWTClaimsSet claims, final String reason,
            final String... tokenValues) {
        try {
            authenticator.validateIdTokenClaims(claims, NOW);
            fail("expected SsoStateException: " + reason);
        } catch (final SsoStateException e) {
            assertTrue(e.getMessage(), e.getMessage().startsWith("The ID token was refused: "));
            assertTrue(e.getMessage(), e.getMessage().contains(reason));
            for (final String value : tokenValues) {
                assertFalse(e.getMessage(), e.getMessage().contains(value));
            }
        }
    }

    @Test
    public void test_validateIdTokenClaims_acceptsATokenOfTheConfiguredTenantId() {
        try {
            setEntraIdConfig(CLIENT_ID, "secret-1", TENANT_ID);
            new EntraIdAuthenticator().validateIdTokenClaims(validIdTokenClaims().build(), NOW);
            // The tenant ID is compared without regard to case, and with the slashes getAuthorityUrl tolerates.
            setEntraIdConfig(CLIENT_ID, "secret-1", "/" + TENANT_ID.toUpperCase(Locale.ROOT) + "/");
            new EntraIdAuthenticator().validateIdTokenClaims(validIdTokenClaims().build(), NOW);
        } finally {
            setEntraIdConfig("", "", "");
        }
    }

    @Test
    public void test_validateIdTokenClaims_acceptsATokenWhoseIssuerAgreesWithItsTenantForADomainOrMultiTenantAuthority() {
        // tid is always a GUID, so a tenant configured by name cannot be compared with it.
        try {
            for (final String tenant : List.of("contoso.onmicrosoft.com", "common", "organizations")) {
                setEntraIdConfig(CLIENT_ID, "secret-1", tenant);
                new EntraIdAuthenticator().validateIdTokenClaims(validIdTokenClaims().build(), NOW);
                new EntraIdAuthenticator()
                        .validateIdTokenClaims(validIdTokenClaims().issuer("https://login.microsoftonline.com/" + OTHER_TENANT_ID + "/v2.0")
                                .claim("tid", OTHER_TENANT_ID)
                                .build(), NOW);
            }
        } finally {
            setEntraIdConfig("", "", "");
        }
    }

    @Test
    public void test_validateIdTokenClaims_warnsOnceWhenTheTenantIsNoSingleTenant() {
        final LogCapturingAppender logs = LogCapturingAppender.attach(EntraIdAuthenticator.class);
        try {
            int expected = 0;
            for (final String tenant : List.of("common", "organizations", "consumers", "Common", "/organizations/")) {
                setEntraIdConfig(CLIENT_ID, "secret-1", tenant);
                final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
                authenticator.validateIdTokenClaims(validIdTokenClaims().build(), NOW);
                authenticator.validateIdTokenClaims(validIdTokenClaims().build(), NOW);
                expected++;
                assertEquals(tenant, expected, logs.warnings().size());
                assertTrue(tenant, logs.warnings().get(expected - 1).contains("entraid.tenant"));
            }
            for (final String tenant : List.of(TENANT_ID, "contoso.onmicrosoft.com", "common.example.com")) {
                setEntraIdConfig(CLIENT_ID, "secret-1", tenant);
                new EntraIdAuthenticator().validateIdTokenClaims(validIdTokenClaims().build(), NOW);
                assertEquals(tenant, expected, logs.warnings().size());
            }
        } finally {
            logs.detach();
            setEntraIdConfig("", "", "");
        }
    }

    @Test
    public void test_validateIdTokenClaims_acceptsSeveralAudiencesWithTheClientAsAuthorizedParty() {
        try {
            setEntraIdConfig(CLIENT_ID, "secret-1", TENANT_ID);
            new EntraIdAuthenticator().validateIdTokenClaims(
                    validIdTokenClaims().audience(List.of(CLIENT_ID, "other-audience")).claim("azp", CLIENT_ID).build(), NOW);
            new EntraIdAuthenticator().validateIdTokenClaims(validIdTokenClaims().audience(List.of(CLIENT_ID)).build(), NOW);
        } finally {
            setEntraIdConfig("", "", "");
        }
    }

    @Test
    public void test_validateIdTokenClaims_refusesATokenForAnotherClient() {
        try {
            setEntraIdConfig(CLIENT_ID, "secret-1", TENANT_ID);
            final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
            final String otherClient = "22222222-2222-2222-2222-222222222222";
            assertIdTokenRefused(authenticator, validIdTokenClaims().audience(otherClient).build(), "aud claim", otherClient);
            assertIdTokenRefused(authenticator, validIdTokenClaims().audience((String) null).build(), "aud claim");
            assertIdTokenRefused(authenticator, validIdTokenClaims().audience(List.of(CLIENT_ID, otherClient)).build(),
                    "several audiences but no azp claim");
            assertIdTokenRefused(authenticator, validIdTokenClaims().claim("azp", otherClient).build(), "azp claim", otherClient);

            // Without a configured client ID nothing matches, not even an empty audience.
            setEntraIdConfig("", "secret-1", TENANT_ID);
            assertIdTokenRefused(new EntraIdAuthenticator(), validIdTokenClaims().audience("").build(), "aud claim");
        } finally {
            setEntraIdConfig("", "", "");
        }
    }

    @Test
    public void test_validateIdTokenClaims_refusesATokenOfAnotherTenant() {
        try {
            setEntraIdConfig(CLIENT_ID, "secret-1", TENANT_ID);
            final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
            final String otherIssuer = "https://login.microsoftonline.com/" + OTHER_TENANT_ID + "/v2.0";
            // Consistent with itself, but issued by a tenant other than the configured one.
            assertIdTokenRefused(authenticator, validIdTokenClaims().issuer(otherIssuer).claim("tid", OTHER_TENANT_ID).build(),
                    "tid claim is not the tenant configured in entraid.tenant", OTHER_TENANT_ID);
            // An issuer of another tenant than the token names.
            assertIdTokenRefused(authenticator, validIdTokenClaims().issuer(otherIssuer).build(), "iss claim", OTHER_TENANT_ID);
        } finally {
            setEntraIdConfig("", "", "");
        }
    }

    @Test
    public void test_validateIdTokenClaims_refusesAnIssuerThatIsNotTheTenantsV2Issuer() {
        try {
            setEntraIdConfig(CLIENT_ID, "secret-1", "contoso.onmicrosoft.com");
            final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
            for (final String issuer : List.of("https://login.microsoftonline.com/" + OTHER_TENANT_ID + "/v2.0",
                    "http://login.microsoftonline.com/" + TENANT_ID + "/v2.0", "https://sts.windows.net/" + TENANT_ID + "/",
                    "https://login.microsoftonline.com/" + TENANT_ID + "/v2.0?x=y", "https:///" + TENANT_ID + "/v2.0", "not a uri")) {
                assertIdTokenRefused(authenticator, validIdTokenClaims().issuer(issuer).build(), "iss claim", issuer);
            }
            assertIdTokenRefused(authenticator, validIdTokenClaims().issuer(null).build(), "iss claim");
            assertIdTokenRefused(authenticator, validIdTokenClaims().claim("iss", 42).build(), "iss claim");
        } finally {
            setEntraIdConfig("", "", "");
        }
    }

    @Test
    public void test_validateIdTokenClaims_refusesATokenWithoutAUsableTenantId() {
        try {
            setEntraIdConfig(CLIENT_ID, "secret-1", "common");
            final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
            assertIdTokenRefused(authenticator, validIdTokenClaims().claim("tid", null).build(), "no valid tid claim");
            assertIdTokenRefused(authenticator, validIdTokenClaims().claim("tid", "").build(), "no valid tid claim");
            assertIdTokenRefused(authenticator, validIdTokenClaims().claim("tid", 42).build(), "no valid tid claim");
            // A tid with a slash could otherwise make up the whole path of a foreign issuer.
            assertIdTokenRefused(authenticator,
                    validIdTokenClaims().issuer("https://login.microsoftonline.com/a/b/v2.0").claim("tid", "a/b").build(),
                    "no valid tid claim");
        } finally {
            setEntraIdConfig("", "", "");
        }
    }

    @Test
    public void test_validateIdTokenClaims_allowsAClockSkewOfFiveMinutes() {
        try {
            setEntraIdConfig(CLIENT_ID, "secret-1", TENANT_ID);
            final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
            assertEquals(300L, EntraIdAuthenticator.CLOCK_SKEW_SECONDS);
            final Date justInside = new Date((NOW - 299) * 1000L);
            authenticator.validateIdTokenClaims(validIdTokenClaims().expirationTime(justInside).build(), NOW);
            final Date futureInside = new Date((NOW + 300) * 1000L);
            authenticator.validateIdTokenClaims(validIdTokenClaims().issueTime(futureInside).notBeforeTime(futureInside).build(), NOW);
            // iat and nbf are optional; exp is not.
            authenticator.validateIdTokenClaims(validIdTokenClaims().issueTime(null).notBeforeTime(null).build(), NOW);
        } finally {
            setEntraIdConfig("", "", "");
        }
    }

    @Test
    public void test_validateIdTokenClaims_refusesAnExpiredOrNotYetValidToken() {
        try {
            setEntraIdConfig(CLIENT_ID, "secret-1", TENANT_ID);
            final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
            assertIdTokenRefused(authenticator, validIdTokenClaims().expirationTime(new Date((NOW - 3600) * 1000L)).build(),
                    "exp claim is in the past");
            assertIdTokenRefused(authenticator, validIdTokenClaims().expirationTime(new Date((NOW - 300) * 1000L)).build(),
                    "exp claim is in the past");
            assertIdTokenRefused(authenticator, validIdTokenClaims().expirationTime(null).build(), "no exp claim");
            assertIdTokenRefused(authenticator, validIdTokenClaims().issueTime(new Date((NOW + 301) * 1000L)).build(),
                    "iat claim is in the future");
            assertIdTokenRefused(authenticator, validIdTokenClaims().notBeforeTime(new Date((NOW + 3600) * 1000L)).build(),
                    "nbf claim is in the future");
        } finally {
            setEntraIdConfig("", "", "");
        }
    }

    @Test
    public void test_validateIdTokenClaims_readsTheTokenAgainstTheSystemClock() {
        ComponentUtil.register(new SystemHelper() {
            @Override
            public long getCurrentTimeAsLong() {
                return NOW * 1000L;
            }
        }, "systemHelper");
        try {
            setEntraIdConfig(CLIENT_ID, "secret-1", TENANT_ID);
            final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
            authenticator.validateIdTokenClaims(new TestAuthenticationResult(new TestAccount(), idToken(validIdTokenClaims().build())));
            try {
                authenticator.validateIdTokenClaims(new TestAuthenticationResult(new TestAccount(),
                        idToken(validIdTokenClaims().expirationTime(new Date((NOW - 3600) * 1000L)).build())));
                fail("expected SsoStateException");
            } catch (final SsoStateException e) {
                assertTrue(e.getMessage(), e.getMessage().contains("exp claim"));
            }
        } finally {
            setEntraIdConfig("", "", "");
        }
    }

    private static String idToken(final JWTClaimsSet claims) {
        return new PlainJWT(claims).serialize();
    }

    /** An authenticator that completes a callback with the given ID token and records the accounts it evicts. */
    private EntraIdAuthenticator newCallbackAuthenticator(final String idToken, final List<IAccount> removed) {
        ComponentUtil.register(new SystemHelper() {
            @Override
            public long getCurrentTimeAsLong() {
                return NOW * 1000L;
            }
        }, "systemHelper");
        return new EntraIdAuthenticator() {
            @Override
            protected StateData validateState(final HttpSession session, final String state) {
                return new StateData("expected-nonce", NOW * 1000L);
            }

            @Override
            protected IAuthenticationResult getAccessToken(final AuthorizationCode authorizationCode, final String currentUri) {
                return new TestAuthenticationResult(new TestAccount(), idToken);
            }

            @Override
            protected void removeAccount(final IAccount account) {
                removed.add(account);
            }
        };
    }

    private MockletHttpServletRequest newCallbackRequest() {
        final MockletHttpServletRequest request = getMockRequest();
        request.setMethod("GET");
        request.setParameter("code", "0.AXkAauthorizationcodevalue");
        request.setParameter("state", "2b1f5c3e-0000-0000-0000-000000000000");
        request.getSession();
        return request;
    }

    @Test
    public void test_processAuthenticationData_logsInWithAValidIdToken() {
        try {
            setEntraIdConfig(CLIENT_ID, "secret-1", TENANT_ID);
            final List<IAccount> removed = new ArrayList<>();
            final EntraIdAuthenticator authenticator = newCallbackAuthenticator(idToken(validIdTokenClaims().build()), removed);

            assertTrue(authenticator.processAuthenticationData(newCallbackRequest()) instanceof EntraIdCredential);
            assertTrue(removed.toString(), removed.isEmpty());
        } finally {
            setEntraIdConfig("", "", "");
        }
    }

    @Test
    public void test_processAuthenticationData_refusesAnInvalidIdTokenAndEvictsItsAccount() {
        // Each of these logged in while only the nonce was checked.
        final List<JWTClaimsSet> refused = List.of(validIdTokenClaims().audience("22222222-2222-2222-2222-222222222222").build(),
                validIdTokenClaims().issuer("https://login.microsoftonline.com/" + OTHER_TENANT_ID + "/v2.0")
                        .claim("tid", OTHER_TENANT_ID)
                        .build(),
                validIdTokenClaims().expirationTime(new Date((NOW - 3600) * 1000L)).build());
        try {
            setEntraIdConfig(CLIENT_ID, "secret-1", TENANT_ID);
            for (final JWTClaimsSet claims : refused) {
                final List<IAccount> removed = new ArrayList<>();
                final EntraIdAuthenticator authenticator = newCallbackAuthenticator(idToken(claims), removed);
                newCallbackRequest();
                try {
                    authenticator.getLoginCredential();
                    fail("expected SsoStateException");
                } catch (final SsoStateException e) {
                    // SsoAction logs an SsoStateException as one WARN line with this message.
                    assertTrue(e.getMessage(), e.getMessage().startsWith("The ID token was refused: "));
                }
                assertEquals(1, removed.size());
            }
        } finally {
            setEntraIdConfig("", "", "");
        }
    }

    @Test
    public void test_processAuthenticationData_evictsTheAccountOfANonceFailureToo() {
        try {
            setEntraIdConfig(CLIENT_ID, "secret-1", TENANT_ID);
            final List<IAccount> removed = new ArrayList<>();
            final EntraIdAuthenticator authenticator =
                    newCallbackAuthenticator(idToken(validIdTokenClaims().claim("nonce", "some-other-nonce").build()), removed);
            try {
                authenticator.processAuthenticationData(newCallbackRequest());
                fail("expected SsoStateException");
            } catch (final SsoStateException e) {
                assertEquals("could not validate nonce", e.getMessage());
            }
            assertEquals(1, removed.size());
        } finally {
            setEntraIdConfig("", "", "");
        }
    }

    @Test
    public void test_processAuthenticationData_evictsTheAccountOfAnUnreadableIdToken() {
        // A claim of the wrong type makes the whole token unparsable, which stays a fault with its stack trace.
        final java.util.Base64.Encoder encoder = java.util.Base64.getUrlEncoder().withoutPadding();
        final String stringExp = encoder.encodeToString("{\"alg\":\"none\"}".getBytes(StandardCharsets.UTF_8)) + "."
                + encoder.encodeToString("{\"nonce\":\"expected-nonce\",\"exp\":\"tomorrow\"}".getBytes(StandardCharsets.UTF_8)) + ".";
        try {
            setEntraIdConfig(CLIENT_ID, "secret-1", TENANT_ID);
            final List<IAccount> removed = new ArrayList<>();
            final EntraIdAuthenticator authenticator = newCallbackAuthenticator(stringExp, removed);
            try {
                authenticator.processAuthenticationData(newCallbackRequest());
                fail("expected SsoLoginException");
            } catch (final SsoStateException e) {
                fail("an unreadable ID token must keep its cause: " + e);
            } catch (final SsoLoginException e) {
                assertNotNull(e.getCause());
            }
            assertEquals(1, removed.size());
        } finally {
            setEntraIdConfig("", "", "");
        }
    }

    /** The object id of the user of the renewal tests, as the oid claim of its ID tokens carries it. */
    private static final String RENEWAL_OID = "3f7a1c9e-0b52-4d18-9a6c-2e5b8d41f0aa";

    /** The claims of an ID token that Entra ID issues at a renewal: those of the login, without a nonce. */
    private static JWTClaimsSet.Builder renewedIdTokenClaims() {
        return validIdTokenClaims().claim("nonce", null).claim("oid", RENEWAL_OID);
    }

    /** The account of a result of a silent renewal, which MSAL4J builds from the ID token of the answer. */
    private static IAccount renewalAccount(final String username, final String homeAccountId) {
        return new IAccount() {
            private static final long serialVersionUID = 1L;

            @Override
            public String homeAccountId() {
                return homeAccountId;
            }

            @Override
            public String environment() {
                return "login.microsoftonline.com";
            }

            @Override
            public String username() {
                return username;
            }

            @Override
            public Map<String, ITenantProfile> getTenantProfiles() {
                return Collections.emptyMap();
            }
        };
    }

    /** A result of a silent renewal that came from the given source, with a new access token valid for an hour. */
    private static IAuthenticationResult renewalResult(final IAccount account, final String idToken,
            final com.microsoft.aad.msal4j.TokenSource source) {
        return new TestAuthenticationResult(account, new Date((NOW + 3600) * 1000L), "renewed-access-token", idToken) {
            private static final long serialVersionUID = 1L;

            @Override
            public com.microsoft.aad.msal4j.AuthenticationResultMetadata metadata() {
                return com.microsoft.aad.msal4j.AuthenticationResultMetadata.builder().tokenSource(source).build();
            }
        };
    }

    /**
     * A user logged in with an ID token of {@link #RENEWAL_OID} whose access token expires within the renewal margin,
     * so that its next refresh() asks the authenticator, which answers the given result.
     */
    private EntraIdUser userRenewingTo(final IAuthenticationResult renewed, final AtomicInteger acquisitions,
            final AtomicInteger scheduled) {
        ComponentUtil.register(new SystemHelper() {
            @Override
            public long getCurrentTimeAsLong() {
                return NOW * 1000L;
            }
        }, "systemHelper");
        ComponentUtil.register(new EntraIdAuthenticator() {
            @Override
            public void scheduleUpdateMemberOf(final EntraIdUser user) {
                scheduled.incrementAndGet();
            }

            @Override
            public IAuthenticationResult refreshTokenSilently(final EntraIdUser user) {
                acquisitions.incrementAndGet();
                return renewed;
            }
        }, EntraIdAuthenticator.class.getCanonicalName());
        final EntraIdUser user = new EntraIdCredential(new TestAuthenticationResult(new TestAccount(), new Date(NOW * 1000L + 60_000L),
                "login-access-token", idToken(renewedIdTokenClaims().claim("nonce", "expected-nonce").build()))).getUser();
        scheduled.set(0);
        return user;
    }

    /** Asserts that the renewal ends the session with one warning that carries none of the given values. */
    private void assertRenewalEndsTheSession(final IAuthenticationResult renewed, final String... values) {
        final AtomicInteger acquisitions = new AtomicInteger();
        final AtomicInteger scheduled = new AtomicInteger();
        final EntraIdUser user = userRenewingTo(renewed, acquisitions, scheduled);
        final IAuthenticationResult login = user.getAuthenticationResult();
        final LogCapturingAppender logs = LogCapturingAppender.attach(EntraIdCredential.class);
        try {
            user.refresh();

            assertTrue(user.isExpired());
            assertEquals(1, acquisitions.get(), "isExpired() must not renew again once the session has ended");
            assertSame(login, user.getAuthenticationResult());
            assertEquals("taro@contoso.onmicrosoft.com", user.getName());
            assertEquals(0, scheduled.get());
            assertEquals(1, logs.warnings().size(), logs.warnings().toString());
            final String warning = logs.warnings().get(0);
            assertTrue(warning, warning.contains("The login session is ended."));
            assertFalse(warning, warning.contains("renewed-access-token"));
            assertFalse(warning, warning.contains(renewed.idToken()));
            for (final String value : values) {
                assertFalse(warning, warning.contains(value));
            }
        } finally {
            logs.detach();
        }
    }

    @Test
    public void test_refresh_keepsTheSessionWhenTheRenewedIdTokenIsValid() {
        try {
            setEntraIdConfig(CLIENT_ID, "secret-1", TENANT_ID);
            final IAuthenticationResult renewed = renewalResult(new TestAccount(), idToken(renewedIdTokenClaims().build()),
                    com.microsoft.aad.msal4j.TokenSource.IDENTITY_PROVIDER);
            final AtomicInteger acquisitions = new AtomicInteger();
            final AtomicInteger scheduled = new AtomicInteger();
            final EntraIdUser user = userRenewingTo(renewed, acquisitions, scheduled);
            final LogCapturingAppender logs = LogCapturingAppender.attach(EntraIdCredential.class);
            try {
                assertTrue(user.refresh());

                assertSame(renewed, user.getAuthenticationResult());
                assertEquals(1, scheduled.get());
                assertFalse(user.isExpired());
                assertTrue(logs.warnings().isEmpty(), logs.warnings().toString());
            } finally {
                logs.detach();
            }
        } finally {
            setEntraIdConfig("", "", "");
        }
    }

    @Test
    public void test_refresh_endsTheOtherSessionsThatGetTheRefusedTokensFromTheCache() {
        try {
            setEntraIdConfig(CLIENT_ID, "secret-1", TENANT_ID);
            final String expired = idToken(renewedIdTokenClaims().expirationTime(new Date((NOW - 3600) * 1000L)).build());
            final AtomicReference<IAuthenticationResult> renewal = new AtomicReference<>(
                    renewalResult(new TestAccount(), expired, com.microsoft.aad.msal4j.TokenSource.IDENTITY_PROVIDER));
            final AtomicInteger scheduled = new AtomicInteger();
            final EntraIdUser first = userRenewingTo(renewal.get(), new AtomicInteger(), scheduled);
            final EntraIdAuthenticator authenticator = new EntraIdAuthenticator() {
                @Override
                public void scheduleUpdateMemberOf(final EntraIdUser user) {
                    scheduled.incrementAndGet();
                }

                @Override
                public IAuthenticationResult refreshTokenSilently(final EntraIdUser user) {
                    return renewal.get();
                }
            };
            ComponentUtil.register(authenticator, EntraIdAuthenticator.class.getCanonicalName());
            final EntraIdUser second = new EntraIdCredential(first.getAuthenticationResult()).getUser();
            scheduled.set(0);

            first.refresh();
            // the shared cache answers the other session with the tokens the first one refused
            renewal.set(renewalResult(new TestAccount(), expired, com.microsoft.aad.msal4j.TokenSource.CACHE));
            second.refresh();

            assertTrue(first.isExpired());
            assertTrue(second.isExpired());
            assertSame(first.getAuthenticationResult(), second.getAuthenticationResult());
            assertEquals(0, scheduled.get());
        } finally {
            setEntraIdConfig("", "", "");
        }
    }

    @Test
    public void test_refresh_endsTheSessionWhenTheRenewedIdTokenIsRefused() {
        // The checks of the login, without the nonce, which a renewal does not send.
        final List<JWTClaimsSet> refused = List.of(renewedIdTokenClaims().audience("22222222-2222-2222-2222-222222222222").build(),
                renewedIdTokenClaims().issuer("https://login.microsoftonline.com/" + OTHER_TENANT_ID + "/v2.0")
                        .claim("tid", OTHER_TENANT_ID)
                        .build(),
                renewedIdTokenClaims().issuer("https://login.microsoftonline.com/" + OTHER_TENANT_ID + "/v2.0").build(),
                renewedIdTokenClaims().expirationTime(new Date((NOW - 3600) * 1000L)).build(),
                renewedIdTokenClaims().notBeforeTime(new Date((NOW + 3600) * 1000L)).build(),
                renewedIdTokenClaims().audience(List.of(CLIENT_ID, "22222222-2222-2222-2222-222222222222")).build());
        try {
            setEntraIdConfig(CLIENT_ID, "secret-1", TENANT_ID);
            for (final JWTClaimsSet claims : refused) {
                assertRenewalEndsTheSession(
                        renewalResult(new TestAccount(), idToken(claims), com.microsoft.aad.msal4j.TokenSource.IDENTITY_PROVIDER),
                        OTHER_TENANT_ID, "22222222-2222-2222-2222-222222222222");
            }
            assertRenewalEndsTheSession(
                    renewalResult(new TestAccount(), "not-an-id-token", com.microsoft.aad.msal4j.TokenSource.IDENTITY_PROVIDER));
        } finally {
            setEntraIdConfig("", "", "");
        }
    }

    @Test
    public void test_refresh_endsTheSessionWhenTheRenewedTokensAreOfAnotherUser() {
        // The user name of the session is the Fess user name; it must not change at a renewal.
        try {
            setEntraIdConfig(CLIENT_ID, "secret-1", TENANT_ID);
            assertRenewalEndsTheSession(renewalResult(renewalAccount("hanako@contoso.onmicrosoft.com", "home-account-id"),
                    idToken(renewedIdTokenClaims().build()), com.microsoft.aad.msal4j.TokenSource.IDENTITY_PROVIDER), "hanako");
            assertRenewalEndsTheSession(
                    renewalResult(renewalAccount("taro@contoso.onmicrosoft.com", "another-home-account-id"),
                            idToken(renewedIdTokenClaims().build()), com.microsoft.aad.msal4j.TokenSource.IDENTITY_PROVIDER),
                    "another-home-account-id");
            assertRenewalEndsTheSession(renewalResult(new TestAccount(),
                    idToken(renewedIdTokenClaims().claim("oid", "0b5a1c9e-0000-4d18-9a6c-2e5b8d41f0aa").build()),
                    com.microsoft.aad.msal4j.TokenSource.IDENTITY_PROVIDER), "0b5a1c9e-0000-4d18-9a6c-2e5b8d41f0aa", RENEWAL_OID);
            // A result MSAL4J took from its cache is held to the account of the login too.
            assertRenewalEndsTheSession(renewalResult(renewalAccount("hanako@contoso.onmicrosoft.com", "home-account-id"),
                    idToken(renewedIdTokenClaims().build()), com.microsoft.aad.msal4j.TokenSource.CACHE), "hanako");
        } finally {
            setEntraIdConfig("", "", "");
        }
    }

    @Test
    public void test_refresh_doesNotCheckTheClaimsOfAnIdTokenFromTheCacheAgain() {
        // MSAL4J hands back the access token it holds together with the ID token it received with it, whose exp can lie
        // before that of the access token. It was checked when it was received.
        try {
            setEntraIdConfig(CLIENT_ID, "secret-1", TENANT_ID);
            final IAuthenticationResult cached =
                    renewalResult(new TestAccount(), idToken(renewedIdTokenClaims().expirationTime(new Date((NOW - 600) * 1000L)).build()),
                            com.microsoft.aad.msal4j.TokenSource.CACHE);
            final EntraIdUser user = userRenewingTo(cached, new AtomicInteger(), new AtomicInteger());

            assertTrue(user.refresh());

            assertSame(cached, user.getAuthenticationResult());
            assertFalse(user.isExpired());
        } finally {
            setEntraIdConfig("", "", "");
        }
    }

    @Test
    public void test_refresh_keepsTheIdentityOfTheLoginWhenTheRenewalCarriesNoIdToken() {
        // MSAL4J builds the account of a result from the ID token of the answer, so an answer without one has no account.
        // Adopting it would leave getName() nothing to read; it is not used, and the session keeps the login's identity.
        try {
            setEntraIdConfig(CLIENT_ID, "secret-1", TENANT_ID);
            final IAuthenticationResult accountless = renewalResult(null, null, com.microsoft.aad.msal4j.TokenSource.IDENTITY_PROVIDER);
            final AtomicInteger acquisitions = new AtomicInteger();
            final EntraIdUser user = userRenewingTo(accountless, acquisitions, new AtomicInteger());
            final IAuthenticationResult login = user.getAuthenticationResult();

            user.refresh();

            assertSame(login, user.getAuthenticationResult());
            assertEquals("taro@contoso.onmicrosoft.com", user.getName());
            assertFalse(user.isExpired());
            assertEquals(1, acquisitions.get(), "the next attempt waits for the throttle");
        } finally {
            setEntraIdConfig("", "", "");
        }
    }

    @Test
    public void test_getAuthority_fallsBackWhenTheLegacyKeyIsPresentButBlank() {
        // getSystemProperty returns the default only when the key is absent, so an aad.authority
        // that exists and is empty came back as "". getAuthUrl then built a scheme-less, and
        // therefore relative, URL that redirected the browser back inside Fess.
        final FessConfig fessConfig = ComponentUtil.getFessConfig();
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        try {
            fessConfig.setSystemProperty("aad.authority", "");

            assertEquals("https://login.microsoftonline.com/", authenticator.getAuthority());
        } finally {
            fessConfig.setSystemProperty("aad.authority", "");
        }
    }

    @Test
    public void test_getResponseMode_ignoresABlankLegacyKey() {
        // getSystemProperty only applies the default when the key is absent, so a key left empty
        // by the admin screen would otherwise warn about entraid.response.mode on every redirect.
        final FessConfig fessConfig = ComponentUtil.getFessConfig();
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        try {
            fessConfig.setSystemProperty("aad.response.mode", "");
            assertEquals("query", authenticator.getResponseMode());
        } finally {
            fessConfig.setSystemProperty("aad.response.mode", "");
        }
    }

    @Test
    public void test_refresh_doesNotReReadTheDirectoryForAnUnchangedToken() {
        // MSAL4J rounds its expiry buffer down to whole seconds, so around REFRESH_MARGIN it
        // returns the token it already had. Treating that as a renewal would restore the
        // per-request Microsoft Graph call.
        final AtomicBoolean updated = new AtomicBoolean(false);
        final AtomicReference<IAuthenticationResult> current = new AtomicReference<>();
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator() {
            @Override
            public void scheduleUpdateMemberOf(final EntraIdUser user) {
                updated.set(true);
            }

            @Override
            public IAuthenticationResult refreshTokenSilently(final EntraIdUser user) {
                return current.get();
            }
        };
        ComponentUtil.register(authenticator, EntraIdAuthenticator.class.getCanonicalName());
        ComponentUtil.register(new SystemHelper(), "systemHelper");
        final long now = ComponentUtil.getSystemHelper().getCurrentTimeAsLong();
        final TestAuthenticationResult sameToken = new TestAuthenticationResult(new TestAccount(), new Date(now + 30 * 1000L));
        current.set(sameToken);
        final EntraIdUser user = new EntraIdCredential(sameToken).getUser();
        updated.set(false);

        assertTrue(user.refresh());
        assertFalse(updated.get());

        current.set(new TestAuthenticationResult(new TestAccount(), new Date(now + 30 * 1000L), "renewed-access-token"));
        assertTrue(user.refresh());
        assertTrue(updated.get());
    }

    private HttpServletRequest newAuthUrlRequest() {
        final MockletHttpServletRequest request = getMockRequest();
        request.setMethod("GET");
        return request;
    }

    @Test
    public void test_updateMemberOf_marksTheFirstResolutionResolved() {
        final EntraIdAuthenticator authenticator = new GraphlessAuthenticator() {
            @Override
            protected boolean processDirectMemberOf(final EntraIdUser user, final List<String> groupList, final List<String> roleList,
                    final List<String> groupIdsForParentLookup, final String url) {
                groupList.add("group-a");
                return true;
            }
        };
        final EntraIdUser user = newUserWithoutGraph();
        assertEquals(FessUser.PermissionState.PENDING, user.getPermissionState());

        authenticator.updateMemberOf(user);

        assertEquals(FessUser.PermissionState.RESOLVED, user.getPermissionState());
    }

    @Test
    public void test_updateMemberOf_marksAFailedFirstResolutionFailed() {
        // The login still completes -- the user keeps their user-level permission and the
        // configured defaults -- but the shortfall has to be visible rather than silent.
        final EntraIdAuthenticator authenticator = new GraphlessAuthenticator() {
            @Override
            protected boolean processDirectMemberOf(final EntraIdUser user, final List<String> groupList, final List<String> roleList,
                    final List<String> groupIdsForParentLookup, final String url) {
                return false;
            }
        };
        final EntraIdUser user = newUserWithoutGraph();

        authenticator.updateMemberOf(user);

        assertEquals(FessUser.PermissionState.FAILED, user.getPermissionState());
        assertNotNull(user.getGroupNames());
    }

    @Test
    public void test_updateMemberOf_leavesTheStateAloneOnAReResolution() {
        // A token renewal re-resolves a user who already holds working permissions. Neither
        // PENDING nor FAILED is true of them, so neither may be written.
        final EntraIdAuthenticator authenticator = new GraphlessAuthenticator() {
            @Override
            protected boolean processDirectMemberOf(final EntraIdUser user, final List<String> groupList, final List<String> roleList,
                    final List<String> groupIdsForParentLookup, final String url) {
                return false;
            }
        };
        final EntraIdUser user = newUserWithoutGraph();
        user.setGroups(new String[] { "group-a" });
        user.setPermissionState(FessUser.PermissionState.RESOLVED);
        user.markResolutionCompleted();

        authenticator.updateMemberOf(user);

        assertEquals(FessUser.PermissionState.RESOLVED, user.getPermissionState());
        assertEquals("group-a", user.getGroupNames()[0]);
    }

    @Test
    public void test_updateMemberOf_clearsAFailedStateOnceAReResolutionSucceeds() {
        // The user's first lookup failed, so they are FAILED and hold the defaults. A token
        // renewal an hour later re-resolves them successfully -- they now genuinely hold their
        // groups, and going on telling them their permissions could not be loaded would be a lie.
        final EntraIdAuthenticator authenticator = new GraphlessAuthenticator() {
            @Override
            protected boolean processDirectMemberOf(final EntraIdUser user, final List<String> groupList, final List<String> roleList,
                    final List<String> groupIdsForParentLookup, final String url) {
                groupList.add("group-a");
                return true;
            }
        };
        final EntraIdUser user = newUserWithoutGraph();
        user.setGroups(new String[] { "everyone" });
        user.setPermissionState(FessUser.PermissionState.FAILED);
        user.markResolutionCompleted();

        authenticator.updateMemberOf(user);

        assertEquals(FessUser.PermissionState.RESOLVED, user.getPermissionState());
        assertEquals("group-a", user.getGroupNames()[0]);
    }

    @Test
    public void test_constructor_doesNotReachGraphOnTheLoginThread() {
        // The login thread must not wait on Microsoft Graph. A slow tenant used to delay every
        // login by up to the read timeout.
        final AtomicBoolean scheduled = new AtomicBoolean();
        ComponentUtil.register(new EntraIdAuthenticator() {
            @Override
            public void scheduleUpdateMemberOf(final EntraIdUser user) {
                scheduled.set(true);
            }

            @Override
            public void updateMemberOf(final EntraIdUser user) {
                fail("updateMemberOf must not run on the login thread");
            }
        }, EntraIdAuthenticator.class.getCanonicalName());

        final EntraIdUser user = new EntraIdCredential(new TestAuthenticationResult(new TestAccount())).getUser();

        assertTrue(scheduled.get());
        assertEquals(FessUser.PermissionState.PENDING, user.getPermissionState());
        // Seeded with the configured defaults, of which there are none here -- not left null.
        assertEquals(0, user.getGroupNames().length);
        assertEquals(0, user.getRoleNames().length);
        assertFalse(user.isResolutionCompleted());
    }

    // ===================================================================================
    //                                                  Defaults During the PENDING Window
    //                                                  ==================================
    // entraid.default.groups/roles are static configuration -- no Graph call stands behind them --
    // so there is no reason for them to be absent while the background resolution runs. SsoAction
    // redirects straight to the search page in the request that only schedules it, so without the
    // seed the first page after login is that of a user holding no groups at all.

    @Test
    public void test_constructor_seedsTheConfiguredDefaultsBeforeAnyResolution() {
        final FessConfig fessConfig = ComponentUtil.getFessConfig();
        try {
            fessConfig.setSystemProperty("entraid.default.groups", "everyone");
            fessConfig.setSystemProperty("entraid.default.roles", "guest");

            final EntraIdUser user = newUserWithoutGraph();

            assertEquals(List.of("everyone"), List.of(user.getGroupNames()));
            assertEquals(List.of("guest"), List.of(user.getRoleNames()));
            // Seeding is not resolving: the state must still say so, and the next updateMemberOf
            // must still be treated as the first resolution.
            assertEquals(FessUser.PermissionState.PENDING, user.getPermissionState());
            assertFalse(user.isResolutionCompleted());
        } finally {
            fessConfig.setSystemProperty("entraid.default.groups", "");
            fessConfig.setSystemProperty("entraid.default.roles", "");
        }
    }

    @Test
    public void test_getPermissions_appliesTheSeededDefaultsWhileStillPending() {
        // The seed is only worth having if it reaches the permissions the search query is built
        // from, which are computed lazily and cached.
        ComponentUtil.register(new SystemHelper(), "systemHelper");
        final FessConfig fessConfig = ComponentUtil.getFessConfig();
        try {
            fessConfig.setSystemProperty("entraid.default.groups", "everyone");

            final EntraIdUser user = newUserWithoutGraph();

            assertEquals(FessUser.PermissionState.PENDING, user.getPermissionState());
            assertTrue(List.of(user.getPermissions()).toString(),
                    List.of(user.getPermissions()).contains(ComponentUtil.getSystemHelper().getSearchRoleByGroup("everyone")));
        } finally {
            fessConfig.setSystemProperty("entraid.default.groups", "");
        }
    }

    @Test
    public void test_updateMemberOf_writesTheResolvedGroupsOnTopOfTheSeededDefaults() {
        // First resolution, Graph answers: the seed is a floor, not a ceiling -- the resolved
        // groups join it rather than replacing it or being dropped in favour of it.
        final EntraIdAuthenticator authenticator = new GraphlessAuthenticator() {
            @Override
            protected boolean processDirectMemberOf(final EntraIdUser user, final List<String> groupList, final List<String> roleList,
                    final List<String> groupIdsForParentLookup, final String url) {
                groupList.add("group-a");
                return true;
            }
        };
        final FessConfig fessConfig = ComponentUtil.getFessConfig();
        try {
            fessConfig.setSystemProperty("entraid.default.groups", "everyone");
            final EntraIdUser user = newUserWithoutGraph();
            assertEquals(List.of("everyone"), List.of(user.getGroupNames()));

            authenticator.updateMemberOf(user);

            assertEquals(List.of("everyone", "group-a"), List.of(user.getGroupNames()));
            assertEquals(FessUser.PermissionState.RESOLVED, user.getPermissionState());
            assertTrue(user.isResolutionCompleted());
        } finally {
            fessConfig.setSystemProperty("entraid.default.groups", "");
        }
    }

    @Test
    public void test_updateMemberOf_keepsTheFirstResolutionsGroupsWhenALaterOneFails() {
        // The re-resolution behaviour driven through the real state machine rather than a
        // hand-set flag: one successful resolution, then a token rollover whose lookup fails.
        // Nothing about the user may change -- these are the groups they are actually searching
        // with, and replacing them with the defaults alone would silently take their results away.
        final AtomicBoolean graphAnswers = new AtomicBoolean(true);
        final EntraIdAuthenticator authenticator = new GraphlessAuthenticator() {
            @Override
            protected boolean processDirectMemberOf(final EntraIdUser user, final List<String> groupList, final List<String> roleList,
                    final List<String> groupIdsForParentLookup, final String url) {
                if (!graphAnswers.get()) {
                    return false;
                }
                groupList.add("group-a");
                return true;
            }
        };
        final FessConfig fessConfig = ComponentUtil.getFessConfig();
        try {
            fessConfig.setSystemProperty("entraid.default.groups", "everyone");
            final EntraIdUser user = newUserWithoutGraph();

            authenticator.updateMemberOf(user);
            assertEquals(List.of("everyone", "group-a"), List.of(user.getGroupNames()));
            assertEquals(FessUser.PermissionState.RESOLVED, user.getPermissionState());

            graphAnswers.set(false);
            authenticator.updateMemberOf(user);

            assertEquals(List.of("everyone", "group-a"), List.of(user.getGroupNames()));
            assertEquals(FessUser.PermissionState.RESOLVED, user.getPermissionState());
        } finally {
            fessConfig.setSystemProperty("entraid.default.groups", "");
        }
    }

    @Test
    public void test_updateMemberOf_keepsTheSeededDefaultsWhenTheFirstLookupFails() {
        // First resolution, Graph does not answer: FAILED, and the seeded defaults are retained
        // rather than the user being left with nothing.
        //
        // This is the case the explicit flag exists for. firstResolution only decides anything on
        // the failure path, and with it inferred from `getGroupNames() == null` the seed would
        // make this look like a re-resolution: updateMemberOf would take the early return, so the
        // user would stay PENDING for the rest of the session -- never marked FAILED, so never
        // told their permissions are incomplete -- and whatever the lookup collected before
        // failing would be thrown away.
        final EntraIdAuthenticator authenticator = newAuthenticatorWhoseLookupFails();
        final FessConfig fessConfig = ComponentUtil.getFessConfig();
        try {
            fessConfig.setSystemProperty("entraid.default.groups", "everyone");
            final EntraIdUser user = newUserWithoutGraph();

            authenticator.updateMemberOf(user);

            assertEquals(List.of("everyone"), List.of(user.getGroupNames()));
            assertEquals(FessUser.PermissionState.FAILED, user.getPermissionState());
            assertTrue(user.isResolutionCompleted());
        } finally {
            fessConfig.setSystemProperty("entraid.default.groups", "");
        }
    }

    @Test
    public void test_updateMemberOf_walksParentGroupsWithoutASecondScheduledTask() {
        // The walk used to be a second TimeoutManager task, which published direct-only groups
        // first and then overwrote them. One task writes once.
        final EntraIdAuthenticator authenticator = new GraphlessAuthenticator() {
            @Override
            protected boolean processDirectMemberOf(final EntraIdUser user, final List<String> groupList, final List<String> roleList,
                    final List<String> groupIdsForParentLookup, final String url) {
                groupList.add("group-a");
                groupIdsForParentLookup.add("group-a");
                return true;
            }

            @Override
            protected boolean processParentGroup(final EntraIdUser user, final List<String> groupList, final List<String> roleList,
                    final String id) {
                groupList.add("parent-of-" + id);
                return true;
            }

            @Override
            public void scheduleUpdateMemberOf(final EntraIdUser user) {
                fail("updateMemberOf must resolve the parents itself, not schedule a second task");
            }
        };
        final EntraIdUser user = newUserWithoutGraph();

        authenticator.updateMemberOf(user);

        final List<String> groups = List.of(user.getGroupNames());
        assertTrue(groups.contains("group-a"));
        assertTrue(groups.contains("parent-of-group-a"));
        assertEquals(FessUser.PermissionState.RESOLVED, user.getPermissionState());
    }

    // ===================================================================================
    //                                            The Parent Group Walk and the Reported State
    //                                            ===========================================
    // The direct lookup answering says nothing about the parent groups: the walk that follows it
    // fails silently, group by group. A user who holds their direct groups and none of their
    // parent groups holds fewer permissions than they should, which is what FAILED is for.

    /**
     * A scripted authenticator whose direct lookup succeeds and hands one group id to the parent
     * group walk, so that the walk alone decides the state that gets reported.
     */
    private ScriptedAuthenticator newAuthenticatorWalkingOneDirectGroup() {
        final ScriptedAuthenticator authenticator = new ScriptedAuthenticator() {
            @Override
            protected boolean processDirectMemberOf(final EntraIdUser user, final List<String> groupList, final List<String> roleList,
                    final List<String> groupIdsForParentLookup, final String url) {
                groupList.add("group-a");
                groupIdsForParentLookup.add("group-a");
                return true;
            }
        };
        authenticator.groupCache = CacheBuilder.newBuilder().build();
        return authenticator;
    }

    @Test
    public void test_updateMemberOf_reportsAParentWalkTheGraphBackoffSkipped() {
        // graphThrottledUntil is a field on the singleton authenticator and is capped at an hour,
        // so one user's 429 skips the walk for the whole tenant for that long. The direct lookup
        // goes on answering, so every user resolved in that window used to be reported RESOLVED
        // while none of them held a single parent group.
        final ScriptedAuthenticator authenticator = newAuthenticatorWalkingOneDirectGroup();
        authenticator.parents.put("group-a", new String[] { "group-b" });
        ComponentUtil.register(new SystemHelper() {
            @Override
            public long getCurrentTimeAsLong() {
                return clock.get();
            }
        }, "systemHelper");
        final EntraIdUser user = newUserWithoutGraph();
        authenticator.graphThrottledUntil = clock.get() + 60_000L;

        authenticator.updateMemberOf(user);

        assertEquals(FessUser.PermissionState.FAILED, user.getPermissionState());
        // Skipped, not attempted -- and the direct groups are still written, because degrading is
        // the point of the backoff.
        assertTrue(authenticator.lookups.isEmpty());
        assertEquals(List.of("group-a"), List.of(user.getGroupNames()));
    }

    @Test
    public void test_updateMemberOf_reportsAParentWalkWhoseLookupFailed() {
        // The other empty pair getParentGroup returns: the cache loader threw, so nothing was
        // cached and nothing was resolved.
        final ScriptedAuthenticator authenticator = newAuthenticatorWalkingOneDirectGroup();
        authenticator.failing.add("group-a");
        final EntraIdUser user = newUserWithoutGraph();

        authenticator.updateMemberOf(user);

        assertEquals(FessUser.PermissionState.FAILED, user.getPermissionState());
        assertEquals(List.of("group-a"), List.of(user.getGroupNames()));
    }

    @Test
    public void test_updateMemberOf_resolvesAWalkThatCompleted() {
        // The other half of the contract: a walk that reached Graph for every group must not be
        // reported as a shortfall, or every Entra ID user would be told their permissions are
        // incomplete.
        final ScriptedAuthenticator authenticator = newAuthenticatorWalkingOneDirectGroup();
        authenticator.parents.put("group-a", new String[] { "group-b" });
        final EntraIdUser user = newUserWithoutGraph();

        authenticator.updateMemberOf(user);

        assertEquals(FessUser.PermissionState.RESOLVED, user.getPermissionState());
        assertEquals(List.of("group-a", "group-b"), List.of(user.getGroupNames()));
    }

    @Test
    public void test_updateMemberOf_doesNotReportTheConfiguredDepthBoundAsAFailure() {
        // maxGroupDepth is where the walk is meant to stop, not a Graph failure. Counting it would
        // mark every user of a tenant whose nesting is deeper than the bound FAILED for good.
        final ScriptedAuthenticator authenticator = newAuthenticatorWalkingOneDirectGroup();
        authenticator.parents.put("group-a", new String[] { "group-b" });
        authenticator.maxGroupDepth = 0;
        final EntraIdUser user = newUserWithoutGraph();

        authenticator.updateMemberOf(user);

        assertEquals(FessUser.PermissionState.RESOLVED, user.getPermissionState());
        assertTrue(authenticator.lookups.isEmpty());
        assertEquals(List.of("group-a"), List.of(user.getGroupNames()));
    }

    @Test
    public void test_updateMemberOf_notifiesTheActivityLogOncePerCompletedResolution() {
        // The notification is the operator's record that a user's permissions changed, and it was
        // pinned by nothing: the ActivityHelper stubs in this class were registered only to keep
        // ComponentUtil.getActivityHelper() from returning null, so deleting the call from
        // updateMemberOf left the whole suite green.
        final AtomicBoolean graphAnswers = new AtomicBoolean(true);
        final EntraIdAuthenticator authenticator = new GraphlessAuthenticator() {
            @Override
            protected boolean processDirectMemberOf(final EntraIdUser user, final List<String> groupList, final List<String> roleList,
                    final List<String> groupIdsForParentLookup, final String url) {
                if (!graphAnswers.get()) {
                    return false;
                }
                groupList.add("group-a");
                return true;
            }
        };
        final EntraIdUser user = newUserWithoutGraph();
        // Constructing the user only schedules the resolution, so it has nothing to report yet.
        assertEquals(0, permissionChangedCount.get());

        authenticator.updateMemberOf(user);

        assertEquals(1, permissionChangedCount.get());

        // A re-resolution Graph did not answer returns before writing anything, so there is no
        // change to report either -- the notification belongs after the write, not before it.
        graphAnswers.set(false);
        authenticator.updateMemberOf(user);

        assertEquals(1, permissionChangedCount.get());
    }

    @Test
    public void test_scheduleUpdateMemberOf_marksTheUserFailedWhenUpdateMemberOfThrows() throws Exception {
        // scheduleUpdateMemberOf's own body -- the TimeoutManager wiring and the exception
        // backstop -- has no coverage otherwise: every other test overrides it away. The stub
        // below writes groups and then throws before updateMemberOf would reach the permission
        // state write, the exact window Finding M1 is about: a stale "groups == null" check would
        // leave this user PENDING forever instead of FAILED. TimeoutManager's loop ticks about
        // once a second, so poll for the state with a bounded wait rather than sleeping a fixed
        // amount or asserting immediately.
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator() {
            @Override
            public void updateMemberOf(final EntraIdUser user) {
                user.setGroups(new String[] { "group-a" });
                throw new RuntimeException("boom");
            }
        };
        final EntraIdUser user = newUserWithoutGraph();
        assertEquals(FessUser.PermissionState.PENDING, user.getPermissionState());

        authenticator.scheduleUpdateMemberOf(user);

        final long deadline = System.currentTimeMillis() + 10_000L;
        while (user.getPermissionState() == FessUser.PermissionState.PENDING && System.currentTimeMillis() < deadline) {
            Thread.sleep(100L);
        }

        assertEquals(FessUser.PermissionState.FAILED, user.getPermissionState());
    }

    /**
     * Sets the authority and the tenant, reads the joined value and restores both. Both keys are
     * written back as "" rather than removed because getSystemProperty keeps them for the life of
     * the container; the class asks for a one-time container so that stays inside this class.
     */
    private String authorityUrlOf(final String authority, final String tenant) {
        final FessConfig fessConfig = ComponentUtil.getFessConfig();
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        try {
            fessConfig.setSystemProperty("entraid.authority", authority);
            fessConfig.setSystemProperty("entraid.tenant", tenant);
            return authenticator.getAuthorityUrl();
        } finally {
            fessConfig.setSystemProperty("entraid.authority", "");
            fessConfig.setSystemProperty("entraid.tenant", "");
        }
    }

    @Test
    public void test_getAuthorityUrl_keepsASlashTerminatedAuthorityByteIdentical() {
        // The normal case, and the shape DEFAULT_AUTHORITY has. It must not move.
        assertEquals("https://login.microsoftonline.com/contoso.onmicrosoft.com/",
                authorityUrlOf("https://login.microsoftonline.com/", "contoso.onmicrosoft.com"));
    }

    @Test
    public void test_getAuthorityUrl_insertsTheMissingSeparator() {
        // https://login.microsoftonline.com is how the endpoint is written everywhere it is
        // documented, so an admin typing it without the trailing slash is the expected mistake.
        // Concatenated raw it produced login.microsoftonline.comcontoso.onmicrosoft.com -- one
        // bogus hostname -- and the browser got NXDOMAIN.
        assertEquals("https://login.microsoftonline.com/contoso.onmicrosoft.com/",
                authorityUrlOf("https://login.microsoftonline.com", "contoso.onmicrosoft.com"));
    }

    @Test
    public void test_getAuthorityUrl_leavesASlashPrefixedTenantAlone() {
        // A slashless authority plus a slash-prefixed tenant already joins correctly today. A fix
        // that always appends a slash to the authority would break this working configuration.
        assertEquals("https://login.microsoftonline.com/contoso.onmicrosoft.com/",
                authorityUrlOf("https://login.microsoftonline.com", "/contoso.onmicrosoft.com"));
    }

    @Test
    public void test_getAuthorityUrl_collapsesADoubledSeparator() {
        assertEquals("https://login.microsoftonline.com/contoso.onmicrosoft.com/",
                authorityUrlOf("https://login.microsoftonline.com/", "/contoso.onmicrosoft.com"));
    }

    @Test
    public void test_getAuthorityUrl_leavesABlankTenantByteIdentical() {
        // validateConfiguration refuses a blank tenant before any of this is reached on the login
        // path, and the doubled slash below is the symptom its own javadoc quotes. Normalising it
        // here would only change a URL an operator has already been told about.
        assertEquals("https://login.microsoftonline.com//", authorityUrlOf("https://login.microsoftonline.com/", ""));
        assertEquals("https://login.microsoftonline.com/", authorityUrlOf("https://login.microsoftonline.com", ""));
    }

    @Test
    public void test_getAuthorityUrl_doesNotLowercaseTheAuthority() {
        assertEquals("https://Login.MicrosoftOnline.com/Contoso.onmicrosoft.com/",
                authorityUrlOf("https://Login.MicrosoftOnline.com", "Contoso.onmicrosoft.com"));
    }

    @Test
    public void test_getAuthUrl_separatesASlashlessAuthorityFromTheTenant() {
        // Pins the whole authorization URL, not just the join: the failure was silent because the
        // URL is only logged at debug level, so the browser was the first thing to see it.
        ComponentUtil.register(new SystemHelper(), "systemHelper");
        final FessConfig fessConfig = ComponentUtil.getFessConfig();
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        try {
            fessConfig.setSystemProperty("entraid.authority", "https://login.microsoftonline.com");
            fessConfig.setSystemProperty("entraid.tenant", "contoso.onmicrosoft.com");
            fessConfig.setSystemProperty("entraid.client.id", "11111111-1111-1111-1111-111111111111");
            fessConfig.setSystemProperty("entraid.reply.url", "https://fess.example.com/sso/");

            final String authUrl = authenticator.getAuthUrl(newAuthUrlRequest());

            final String expected =
                    "https://login.microsoftonline.com/contoso.onmicrosoft.com/oauth2/v2.0/authorize" + "?response_type=code&scope="
                            + URLEncoder.encode("openid profile offline_access https://graph.microsoft.com/.default",
                                    StandardCharsets.UTF_8)
                            + "&response_mode=query&redirect_uri="
                            + URLEncoder.encode("https://fess.example.com/sso/", StandardCharsets.UTF_8)
                            + "&client_id=11111111-1111-1111-1111-111111111111";
            // state and nonce are random per call; everything before them is fixed.
            assertEquals(expected, authUrl.replaceFirst("&state=.*$", ""));
        } finally {
            fessConfig.setSystemProperty("entraid.authority", "");
            fessConfig.setSystemProperty("entraid.tenant", "");
            fessConfig.setSystemProperty("entraid.client.id", "");
            fessConfig.setSystemProperty("entraid.reply.url", "");
        }
    }

    /**
     * An authenticator whose direct membership lookup hands back a fixed set of group ids without
     * reaching Microsoft Graph, and whose parent group walk is scripted by {@code walkResult}.
     * Every id the walk is asked for is appended to {@code walked}, so a test can tell how far the
     * walk got as well as what it produced.
     */
    private EntraIdAuthenticator newAuthenticatorWithScriptedWalk(final List<String> groupIds, final List<String> walked,
            final java.util.function.Predicate<String> walkResult, final boolean throttled) {
        return new GraphlessAuthenticator() {
            @Override
            protected boolean processDirectMemberOf(final EntraIdUser user, final List<String> groupList, final List<String> roleList,
                    final List<String> groupIdsForParentLookup, final String url) {
                groupIdsForParentLookup.addAll(groupIds);
                groupList.add("direct-group");
                return true;
            }

            @Override
            protected boolean processParentGroup(final EntraIdUser user, final List<String> groupList, final List<String> roleList,
                    final String id) {
                walked.add(id);
                if (walkResult.test(id)) {
                    groupList.add("parent-of-" + id);
                    return true;
                }
                return false;
            }

            @Override
            protected boolean isGraphThrottled() {
                return throttled;
            }
        };
    }

    @Test
    public void test_updateMemberOf_stopsTheWalkAfterConsecutiveGraphFailures() {
        // Graph answers /me/memberOf and then fails every getMemberGroups with something that
        // records no backoff -- a 500/502/504, or a transport failure such as DNS, connection
        // refused or the graphConnectTimeout/graphReadTimeout expiring. Without the bound that is
        // one request, one waited-out timeout and one stack trace per direct group, on every
        // login, on the shared TimeoutManager pool.
        final List<String> walked = new ArrayList<>();
        final EntraIdAuthenticator authenticator =
                newAuthenticatorWithScriptedWalk(List.of("g1", "g2", "g3", "g4", "g5", "g6"), walked, id -> false, false);
        final EntraIdUser user = newUserWithoutGraph();
        final int before = permissionChangedCount.get();

        authenticator.updateMemberOf(user);

        assertEquals(3, walked.size(), "the walk has to stop at maxConsecutiveGroupLookupFailures");
        assertEquals(List.of("g1", "g2", "g3"), walked);
        // Still applied, and still announced: a partial parent set is worth more than none, and
        // FAILED is what tells the user their permissions fell short.
        assertTrue(List.of(user.getGroupNames()).contains("direct-group"));
        assertEquals(FessUser.PermissionState.FAILED, user.getPermissionState());
        assertEquals(before + 1, permissionChangedCount.get());
    }

    @Test
    public void test_updateMemberOf_letsASuccessResetTheFailureCounter() {
        // Consecutive, not total: one group id that is permanently broken -- deleted, or one the
        // application has no permission for -- must not stop the rest of the walk.
        final List<String> walked = new ArrayList<>();
        final EntraIdAuthenticator authenticator = newAuthenticatorWithScriptedWalk(List.of("g1", "g2", "g3", "g4", "g5", "g6"), walked,
                id -> "g3".equals(id) || "g6".equals(id), false);
        final EntraIdUser user = newUserWithoutGraph();

        authenticator.updateMemberOf(user);

        assertEquals(6, walked.size(), "a success between failures has to clear the counter");
        assertTrue(List.of(user.getGroupNames()).contains("parent-of-g3"));
        assertTrue(List.of(user.getGroupNames()).contains("parent-of-g6"));
        // Some parents were still missed, so the user is not fully resolved.
        assertEquals(FessUser.PermissionState.FAILED, user.getPermissionState());
    }

    @Test
    public void test_updateMemberOf_doesNotCountAThrottledSkipTowardsTheBound() {
        // A lookup skipped for the tenant-wide backoff never reaches Graph, so it costs nothing
        // and the backoff already bounds it. Counting it would end the walk -- and log the WARN --
        // on every login for as long as the throttle lasts, buying nothing.
        final List<String> walked = new ArrayList<>();
        final EntraIdAuthenticator authenticator =
                newAuthenticatorWithScriptedWalk(List.of("g1", "g2", "g3", "g4", "g5", "g6"), walked, id -> false, true);
        final EntraIdUser user = newUserWithoutGraph();

        authenticator.updateMemberOf(user);

        assertEquals(6, walked.size(), "a throttled skip must not consume the bound");
        assertEquals(FessUser.PermissionState.FAILED, user.getPermissionState());
    }

    @Test
    public void test_updateMemberOf_honoursAConfiguredFailureBound() {
        // The bound is a fess_sso++.xml property, so an operator can widen it for a tenant whose
        // groups genuinely fail one by one, or narrow it to 1 to give up at the first failure.
        final List<String> walked = new ArrayList<>();
        final EntraIdAuthenticator authenticator =
                newAuthenticatorWithScriptedWalk(List.of("g1", "g2", "g3", "g4", "g5", "g6"), walked, id -> false, false);
        authenticator.setMaxConsecutiveGroupLookupFailures(1);
        final EntraIdUser user = newUserWithoutGraph();

        authenticator.updateMemberOf(user);

        assertEquals(1, walked.size());
    }

    private static final String MARKER = "UNIQUEMARKER123";

    /** A line break of any kind, which would start a line of the application log. */
    private static final String LINE_BREAK = "(?s).*[\\r\\n\\u0085\\u2028\\u2029].*";

    private static final String PARSE_FAILURE = "Failed to parse an authentication response: ";

    private MockletHttpServletRequest callbackOfOwnSession(final EntraIdAuthenticator authenticator) {
        // The state is one this server issued, so the callback is parsed and not dismissed as
        // belonging to no login.
        ComponentUtil.register(new SystemHelper(), "systemHelper");
        final MockletHttpServletRequest request = getMockRequest();
        request.setMethod("GET");
        final String state = URLDecoder.decode(authenticator.getAuthUrl(request).replaceFirst("(?s).*[&?]state=([^&]*).*", "$1"),
                StandardCharsets.UTF_8);
        request.setParameter("state", state);
        return request;
    }

    @Test
    public void test_processAuthenticationData_reportsACallbackThatCannotBeParsedAsARejectedRequest() {
        // The id_token is not a JWT. Anyone who can start a login can send that, so it is not logged
        // with a stack trace, and the reason is in the message because SsoAction does not log the cause.
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        final MockletHttpServletRequest request = callbackOfOwnSession(authenticator);
        request.setParameter("id_token", MARKER);
        request.setParameter("code", MARKER + "-code");

        try {
            authenticator.processAuthenticationData(request);
            fail("expected SsoStateException");
        } catch (final SsoStateException e) {
            assertTrue(e.getMessage(), e.getMessage().startsWith(PARSE_FAILURE));
            assertTrue(e.getMessage(), e.getMessage().length() > PARSE_FAILURE.length());
            assertFalse(e.getMessage(), e.getMessage().matches(LINE_BREAK));
            // Neither the id_token nor the authorization code nor the state is in the text
            assertFalse(e.getMessage(), e.getMessage().contains(MARKER));
            assertFalse(e.getMessage(), e.getMessage().contains(request.getParameter("state")));
        }
    }

    @Test
    public void test_parseAuthenticationResponse_neverEchoesTheCodeOrTheTokens() {
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        final String url = "http://localhost:8080/sso/";
        final List<Map<String, List<String>>> callbacks = new ArrayList<>();
        // The parser refuses these. None of the values may reach the message.
        callbacks.add(Map.of("id_token", List.of(MARKER), "code", List.of(MARKER)));
        callbacks.add(Map.of("id_token", List.of(MARKER + "." + MARKER + "." + MARKER), "code", List.of(MARKER)));
        callbacks.add(Map.of("access_token", List.of(MARKER), "state", List.of(MARKER)));
        callbacks.add(Map.of("access_token", List.of(MARKER), "token_type", List.of("Bearer"), "expires_in", List.of(MARKER)));
        callbacks.add(Map.of("code", List.of(MARKER), "id_token", List.of(MARKER + "\r\n" + "A".repeat(5000))));
        for (final Map<String, List<String>> params : callbacks) {
            try {
                authenticator.parseAuthenticationResponse(url, params);
                fail("expected SsoStateException for " + params);
            } catch (final SsoStateException e) {
                assertTrue(e.getMessage(), e.getMessage().startsWith(PARSE_FAILURE));
                assertFalse(e.getMessage(), e.getMessage().contains(MARKER));
                assertFalse(e.getMessage(), e.getMessage().matches(LINE_BREAK));
            }
        }
    }

    @Test
    public void test_parseAuthenticationResponse_keepsAnEchoedValueToOneBoundedLine() {
        // The one message that quotes the caller's text: "Unsupported token_type: <value>".
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        final String hostile = MARKER + "\r\nINJECTED\u2028A\u0085B\u2029C\u0000\u001b[31m" + "T".repeat(5000);
        try {
            authenticator.parseAuthenticationResponse("http://localhost:8080/sso/",
                    Map.of("access_token", List.of("a"), "token_type", List.of(hostile)));
            fail("expected SsoStateException");
        } catch (final SsoStateException e) {
            assertTrue(e.getMessage(), e.getMessage().startsWith(PARSE_FAILURE + "Unsupported token_type: "));
            assertFalse(e.getMessage(), e.getMessage().matches(LINE_BREAK));
            assertFalse(e.getMessage(), e.getMessage().matches("(?s).*[\\p{Cc}\\p{Cf}\\u2028\\u2029].*"));
            assertTrue(e.getMessage(), e.getMessage().length() <= PARSE_FAILURE.length() + EntraIdAuthenticator.MAX_LOGGED_LENGTH + 3);
        }
    }

    @Test
    public void test_parseAuthenticationResponse_neverEchoesTheUrlOfAMalformedCallback() {
        // The message of the URISyntaxException quotes the whole URL, authorization code included
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        for (final String query : List.of("code=" + MARKER + "&x=a b", "code=" + MARKER + "%zz", "code=" + MARKER + "\u2028|")) {
            try {
                authenticator.parseAuthenticationResponse("http://localhost:8080/sso/?" + query, Map.of("code", List.of(MARKER)));
                fail("expected SsoStateException for " + query);
            } catch (final SsoStateException e) {
                assertTrue(e.getMessage(), e.getMessage().startsWith(PARSE_FAILURE));
                assertTrue(e.getMessage(), e.getMessage().length() > PARSE_FAILURE.length());
                assertFalse(e.getMessage(), e.getMessage().contains(MARKER));
                assertFalse(e.getMessage(), e.getMessage().contains("localhost"));
                assertFalse(e.getMessage(), e.getMessage().matches(LINE_BREAK));
            }
        }
    }

    @Test
    public void test_parseAuthenticationResponse_keepsTheStackTraceOfAnythingElse() {
        // Only what the parser reports about its input is a rejected request. A failure of another kind
        // (here a map of parameters that breaks while it is read, which no caller can cause) may be a
        // defect, and keeps its stack trace.
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        final Map<String, List<String>> broken = new HashMap<>() {
            private static final long serialVersionUID = 1L;

            @Override
            public List<String> get(final Object key) {
                throw new IllegalStateException("a defect");
            }
        };
        final SsoLoginException e = org.junit.jupiter.api.Assertions.assertThrows(SsoLoginException.class,
                () -> authenticator.parseAuthenticationResponse("http://localhost:8080/sso/", broken));
        assertFalse(e.toString(), e instanceof SsoStateException);
        assertEquals("Failed to parse an authentication response.", e.getMessage());
        assertNotNull(e.getCause());
    }

    @Test
    public void test_processAuthenticationData_reportsABlankCodeAsARejectedRequest() {
        // The parser throws an IllegalArgumentException, not a ParseException, for a blank code
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        for (final String blank : List.of("", " ", "\t", "\u2028")) {
            final MockletHttpServletRequest request = callbackOfOwnSession(authenticator);
            request.setParameter("code", blank);
            try {
                authenticator.processAuthenticationData(request);
                fail("expected SsoStateException");
            } catch (final SsoStateException e) {
                assertEquals(PARSE_FAILURE + "the code parameter is blank", e.getMessage());
            }
        }
    }

    @Test
    public void test_parseAuthenticationResponse_namesABlankParameterButNeverItsValue() {
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        final SsoStateException scope = org.junit.jupiter.api.Assertions.assertThrows(SsoStateException.class,
                () -> authenticator.parseAuthenticationResponse("http://localhost:8080/sso/", Map.of("access_token", List.of("a"),
                        "token_type", List.of("Bearer"), "scope", List.of(MARKER + " \u2028 " + MARKER))));
        assertEquals(PARSE_FAILURE + "the scope parameter has a blank entry", scope.getMessage());
    }

    @Test
    public void test_parseAuthenticationResponse_leavesWhatTheParserAcceptsAndEveryOtherFailureAlone() {
        // For every pair of values, the answer is the parser's own: what it accepts is returned, what it
        // refuses with a ParseException is a rejected request, and an IllegalArgumentException (which it
        // throws for a blank code, and for a blank entry of the scope of an access token) is a rejected
        // request as well. A callback with an error is read as one whatever the code is.
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        final List<String> names = List.of("code", "error", "access_token", "token_type", "scope", "id_token");
        final List<String> values = List.of("", " ", "\t", "\u2028", "\u00a0", "a \t b", "a  b", "a \u2003", "a \n", "Bearer", "x");
        int illegal = 0;
        for (final String n1 : names) {
            for (final String v1 : values) {
                for (final String n2 : names) {
                    for (final String v2 : values) {
                        final Map<String, List<String>> params = new LinkedHashMap<>();
                        params.put("access_token", List.of("a"));
                        params.put("token_type", List.of("Bearer"));
                        params.put(n1, List.of(v1));
                        params.put(n2, List.of(v2));
                        final String url = "http://localhost:8080/sso/";
                        Throwable expected = null;
                        try {
                            AuthenticationResponseParser.parse(URI.create(url), params);
                        } catch (final Exception e) {
                            expected = e;
                        }
                        try {
                            authenticator.parseAuthenticationResponse(url, params);
                            assertTrue(params.toString(), expected == null);
                        } catch (final SsoStateException e) {
                            assertTrue(params.toString(), expected != null);
                            if (expected instanceof IllegalArgumentException) {
                                illegal++;
                                assertTrue(e.getMessage(),
                                        e.getMessage().matches(PARSE_FAILURE + "the (code|scope) parameter (is|has a) blank.*"));
                            }
                        }
                    }
                }
            }
        }
        assertTrue("the sweep reached the parser's IllegalArgumentException", illegal > 0);
    }

    @Test
    public void test_processAuthenticationData_boundsAndFlattensTheErrorOfACallback() {
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        final MockletHttpServletRequest request = callbackOfOwnSession(authenticator);
        request.setParameter("error", "access_denied");
        request.setParameter("error_description", "denied\r\nINJECTED\u2028A\u0085B\u2029C" + "D".repeat(5000));
        // The parser drops the characters it does not allow in an error description, so what the
        // message adds is the bound.

        try {
            authenticator.processAuthenticationData(request);
            fail("expected SsoStateException");
        } catch (final SsoStateException e) {
            assertTrue(e.getMessage(), e.getMessage().startsWith("Request for auth code failed: access_denied - deniedINJECTEDABCD"));
            assertFalse(e.getMessage(), e.getMessage().matches(LINE_BREAK));
            assertTrue(e.getMessage(), e.getMessage().endsWith("..."));
            assertTrue(e.getMessage(), e.getMessage().length() < 400);
        }
    }

    @Test
    public void test_sanitizeForLog() {
        assertNull(EntraIdAuthenticator.sanitizeForLog(null));
        assertEquals("", EntraIdAuthenticator.sanitizeForLog(""));
        assertEquals("access_denied", EntraIdAuthenticator.sanitizeForLog("access_denied"));
        assertEquals("a b c d e f", EntraIdAuthenticator.sanitizeForLog("a\nb\rc\u0085d\u2028e\u2029f"));
        assertEquals("a b", EntraIdAuthenticator.sanitizeForLog("a\r\n\u2028\u0000b"));
        assertEquals("\u65e5\u672c\u8a9e", EntraIdAuthenticator.sanitizeForLog("\u65e5\u672c\u8a9e"));
        // the C1 controls are control characters (Cc) too
        assertEquals("a b c", EntraIdAuthenticator.sanitizeForLog("a\u009bb\u0080c"));
        // a format character makes the line read differently from what it is: U+202E reverses the text after
        // it, and a tag character is invisible and outside the BMP, so it has to be replaced whole
        assertEquals("taro moc.osotnoc", EntraIdAuthenticator.sanitizeForLog("taro\u202Emoc.osotnoc"));
        assertEquals("taro @contoso.com", EntraIdAuthenticator.sanitizeForLog("taro\uDB40\uDC41@contoso.com"));
        assertEquals("a b c", EntraIdAuthenticator.sanitizeForLog("a\u200Bb\uFEFFc"));
        // letters, combining marks and the no-break space are kept
        assertEquals("jose\u0301 a\u00a0b", EntraIdAuthenticator.sanitizeForLog("jose\u0301 a\u00a0b"));
        final String atLimit = "x".repeat(EntraIdAuthenticator.MAX_LOGGED_LENGTH);
        assertEquals(atLimit, EntraIdAuthenticator.sanitizeForLog(atLimit));
        assertEquals(atLimit + "...", EntraIdAuthenticator.sanitizeForLog(atLimit + "y"));
        assertEquals(atLimit + "...", EntraIdAuthenticator.sanitizeForLog(atLimit + "y".repeat(5000)));
    }

    /**
     * Builds a client application whose token endpoint is the given function, so that no request
     * leaves the process. instanceDiscovery is off for the same reason: it would ask the real
     * authority which hosts it trusts.
     */
    private EntraIdAuthenticator authenticatorWithTokenEndpoint(final com.microsoft.aad.msal4j.IHttpClient endpoint) {
        final ConfidentialClientApplication application = clientApplicationWithTokenEndpoint(endpoint);
        return new EntraIdAuthenticator() {
            @Override
            protected ConfidentialClientApplication getClientApplication() {
                return application;
            }
        };
    }

    private static ConfidentialClientApplication clientApplicationWithTokenEndpoint(final com.microsoft.aad.msal4j.IHttpClient endpoint) {
        try {
            return ConfidentialClientApplication
                    .builder("11111111-1111-1111-1111-111111111111",
                            com.microsoft.aad.msal4j.ClientCredentialFactory.createFromSecret("secret-1"))
                    .authority("https://login.microsoftonline.com/contoso.onmicrosoft.com/")
                    .instanceDiscovery(false)
                    .httpClient(endpoint)
                    .build();
        } catch (final Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static com.microsoft.aad.msal4j.IHttpClient tokenEndpointAnswering(final int status, final String body) {
        return request -> new com.microsoft.aad.msal4j.HttpResponse().statusCode(status).body(body);
    }

    @Test
    public void test_getAccessToken_reportsARefusedAuthorizationCodeAsARejectedRequest() {
        // A code that expired, was redeemed already or never existed: Entra ID answers 400
        // invalid_grant. The description carries line breaks, and SsoAction writes one line.
        final EntraIdAuthenticator authenticator = authenticatorWithTokenEndpoint(tokenEndpointAnswering(400,
                "{\"error\":\"invalid_grant\",\"error_description\":\"AADSTS70008: The provided authorization code has expired.\\r\\n"
                        + "Trace ID: abc\\r\\nCorrelation ID: def\",\"error_codes\":[70008]}"));
        try {
            authenticator.getAccessToken(new AuthorizationCode("junk-code"), "http://localhost:8080/sso/");
            fail("expected SsoStateException");
        } catch (final SsoStateException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("invalid_grant"));
            assertTrue(e.getMessage(), e.getMessage().contains("AADSTS70008"));
            assertTrue(e.getMessage(), e.getMessage().contains("Correlation ID: def"));
            assertFalse(e.getMessage(), e.getMessage().matches(LINE_BREAK));
            assertFalse(e.getMessage(), e.getMessage().contains("junk-code"));
            assertFalse(e.getMessage(), e.getMessage().contains("localhost"));
        }
    }

    @Test
    public void test_getAccessToken_keepsTheDescriptionOfARefusedCodeToOneBoundedLine() {
        // A realistic description is about 300 characters and keeps its trace and correlation id; a
        // description that is hostile or huge does not reach the log as it is.
        final String realistic = "AADSTS70008: The provided authorization code or refresh token has expired due to inactivity. "
                + "Send a new interactive authorization request for this user and resource.\\r\\n"
                + "Trace ID: 00000000-0000-0000-0000-000000000000\\r\\nCorrelation ID: 11111111-1111-1111-1111-111111111111\\r\\n"
                + "Timestamp: 2026-10-11 08:40:01Z";
        final EntraIdAuthenticator authenticator = authenticatorWithTokenEndpoint(
                tokenEndpointAnswering(400, "{\"error\":\"invalid_grant\",\"error_description\":\"" + realistic + "\"}"));
        try {
            authenticator.getAccessToken(new AuthorizationCode("junk-code"), "http://localhost:8080/sso/");
            fail("expected SsoStateException");
        } catch (final SsoStateException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("Correlation ID: 11111111-1111-1111-1111-111111111111"));
            assertTrue(e.getMessage(), e.getMessage().contains("Timestamp: 2026-10-11 08:40:01Z"));
            assertFalse(e.getMessage(), e.getMessage().matches(LINE_BREAK));
        }

        final EntraIdAuthenticator hostile = authenticatorWithTokenEndpoint(tokenEndpointAnswering(400,
                "{\"error\":\"invalid_grant\",\"error_description\":\"x\\r\\nINJECTED\\u2028A\\u0085B\\u2029C" + "D".repeat(5000) + "\"}"));
        try {
            hostile.getAccessToken(new AuthorizationCode("junk-code"), "http://localhost:8080/sso/");
            fail("expected SsoStateException");
        } catch (final SsoStateException e) {
            assertFalse(e.getMessage(), e.getMessage().matches(LINE_BREAK));
            assertTrue(e.getMessage(), e.getMessage().length() < "Failed to get a token: invalid_grant - ".length() + 400);
        }
    }

    @Test
    public void test_getAccessToken_keepsTheStackTraceOfEveryOAuthErrorButInvalidGrant() {
        // invalid_grant is the only answer decided by the code the caller sent. The other OAuth errors,
        // the 400-class ones included, and a 400 that is not JSON, are decided by this server's
        // configuration or by the token endpoint, and keep their stack trace.
        final List<com.microsoft.aad.msal4j.IHttpClient> endpoints = new ArrayList<>();
        for (final String error : List.of("invalid_request", "invalid_scope", "unauthorized_client", "invalid_client",
                "unsupported_grant_type", "invalid_grant_extra", "INVALID_GRANT", "interaction_required")) {
            endpoints.add(tokenEndpointAnswering(400, "{\"error\":\"" + error + "\",\"error_description\":\"AADSTS900144: boom\"}"));
        }
        endpoints.add(tokenEndpointAnswering(400, "<html>Bad Request</html>"));
        endpoints.add(tokenEndpointAnswering(400, ""));
        for (final com.microsoft.aad.msal4j.IHttpClient endpoint : endpoints) {
            final EntraIdAuthenticator authenticator = authenticatorWithTokenEndpoint(endpoint);
            final SsoLoginException e = org.junit.jupiter.api.Assertions.assertThrows(SsoLoginException.class,
                    () -> authenticator.getAccessToken(new AuthorizationCode("junk-code"), "http://localhost:8080/sso/"));
            assertFalse(e.toString(), e instanceof SsoStateException);
        }
    }

    @Test
    public void test_findRejectedGrant_matchesOnlyTheExactErrorCode() {
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator();
        final com.microsoft.aad.msal4j.MsalServiceException grant = new com.microsoft.aad.msal4j.MsalServiceException("m", "invalid_grant");
        assertSame(grant, authenticator.findRejectedGrant(grant));
        assertSame(grant, authenticator.findRejectedGrant(new java.util.concurrent.ExecutionException(new RuntimeException(grant))));
        assertNull(authenticator.findRejectedGrant(new com.microsoft.aad.msal4j.MsalServiceException("m", "invalid_client")));
        assertNull(authenticator.findRejectedGrant(new com.microsoft.aad.msal4j.MsalServiceException("invalid_grant", "invalid_request")));
        assertNull(authenticator.findRejectedGrant(new RuntimeException("invalid_grant")));
        assertNull(authenticator.findRejectedGrant(null));
    }

    @Test
    public void test_getAccessToken_keepsTheStackTraceOfAFaultOfThisServer() {
        // These are not decided by the code the caller sent: this server's own credentials are
        // refused, the token endpoint fails, it answers with something that is not JSON, or it
        // cannot be reached. They stay SsoLoginException, which SsoAction logs with the stack trace.
        final List<com.microsoft.aad.msal4j.IHttpClient> endpoints = List.of(
                tokenEndpointAnswering(401,
                        "{\"error\":\"invalid_client\",\"error_description\":\"AADSTS7000215: Invalid client secret.\"}"),
                tokenEndpointAnswering(500, "{\"error\":\"server_error\",\"error_description\":\"boom\"}"),
                tokenEndpointAnswering(200, "<html>"), request -> {
                    throw new IOException("connection refused");
                });
        for (final com.microsoft.aad.msal4j.IHttpClient endpoint : endpoints) {
            final EntraIdAuthenticator authenticator = authenticatorWithTokenEndpoint(endpoint);
            final SsoLoginException e = org.junit.jupiter.api.Assertions.assertThrows(SsoLoginException.class,
                    () -> authenticator.getAccessToken(new AuthorizationCode("junk-code"), "http://localhost:8080/sso/"));
            assertFalse(e.toString(), e instanceof SsoStateException);
        }
    }

    /**
     * A successful answer of the token endpoint whose ID token carries the given audience claim, as raw JSON.
     */
    private static String tokenResponseWithAudience(final String audienceJson) {
        final java.util.Base64.Encoder encoder = java.util.Base64.getUrlEncoder().withoutPadding();
        final String payload = "{\"aud\":" + audienceJson + ",\"iss\":\"https://login.microsoftonline.com/"
                + "9d1e2c3b-4a5f-4b6c-8d7e-0f1a2b3c4d5e/v2.0\",\"tid\":\"9d1e2c3b-4a5f-4b6c-8d7e-0f1a2b3c4d5e\","
                + "\"oid\":\"3f7a1c9e-0b52-4d18-9a6c-2e5b8d41f0aa\",\"preferred_username\":\"taro@contoso.onmicrosoft.com\","
                + "\"exp\":4102444800}";
        final String idToken = encoder.encodeToString("{\"alg\":\"none\"}".getBytes(StandardCharsets.UTF_8)) + "."
                + encoder.encodeToString(payload.getBytes(StandardCharsets.UTF_8)) + ".";
        final String clientInfo = encoder
                .encodeToString("{\"uid\":\"3f7a1c9e-0b52-4d18-9a6c-2e5b8d41f0aa\",\"utid\":\"9d1e2c3b-4a5f-4b6c-8d7e-0f1a2b3c4d5e\"}"
                        .getBytes(StandardCharsets.UTF_8));
        return "{\"token_type\":\"Bearer\",\"access_token\":\"ACCESS-TOKEN-VALUE\",\"expires_in\":3600,\"id_token\":\"" + idToken
                + "\",\"client_info\":\"" + clientInfo + "\",\"scope\":\"https://graph.microsoft.com/.default\"}";
    }

    @Test
    public void test_getAccessToken_namesAnUnparsableIdTokenInOneLine() {
        // MSAL4J 1.26.0 reads aud as a string and fails on an array with MsalJsonParsingException. The login is
        // refused; SsoAction logs an SsoStateException as one line, so the cause has to be in the message, and the
        // stack trace is left to DEBUG.
        final EntraIdAuthenticator authenticator = authenticatorWithTokenEndpoint(
                tokenEndpointAnswering(200, tokenResponseWithAudience("[\"11111111-1111-1111-1111-111111111111\",\"other-client\"]")));
        final LogCapturingAppender logs = LogCapturingAppender.attach(EntraIdAuthenticator.class.getName(), Level.DEBUG);
        try {
            final SsoStateException e = org.junit.jupiter.api.Assertions.assertThrows(SsoStateException.class,
                    () -> authenticator.getAccessToken(new AuthorizationCode("junk-code"), "http://localhost:8080/sso/"));
            assertEquals("Failed to get a token: MSAL4J could not parse the ID token (MsalJsonParsingException).", e.getMessage());
            assertFalse(e.getMessage(), e.getMessage().matches(LINE_BREAK));
            assertFalse(e.getMessage(), e.getMessage().contains("taro"));
            assertFalse(e.getMessage(), e.getMessage().contains("ACCESS-TOKEN-VALUE"));
            assertFalse(e.getMessage(), e.getMessage().contains("junk-code"));
            assertTrue(EntraIdAuthenticator.findUnparsableIdToken(e) != null);

            assertTrue(logs.warnings().isEmpty(), logs.warnings().toString());
            assertTrue(logs.errors().isEmpty(), logs.errors().toString());
            final List<org.apache.logging.log4j.core.LogEvent> debug = logs.eventsAt(Level.DEBUG)
                    .stream()
                    .filter(event -> event.getMessage().getFormattedMessage().startsWith("MSAL4J could not parse"))
                    .toList();
            assertEquals(1, debug.size());
            assertNotNull(debug.get(0).getThrown());
        } finally {
            logs.detach();
        }
    }

    @Test
    public void test_getAccessToken_readsAnIdTokenWithOneAudience() {
        // The same answer with aud as a string is read, so the test above fails on the array alone.
        final EntraIdAuthenticator authenticator = authenticatorWithTokenEndpoint(
                tokenEndpointAnswering(200, tokenResponseWithAudience("\"11111111-1111-1111-1111-111111111111\"")));
        final IAuthenticationResult result = authenticator.getAccessToken(new AuthorizationCode("junk-code"), "http://localhost:8080/sso/");
        assertEquals("ACCESS-TOKEN-VALUE", result.accessToken());
    }

    @Test
    public void test_findUnparsableIdToken_matchesNothingElse() {
        assertNull(EntraIdAuthenticator.findUnparsableIdToken(new com.microsoft.aad.msal4j.MsalServiceException("m", "invalid_json")));
        assertNull(EntraIdAuthenticator.findUnparsableIdToken(new RuntimeException("MsalJsonParsingException")));
        assertNull(EntraIdAuthenticator.findUnparsableIdToken(null));
    }

    /**
     * A token endpoint that answers the login's authorization code grant with tokens MSAL4J caches
     * for a new account, and hands every refresh token grant -- the silent renewal -- to
     * {@code renewal}. The access token is good for a minute: inside MSAL4J's five-minute expiry
     * buffer, so the silent acquisition really spends the refresh token (cache refresh reason
     * EXPIRED, which lets a failure out rather than returning the cached token), and inside
     * {@code REFRESH_MARGIN}, so {@code EntraIdUser} really attempts it.
     *
     * <p>Each call makes a new account, so that no test finds the tokens of another one in a
     * cache.
     */
    private static com.microsoft.aad.msal4j.IHttpClient loginThenRenewal(final AtomicInteger renewals,
            final com.microsoft.aad.msal4j.IHttpClient renewal) {
        final String uid = java.util.UUID.randomUUID().toString();
        final String tid = "22222222-2222-2222-2222-222222222222";
        final String idToken = new com.nimbusds.jwt.PlainJWT(
                new com.nimbusds.jwt.JWTClaimsSet.Builder().issuer("https://login.microsoftonline.com/" + tid + "/v2.0")
                        .audience("11111111-1111-1111-1111-111111111111")
                        .subject(uid)
                        .claim("oid", uid)
                        .claim("tid", tid)
                        .claim("preferred_username", "taro@contoso.onmicrosoft.com")
                        .build()).serialize();
        final String clientInfo = java.util.Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(("{\"uid\":\"" + uid + "\",\"utid\":\"" + tid + "\"}").getBytes(StandardCharsets.UTF_8));
        final String tokens = "{\"token_type\":\"Bearer\",\"scope\":\"https://graph.microsoft.com/.default\",\"expires_in\":60,"
                + "\"ext_expires_in\":60,\"access_token\":\"login-access-token\",\"refresh_token\":\"login-refresh-token\","
                + "\"id_token\":\"" + idToken + "\",\"client_info\":\"" + clientInfo + "\"}";
        return request -> {
            if (request.body() != null && request.body().contains("grant_type=refresh_token")) {
                renewals.incrementAndGet();
                return renewal.send(request);
            }
            return new com.microsoft.aad.msal4j.HttpResponse().statusCode(200).body(tokens);
        };
    }

    /**
     * An authenticator on the given token endpoint, registered as the component EntraIdUser asks
     * for, that keeps the users it makes off Microsoft Graph.
     */
    private EntraIdAuthenticator registerRenewingAuthenticator(final com.microsoft.aad.msal4j.IHttpClient endpoint) {
        final ConfidentialClientApplication application = clientApplicationWithTokenEndpoint(endpoint);
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator() {
            @Override
            protected ConfidentialClientApplication getClientApplication() {
                return application;
            }

            @Override
            public void scheduleUpdateMemberOf(final EntraIdUser user) {
                // the memberships are not under test
            }
        };
        ComponentUtil.register(authenticator, EntraIdAuthenticator.class.getCanonicalName());
        ComponentUtil.register(new SystemHelper(), "systemHelper");
        return authenticator;
    }

    /** Logs in through the stubbed token endpoint, so MSAL4J's cache holds the account and its refresh token. */
    private static EntraIdUser logIn(final EntraIdAuthenticator authenticator) {
        return new EntraIdUser(authenticator.getAccessToken(new AuthorizationCode("login-code"), "http://localhost:8080/sso/"));
    }

    @Test
    public void test_refreshTokenSilently_throwsTheRefusalOfEntraId() {
        // Pins what MSAL4J 1.26 makes of the answers that mean the account has to sign in again:
        // invalid_grant (a revoked refresh token, a disabled account, a reset password, a blocked
        // sign-in) becomes MsalInteractionRequiredException, and interaction_required a plain
        // MsalServiceException carrying that error code.
        final AtomicInteger renewals = new AtomicInteger();
        final EntraIdAuthenticator refused = registerRenewingAuthenticator(loginThenRenewal(renewals, tokenEndpointAnswering(400,
                "{\"error\":\"invalid_grant\",\"error_description\":\"AADSTS50057: The user account is disabled.\",\"error_codes\":[50057]}")));
        final EntraIdUser user = logIn(refused);
        final com.microsoft.aad.msal4j.MsalInteractionRequiredException e = org.junit.jupiter.api.Assertions
                .assertThrows(com.microsoft.aad.msal4j.MsalInteractionRequiredException.class, () -> refused.refreshTokenSilently(user));
        assertEquals("invalid_grant", e.errorCode());
        assertEquals(1, renewals.get());

        final EntraIdAuthenticator interaction = registerRenewingAuthenticator(loginThenRenewal(renewals, tokenEndpointAnswering(400,
                "{\"error\":\"interaction_required\",\"error_description\":\"AADSTS50076: MFA is required.\",\"error_codes\":[50076]}")));
        final EntraIdUser other = logIn(interaction);
        final com.microsoft.aad.msal4j.MsalServiceException s = org.junit.jupiter.api.Assertions
                .assertThrows(com.microsoft.aad.msal4j.MsalServiceException.class, () -> interaction.refreshTokenSilently(other));
        assertEquals("interaction_required", s.errorCode());
    }

    @Test
    public void test_isExpired_endsTheSessionOnceEntraIdRefusesTheRenewal() {
        final AtomicInteger renewals = new AtomicInteger();
        final EntraIdAuthenticator authenticator = registerRenewingAuthenticator(loginThenRenewal(renewals, tokenEndpointAnswering(400,
                "{\"error\":\"invalid_grant\",\"error_description\":\"AADSTS50173: The provided grant has expired due to it being revoked."
                        + "\\r\\nTrace ID: abc\",\"error_codes\":[50173]}")));
        final EntraIdUser user = logIn(authenticator);

        assertTrue(user.isExpired());
        assertEquals(1, renewals.get());
        // The answer stays: the account has to sign in again, there is nothing left to retry.
        assertTrue(user.isExpired());
        assertEquals(1, renewals.get(), "a refused renewal must not be asked again");
    }

    @Test
    public void test_isExpired_keepsTheSessionOnACacheMiss() throws Exception {
        // A session restored on a node that did not handle the login: this node's MSAL4J cache
        // holds no tokens for the account, so the token endpoint is never asked and Entra ID's
        // answer never heard. That says nothing about the account, so the session goes on.
        final AtomicInteger requests = new AtomicInteger();
        final com.microsoft.aad.msal4j.IHttpClient endpoint = request -> {
            requests.incrementAndGet();
            throw new IOException("the token endpoint must not be reached");
        };
        final EntraIdAuthenticator authenticator = registerRenewingAuthenticator(endpoint);
        final long now = ComponentUtil.getSystemHelper().getCurrentTimeAsLong();
        final EntraIdUser user = new EntraIdCredential(
                new TestAuthenticationResult(new TestAccount(java.util.UUID.randomUUID().toString()), new Date(now + 30 * 1000L)))
                        .getUser();

        // What MSAL4J 1.26 throws for it, pinned.
        final java.util.concurrent.ExecutionException miss = org.junit.jupiter.api.Assertions
                .assertThrows(java.util.concurrent.ExecutionException.class, () -> authenticator.getClientApplication()
                        .acquireTokenSilently(com.microsoft.aad.msal4j.SilentParameters
                                .builder(Collections.singleton("https://graph.microsoft.com/.default"),
                                        user.getAuthenticationResult().account())
                                .build())
                        .get());
        assertTrue(miss.getCause() instanceof com.microsoft.aad.msal4j.MsalClientException, miss.toString());
        assertEquals("cache_miss", ((com.microsoft.aad.msal4j.MsalClientException) miss.getCause()).errorCode());

        assertNull(authenticator.refreshTokenSilently(user));
        assertFalse(user.isExpired());
        // isExpired() did attempt the renewal: a miss is held off like any other failure.
        assertTrue(user.renewalThrottledUntil > 0L);
        assertEquals(0, requests.get());
    }

    @Test
    public void test_isExpired_keepsTheSessionOnATransientFailure() {
        // A token endpoint that fails, is unavailable, cannot be reached or does not answer in time
        // says nothing about the account.
        final List<com.microsoft.aad.msal4j.IHttpClient> renewals = List.of(
                tokenEndpointAnswering(503, "{\"error\":\"temporarily_unavailable\",\"error_description\":\"AADSTS90033: unavailable\"}"),
                tokenEndpointAnswering(500, ""), tokenEndpointAnswering(200, "<html>"), request -> {
                    throw new IOException("connection refused");
                }, request -> {
                    Thread.sleep(2000L);
                    throw new IOException("too late");
                });
        for (final com.microsoft.aad.msal4j.IHttpClient renewal : renewals) {
            final AtomicInteger attempts = new AtomicInteger();
            final EntraIdAuthenticator authenticator = registerRenewingAuthenticator(loginThenRenewal(attempts, renewal));
            final EntraIdUser user = logIn(authenticator);
            authenticator.acquisitionTimeout = 500L;

            assertFalse(user.isExpired());
            assertEquals(1, attempts.get());
            // ... and the throttle holds the next attempt off, as for any other failure.
            assertFalse(user.isExpired());
            assertEquals(1, attempts.get());
        }
    }

    @Test
    public void test_findRefusedRenewal_matchesOnlyAnAnswerThatTheAccountMustSignInAgain() {
        final com.microsoft.aad.msal4j.MsalServiceException grant = new com.microsoft.aad.msal4j.MsalServiceException("m", "invalid_grant");
        assertSame(grant, EntraIdAuthenticator.findRefusedRenewal(grant));
        assertSame(grant, EntraIdAuthenticator.findRefusedRenewal(new java.util.concurrent.ExecutionException(grant)));
        final com.microsoft.aad.msal4j.MsalServiceException interaction =
                new com.microsoft.aad.msal4j.MsalServiceException("m", "interaction_required");
        assertSame(interaction, EntraIdAuthenticator.findRefusedRenewal(new java.util.concurrent.ExecutionException(interaction)));

        assertNull(EntraIdAuthenticator.findRefusedRenewal(new com.microsoft.aad.msal4j.MsalClientException("m", "cache_miss")));
        assertNull(EntraIdAuthenticator.findRefusedRenewal(new com.microsoft.aad.msal4j.MsalThrottlingException(1000L)));
        assertNull(EntraIdAuthenticator.findRefusedRenewal(new com.microsoft.aad.msal4j.MsalServiceException("m", "unknown")));
        assertNull(EntraIdAuthenticator.findRefusedRenewal(new com.microsoft.aad.msal4j.MsalServiceException("m", "invalid_client")));
        assertNull(EntraIdAuthenticator
                .findRefusedRenewal(new com.microsoft.aad.msal4j.MsalServiceException("invalid_grant", "server_error")));
        assertNull(EntraIdAuthenticator.findRefusedRenewal(new java.util.concurrent.TimeoutException()));
        assertNull(EntraIdAuthenticator.findRefusedRenewal(new RuntimeException("invalid_grant")));
        assertNull(EntraIdAuthenticator.findRefusedRenewal(null));
    }

    // ===================================================================================
    //                                                Control and format characters in the user name
    //                                                ==============================================

    /**
     * Drives a callback of the caller's own session to the end, with Entra ID answering for an account of the given
     * user name.
     *
     * @param username the user name of the account
     * @param removed collects the accounts that are dropped from the token cache
     * @return the credential, or null if the login was refused
     */
    private LoginCredential loginAs(final String username, final List<IAccount> removed) {
        ComponentUtil.register(new SystemHelper(), "systemHelper");
        final IAccount account = new TestAccount("home-account-id", username);
        final AtomicReference<String> nonce = new AtomicReference<>();
        final EntraIdAuthenticator authenticator = new EntraIdAuthenticator() {
            @Override
            protected IAuthenticationResult getAccessToken(final AuthorizationCode authorizationCode, final String currentUri) {
                return new TestAuthenticationResult(account, loginIdToken(nonce.get()));
            }

            @Override
            protected void removeAccount(final IAccount account) {
                removed.add(account);
            }
        };
        try {
            setEntraIdConfig(LOGIN_CLIENT_ID, "secret-1", LOGIN_TENANT_ID);
            final MockletHttpServletRequest request = getMockRequest();
            request.setMethod("GET");
            final String url = authenticator.getAuthUrl(request);
            nonce.set(URLDecoder.decode(url.replaceFirst("(?s).*&nonce=([^&]*).*", "$1"), StandardCharsets.UTF_8));
            request.setParameter("state", URLDecoder.decode(url.replaceFirst("(?s).*[&?]state=([^&]*).*", "$1"), StandardCharsets.UTF_8));
            request.setParameter("code", "authorization-code");
            return authenticator.processAuthenticationData(request);
        } finally {
            setEntraIdConfig("", "", "");
        }
    }

    private static final String LOGIN_CLIENT_ID = "11111111-1111-1111-1111-111111111111";

    private static final String LOGIN_TENANT_ID = "72f988bf-86f1-41af-91ab-2d7cd011db47";

    /**
     * Builds an unsigned ID token that Entra ID would issue to {@link #LOGIN_CLIENT_ID} for a user of
     * {@link #LOGIN_TENANT_ID}: the given nonce, and an audience, issuer, tenant and expiry that a check of the ID
     * token accepts.
     */
    private String loginIdToken(final String nonce) {
        final long now = System.currentTimeMillis() / 1000L;
        final java.util.Base64.Encoder encoder = java.util.Base64.getUrlEncoder().withoutPadding();
        final String claims = "{\"nonce\":\"" + nonce + "\",\"aud\":\"" + LOGIN_CLIENT_ID + "\",\"tid\":\"" + LOGIN_TENANT_ID
                + "\",\"iss\":\"https://login.microsoftonline.com/" + LOGIN_TENANT_ID + "/v2.0\",\"iat\":" + now + ",\"nbf\":" + now
                + ",\"exp\":" + (now + 3600) + "}";
        return encoder.encodeToString("{\"alg\":\"none\"}".getBytes(StandardCharsets.UTF_8)) + "."
                + encoder.encodeToString(claims.getBytes(StandardCharsets.UTF_8)) + ".";
    }

    /** Logs in with the given user name and checks that the login is refused for the character of the kind named by code. */
    private void assertUserNameRefused(final String username, final String kind, final String code) {
        final List<IAccount> removed = new ArrayList<>();
        final LogCapturingAppender logs = LogCapturingAppender.attach(EntraIdAuthenticator.class);
        try {
            assertNull(loginAs(username, removed));

            final List<String> warnings = logs.warnings();
            assertEquals(1, warnings.size(), String.valueOf(warnings));
            final String warning = warnings.get(0);
            assertTrue(warning.startsWith("The Entra ID user name contains the " + kind + " character " + code + " at position "), warning);
            // the reason is named, the value is not repeated, and nothing in the line can break it or hide in it
            assertFalse(warning.contains("contoso"), warning);
            assertFalse(warning.contains("taro"), warning);
            assertFalse(warning.matches("(?s).*[\\p{Cc}\\p{Cf}\\u2028\\u2029].*"), warning);
            // the tokens of an account that is not let in do not stay in the shared cache
            assertEquals(1, removed.size());
            assertEquals(username, removed.get(0).username());
        } finally {
            logs.detach();
        }
    }

    /** Logs in with the given user name and checks that it becomes the user name exactly, without a warning. */
    private void assertUserNameKept(final String username) {
        final List<IAccount> removed = new ArrayList<>();
        final LogCapturingAppender logs = LogCapturingAppender.attach(EntraIdAuthenticator.class);
        try {
            final LoginCredential credential = loginAs(username, removed);

            assertTrue(credential instanceof EntraIdCredential, String.valueOf(credential));
            assertEquals(username, ((EntraIdCredential) credential).getUserId());
            assertTrue(logs.warnings().isEmpty(), String.valueOf(logs.warnings()));
            assertTrue(removed.isEmpty());
        } finally {
            logs.detach();
        }
    }

    @Test
    public void test_processAuthenticationData_refusesAUserNameWithANewLine() {
        assertUserNameRefused("ta\nro@contoso.onmicrosoft.com", "control", "U+000A");
    }

    @Test
    public void test_processAuthenticationData_refusesAUserNameWithATrailingNewLine() {
        assertUserNameRefused("taro@contoso.onmicrosoft.com\n", "control", "U+000A");
    }

    @Test
    public void test_processAuthenticationData_refusesAUserNameWithATab() {
        assertUserNameRefused("ta\tro@contoso.onmicrosoft.com", "control", "U+0009");
    }

    @Test
    public void test_processAuthenticationData_refusesAUserNameWithACarriageReturn() {
        assertUserNameRefused("ta\rro@contoso.onmicrosoft.com", "control", "U+000D");
    }

    @Test
    public void test_processAuthenticationData_refusesAUserNameWithNul() {
        assertUserNameRefused("ta\u0000ro@contoso.onmicrosoft.com", "control", "U+0000");
    }

    @Test
    public void test_processAuthenticationData_refusesAUserNameWithANextLineCharacter() {
        assertUserNameRefused("ta\u0085ro@contoso.onmicrosoft.com", "control", "U+0085");
    }

    @Test
    public void test_processAuthenticationData_refusesAUserNameWithALineSeparator() {
        assertUserNameRefused("ta\u2028ro@contoso.onmicrosoft.com", "control", "U+2028");
    }

    @Test
    public void test_processAuthenticationData_refusesAUserNameWithAParagraphSeparator() {
        assertUserNameRefused("ta\u2029ro@contoso.onmicrosoft.com", "control", "U+2029");
    }

    @Test
    public void test_processAuthenticationData_refusesAUserNameWithARightToLeftOverride() {
        assertUserNameRefused("taro\u202emoc.osotnoc@contoso.onmicrosoft.com", "format", "U+202E");
    }

    @Test
    public void test_processAuthenticationData_refusesAUserNameWithAZeroWidthSpace() {
        // the local part added as a permission for a member would carry it as well
        assertUserNameRefused("ta\u200bro@contoso.onmicrosoft.com", "format", "U+200B");
    }

    @Test
    public void test_processAuthenticationData_refusesAUserNameWithAByteOrderMark() {
        assertUserNameRefused("\ufefftaro@contoso.onmicrosoft.com", "format", "U+FEFF");
    }

    @Test
    public void test_processAuthenticationData_refusesAUserNameWithATagCharacter() {
        // U+E0041 is outside the BMP, so it arrives as a surrogate pair and is still judged as one character
        assertUserNameRefused("taro\udb40\udc41@contoso.onmicrosoft.com", "format", "U+E0041");
    }

    @Test
    public void test_processAuthenticationData_keepsAUserNameWithSpacesAndPunctuationExactly() {
        assertUserNameKept("first last@contoso.onmicrosoft.com");
        assertUserNameKept("o'brien+tag@contoso.onmicrosoft.com");
    }

    @Test
    public void test_processAuthenticationData_keepsAGuestUserNameExactly() {
        assertUserNameKept("taro_example.com#EXT#@contoso.onmicrosoft.com");
    }

    @Test
    public void test_processAuthenticationData_keepsAUserNameWithLettersOfOtherScriptsExactly() {
        assertUserNameKept("Zo\u00eb \u5c71\u7530@contoso.onmicrosoft.com");
        assertUserNameKept("\u30e6\u30fc\u30b6\u30fc@contoso.onmicrosoft.com");
        assertUserNameKept("jos\u00e9@contoso.onmicrosoft.com");
        // e followed by U+0301 COMBINING ACUTE ACCENT is a mark (Mn), not a format character
        assertUserNameKept("jose\u0301@contoso.onmicrosoft.com");
    }

    @Test
    public void test_processAuthenticationData_keepsAUserNameWithANoBreakSpaceAndASupplementaryCharacterExactly() {
        assertUserNameKept("a\u00a0b\ud83d\ude00@contoso.onmicrosoft.com");
    }

    @Test
    public void test_describeControlCharacter_findsEveryControlAndSeparatorCharacter() {
        for (final String bad : new String[] { "\u0000", "\u0001", "\t", "\n", "\r", "\u001f", "\u007f", "\u0085", "\u009f", "\u2028",
                "\u2029" }) {
            final String described = EntraIdAuthenticator.describeControlCharacter("ab" + bad + "cd");
            assertEquals(String.format("the control character U+%04X at position 2 of 5", (int) bad.charAt(0)), described);
        }
        assertEquals("the control character U+000A at position 0 of 1", EntraIdAuthenticator.describeControlCharacter("\n"));
        // after a supplementary character the position is that of the char in the string
        assertEquals("the control character U+0009 at position 2 of 3", EntraIdAuthenticator.describeControlCharacter("\ud83d\ude00\t"));
    }

    @Test
    public void test_describeControlCharacter_findsEveryFormatCharacter() {
        // bidirectional embeddings, overrides and isolates, zero-width characters, word joiner, BOM, soft hyphen
        for (final String bad : new String[] { "\u00ad", "\u200b", "\u200e", "\u202a", "\u202e", "\u2060", "\u2066", "\u2069", "\ufeff" }) {
            final String described = EntraIdAuthenticator.describeControlCharacter("ab" + bad + "cd");
            assertEquals(String.format("the format character U+%04X at position 2 of 5", (int) bad.charAt(0)), described);
        }
        // the tag characters are outside the BMP: they are judged by code point, not as two surrogate halves
        assertEquals("the format character U+E0041 at position 2 of 6", EntraIdAuthenticator.describeControlCharacter("ab\udb40\udc41cd"));
        assertEquals("the format character U+E0001 at position 0 of 2", EntraIdAuthenticator.describeControlCharacter("\udb40\udc01"));
    }

    @Test
    public void test_describeControlCharacter_acceptsTheZeroWidthNonJoinerAndJoiner() {
        // they are format characters (Cf), but part of the spelling of words: Persian "mi-khaham" with U+200C, a
        // Devanagari conjunct shown half-formed with U+200D, and an emoji ZWJ sequence
        for (final String name : new String[] { "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645", "\u0915\u094d\u200d\u0937",
                "\ud83d\udc68\u200d\ud83d\udcbb", "a\u200cb\u200dc" }) {
            assertNull(EntraIdAuthenticator.describeControlCharacter(name), name);
        }
        // the other zero-width characters are still refused
        assertEquals("the format character U+200B at position 1 of 3", EntraIdAuthenticator.describeControlCharacter("a\u200bb"));
        assertEquals("the format character U+2060 at position 1 of 3", EntraIdAuthenticator.describeControlCharacter("a\u2060b"));
    }

    @Test
    public void test_processAuthenticationData_keepsAUserNameWithAZeroWidthNonJoinerOrJoinerExactly() {
        // U+200C and U+200D are part of the spelling of words in scripts such as Persian and the Indic ones
        assertUserNameKept("\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645@contoso.onmicrosoft.com");
        assertUserNameKept("\u0915\u094d\u200d\u0937@contoso.onmicrosoft.com");
    }

    @Test
    public void test_describeControlCharacter_leavesOrdinaryNamesAlone() {
        assertNull(EntraIdAuthenticator.describeControlCharacter(null));
        assertNull(EntraIdAuthenticator.describeControlCharacter(""));
        for (final String name : new String[] { "taro@contoso.onmicrosoft.com", "first last", "o'brien+tag@example.com",
                "Zo\u00eb \u5c71\u7530", "a\u00a0b", "emoji\ud83d\ude00", "\u30e6\u30fc\u30b6\u30fc@example.jp", "jos\u00e9@example.com",
                "jose\u0301@example.com", "taro_example.com#EXT#@contoso.onmicrosoft.com" }) {
            assertNull(EntraIdAuthenticator.describeControlCharacter(name), name);
        }
    }

    /** An account whose user name is the given one, as MSAL4J builds it from the ID token of a renewal. */
    private static IAccount accountNamed(final String username) {
        return new IAccount() {
            private static final long serialVersionUID = 1L;

            @Override
            public String homeAccountId() {
                return "home-account-id";
            }

            @Override
            public String environment() {
                return "login.microsoftonline.com";
            }

            @Override
            public String username() {
                return username;
            }

            @Override
            public Map<String, ITenantProfile> getTenantProfiles() {
                return Collections.emptyMap();
            }
        };
    }

    /**
     * Renews the tokens of a user logged in as {@code loginName} whose access token expires within the renewal margin;
     * the renewal answers an account of the given user name. Returns the user after its refresh().
     */
    private EntraIdUser renewToUserName(final String loginName, final String username, final AtomicInteger acquisitions) {
        ComponentUtil.register(new SystemHelper(), "systemHelper");
        ComponentUtil.register(new EntraIdAuthenticator() {
            @Override
            public void scheduleUpdateMemberOf(final EntraIdUser user) {
                // keep Microsoft Graph out
            }

            @Override
            public IAuthenticationResult refreshTokenSilently(final EntraIdUser user) {
                acquisitions.incrementAndGet();
                return new TestAuthenticationResult(accountNamed(username), new Date(Long.MAX_VALUE), "renewed-access-token");
            }
        }, EntraIdAuthenticator.class.getCanonicalName());
        final EntraIdUser user = new EntraIdCredential(
                new TestAuthenticationResult(accountNamed(loginName), new Date(System.currentTimeMillis() + 60_000L), "login-access-token"))
                        .getUser();
        user.refresh();
        return user;
    }

    @Test
    public void test_refresh_endsTheSessionWhenTheRenewedUserNameHasAControlOrFormatCharacter() {
        for (final String username : new String[] { "taro\n@contoso.onmicrosoft.com", "taro\u202e@contoso.onmicrosoft.com",
                "taro\u200b@contoso.onmicrosoft.com", "taro@contoso.onmicrosoft.com\u2028" }) {
            final AtomicInteger acquisitions = new AtomicInteger();
            final LogCapturingAppender logs = LogCapturingAppender.attach(EntraIdCredential.class);
            try {
                final EntraIdUser user = renewToUserName("taro@contoso.onmicrosoft.com", username, acquisitions);

                assertTrue(user.isExpired());
                assertEquals(1, acquisitions.get(), "isExpired() must not renew again once the session has ended");
                assertEquals("taro@contoso.onmicrosoft.com", user.getName());
                assertEquals("login-access-token", user.getAuthenticationResult().accessToken());
                assertEquals(1, logs.warnings().size(), logs.warnings().toString());
                final String warning = logs.warnings().get(0);
                assertTrue(warning, warning.contains("The login session is ended."));
                assertFalse(warning, warning.contains(username));
                assertFalse(warning, warning.contains("renewed-access-token"));
                assertFalse(warning, warning.matches(LINE_BREAK));
            } finally {
                logs.detach();
            }
        }
    }

    @Test
    public void test_refresh_keepsTheSessionWhenTheRenewedUserNameIsUsable() {
        // a user name, and one with a zero-width non-joiner, which the login accepts as well, renewed unchanged
        for (final String username : new String[] { "taro@contoso.onmicrosoft.com",
                "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645@contoso.onmicrosoft.com" }) {
            final AtomicInteger acquisitions = new AtomicInteger();
            final LogCapturingAppender logs = LogCapturingAppender.attach(EntraIdCredential.class);
            try {
                final EntraIdUser user = renewToUserName(username, username, acquisitions);

                assertFalse(user.isExpired());
                assertEquals("renewed-access-token", user.getAuthenticationResult().accessToken());
                assertEquals(username, user.getName());
                assertTrue(logs.warnings().isEmpty(), logs.warnings().toString());
            } finally {
                logs.detach();
            }
        }
    }
}
