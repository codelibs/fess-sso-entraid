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

import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Predicate;

import org.codelibs.fess.entity.FessUser.PermissionState;
import org.codelibs.fess.helper.ActivityHelper;
import org.codelibs.fess.helper.SystemHelper;
import org.codelibs.fess.mylasta.action.FessUserBean;
import org.codelibs.fess.session.SessionStore;
import org.codelibs.fess.sso.entraid.EntraIdCredential.EntraIdUser;
import org.codelibs.fess.unit.LogCapturingAppender;
import org.codelibs.fess.unit.UnitFessTestCase;
import org.codelibs.fess.util.ComponentUtil;
import org.dbflute.optional.OptionalThing;
import org.junit.jupiter.api.Test;

import com.microsoft.aad.msal4j.IAccount;
import com.microsoft.aad.msal4j.IAuthenticationResult;
import com.microsoft.aad.msal4j.ITenantProfile;
import com.microsoft.aad.msal4j.MsalServiceException;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;

public class EntraIdUserPermissionTest extends UnitFessTestCase {

    /** The user's object id in the tenant, as the ID token's {@code oid} claim carries it. */
    private static final String OBJECT_ID = "3f7a1c9e-0b52-4d18-9a6c-2e5b8d41f0aa";

    /** An ID token carrying {@link #OBJECT_ID}, in the shape MSAL4J hands back. */
    private static final String ID_TOKEN = new PlainJWT(new JWTClaimsSet.Builder().claim("oid", OBJECT_ID).build()).serialize();

    private static IAuthenticationResult authResult() {
        return authResult(new Date(Long.MAX_VALUE), "access-token");
    }

    private static IAuthenticationResult authResult(final Date expiresOn, final String accessToken) {
        return authResult(expiresOn, accessToken, ID_TOKEN);
    }

    private static IAuthenticationResult authResult(final Date expiresOn, final String accessToken, final String idToken) {
        final IAccount account = new IAccount() {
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
                return "taro@contoso.onmicrosoft.com";
            }

            @Override
            public Map<String, ITenantProfile> getTenantProfiles() {
                return Collections.emptyMap();
            }
        };
        return new IAuthenticationResult() {
            private static final long serialVersionUID = 1L;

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
        };
    }

    /**
     * Builds an EntraIdUser without letting its constructor talk to Microsoft Graph.
     */
    private EntraIdUser newUser() {
        return newUser(authResult());
    }

    private EntraIdUser newUser(final IAuthenticationResult authResult) {
        ComponentUtil.register(new EntraIdAuthenticator() {
            @Override
            public void scheduleUpdateMemberOf(final EntraIdUser user) {
                // the test drives setGroups/setRoles itself
            }
        }, EntraIdAuthenticator.class.getCanonicalName());
        return new EntraIdUser(authResult);
    }

    @Test
    public void test_getPermissions_doesNotCollapseAGroupNameOnABackslash() {
        // getCanonicalLdapName drops everything up to the first backslash, because a name a user
        // types at login may be NetBIOS-qualified as DOMAIN\name. An identity provider's group
        // name is not, so running it through that truncation let one group's name produce another
        // group's permission: with entraid.permission.fields=displayName, a tenant user who can
        // create a security group -- the Entra ID default -- names it "x\finance" and receives
        // the permission of the unrelated group "finance", and with it every document that group
        // can read. Verified end to end against a live tenant before this fix.
        ComponentUtil.register(new SystemHelper(), "systemHelper");
        final EntraIdUser user = newUser();
        user.setGroups(new String[] { "x\\finance" });
        user.setRoles(new String[] { "y\\admin" });

        final List<String> permissions = Arrays.asList(user.getPermissions());

        assertTrue(permissions.toString(), permissions.contains("2x\\finance"));
        assertFalse(permissions.toString(), permissions.contains("2finance"));
        assertTrue(permissions.toString(), permissions.contains("Ry\\admin"));
        assertFalse(permissions.toString(), permissions.contains("Radmin"));
    }

    @Test
    public void test_getPermissions_doesNotCollapseAUserNameOnABackslash() {
        // The same truncation applied to the name the provider asserted for the user itself.
        ComponentUtil.register(new SystemHelper(), "systemHelper");
        final EntraIdUser user = newUser();
        user.setGroups(new String[0]);
        user.setRoles(new String[0]);

        final List<String> permissions = Arrays.asList(user.getPermissions());

        // The account username is taro@contoso.onmicrosoft.com, so nothing is truncated here; the
        // assertion that matters is that the value arrives whole and prefixed.
        assertTrue(permissions.toString(), permissions.contains("1taro@contoso.onmicrosoft.com"));
        assertTrue(permissions.toString(), permissions.contains("1" + OBJECT_ID));
    }

    @Test
    public void test_getPermissions_namesTheUserByTheObjectIdInTheIdToken() {
        // Microsoft Graph names a user by the object id, so that is the value a crawler writes
        // into the role field of a document the user owns. homeAccountId() is MSAL4J's own
        // account key -- "<object id>.<tenant id>" -- and a permission built from it matches no
        // such role, so the user never saw a document granted to them by object id.
        ComponentUtil.register(new SystemHelper(), "systemHelper");
        final EntraIdUser user = newUser();
        user.setGroups(new String[0]);
        user.setRoles(new String[0]);

        final List<String> permissions = Arrays.asList(user.getPermissions());

        assertTrue(permissions.toString(), permissions.contains("1" + OBJECT_ID));
        assertFalse(permissions.toString(), permissions.contains("1home-account-id"));
    }

    @Test
    public void test_getPermissions_grantsNoObjectIdPermissionWhenTheIdTokenCarriesNone() {
        // A missing or unreadable oid claim must drop the permission, not encode a literal "null"
        // -- which is not blank, so the trailing filter would keep it, and a document whose role
        // field held it would be readable by every such session.
        ComponentUtil.register(new SystemHelper(), "systemHelper");
        final EntraIdUser user = newUser(authResult(new Date(Long.MAX_VALUE), "access-token", "not-a-jwt"));
        user.setGroups(new String[0]);
        user.setRoles(new String[0]);

        final List<String> permissions = Arrays.asList(user.getPermissions());

        assertFalse(permissions.toString(), permissions.stream().anyMatch(p -> p.contains("null")));
        assertTrue(permissions.toString(), permissions.contains("1taro@contoso.onmicrosoft.com"));
    }

    @Test
    public void test_getPermissions_grantsTheLocalPartOfTheNameToAMember() {
        // entraid.use.ds defaults to true: a member's name is its on-premises account name at the
        // directory's domain, and documents crawled from there name the account without the domain.
        ComponentUtil.register(new SystemHelper(), "systemHelper");
        final EntraIdUser user = newUser();
        user.setGroups(new String[0]);
        user.setRoles(new String[0]);
        user.setMember(true);

        final List<String> permissions = Arrays.asList(user.getPermissions());

        assertTrue(permissions.toString(), permissions.contains("1taro"));
        assertTrue(permissions.toString(), permissions.contains("1taro@contoso.onmicrosoft.com"));
        assertTrue(permissions.toString(), permissions.contains("1" + OBJECT_ID));
    }

    @Test
    public void test_getPermissions_withholdsTheLocalPartOfTheNameFromAnAccountNotKnownToBeAMember() {
        // A guest's name is the address it was invited with, which is not a name of this
        // directory. The same goes for an account whose user type is still being looked up, or
        // could not be: only a confirmed member gets it.
        ComponentUtil.register(new SystemHelper(), "systemHelper");
        final EntraIdUser user = newUser();
        user.setGroups(new String[0]);
        user.setRoles(new String[0]);
        assertFalse(user.isMember());

        final List<String> permissions = Arrays.asList(user.getPermissions());

        assertFalse(permissions.toString(), permissions.contains("1taro"));
        // The full name and the object id are not affected.
        assertTrue(permissions.toString(), permissions.contains("1taro@contoso.onmicrosoft.com"));
        assertTrue(permissions.toString(), permissions.contains("1" + OBJECT_ID));

        user.setMember(false);
        user.resetPermissions();
        assertFalse(Arrays.asList(user.getPermissions()).contains("1taro"));
    }

    @Test
    public void test_updateMemberOf_resetsThePermissionsOnceTheAccountIsKnownToBeAMember() {
        // The permissions are very likely computed once while the lookup is pending, without the
        // local part. Unless updateMemberOf resets them, that value stays for the whole session.
        ComponentUtil.register(new SystemHelper(), "systemHelper");
        ComponentUtil.register(new ActivityHelper() {
            @Override
            public void permissionChanged(final OptionalThing<FessUserBean> user) {
                // no-op
            }
        }, "activityHelper");
        final EntraIdUser user = newUser();
        assertFalse(Arrays.asList(user.getPermissions()).contains("1taro"));

        new EntraIdAuthenticator() {
            @Override
            protected boolean processDirectMemberOf(final EntraIdUser user, final List<String> groupList, final List<String> roleList,
                    final List<String> groupIdsForParentLookup, final String url) {
                return true;
            }

            @Override
            protected Boolean processUserType(final EntraIdUser user, final String url) {
                return Boolean.TRUE;
            }
        }.updateMemberOf(user);

        assertTrue(Arrays.toString(user.getPermissions()), Arrays.asList(user.getPermissions()).contains("1taro"));
    }

    @Test
    public void test_getPermissions_doesNotPinAStaleValueWhenTheAsyncLookupLands() throws Exception {
        // The membership resolution scheduled at login runs on a TimeoutManager thread while the
        // user is already logged in and searching. getPermissions() is a check-then-act -- read
        // `permissions == null`, read `groups`, write `permissions` -- so a reader that started
        // before that task lands can finish after it and overwrite the fresh value with one
        // computed from the direct groups alone. Nothing sets `permissions` back to null after
        // that, so the parent group permissions stay missing for the rest of the session.
        final CountDownLatch readerIsInside = new CountDownLatch(1);
        final CountDownLatch asyncTaskIsDone = new CountDownLatch(1);
        ComponentUtil.register(new SystemHelper() {
            @Override
            public String getSearchRoleByDirectoryGroup(final String name) {
                if ("direct-group".equals(name)) {
                    // The reader has read `groups` and is now mid-computation.
                    readerIsInside.countDown();
                    try {
                        asyncTaskIsDone.await(10L, TimeUnit.SECONDS);
                    } catch (final InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }
                return super.getSearchRoleByDirectoryGroup(name);
            }
        }, "systemHelper");

        final EntraIdUser user = newUser();
        user.setGroups(new String[] { "direct-group" });
        user.setRoles(new String[0]);

        final Thread reader = new Thread(() -> user.getPermissions());
        reader.start();
        assertTrue(readerIsInside.await(10L, TimeUnit.SECONDS));

        // What the scheduled updateMemberOf task does once the parent groups arrive, on its own
        // thread so that it can be made to wait for the reader rather than deadlocking with it.
        final Thread asyncLookup = new Thread(() -> {
            user.setGroups(new String[] { "direct-group", "parent-group" });
            user.setRoles(new String[0]);
            user.resetPermissions();
        });
        asyncLookup.start();
        // Give the async task time to get as far as it is able to before the reader finishes.
        Thread.sleep(200L);

        asyncTaskIsDone.countDown();
        reader.join(10000L);
        asyncLookup.join(10000L);

        final String[] permissions = user.getPermissions();
        assertTrue("parent-group missing from " + Arrays.toString(permissions),
                Arrays.stream(permissions).anyMatch(p -> p.contains("parent-group")));
    }

    @Test
    public void test_refresh_renewsOnceWhenConcurrentRequestsShareTheUser() throws Exception {
        // Lastaflute keeps the FessUserBean -- and therefore one EntraIdUser -- as a session
        // attribute, and FessBaseAction.godHandPrologue calls refresh() on every action request,
        // so all the requests a session has in flight arrive in the REFRESH_MARGIN window
        // together. Each of them used to see a renewed access token and run updateMemberOf, which
        // is a synchronous Microsoft Graph GET /me/memberOf on a request thread plus another
        // scheduled parent group lookup. updateMemberOf itself now runs off the request thread,
        // but scheduling it twice per rollover would still double the eventual Graph traffic --
        // exactly what the per-request guard was added to remove. scheduleUpdateMemberOf is the
        // seam refresh() now calls, so it is what proves the guard suppressed the second call.
        ComponentUtil.register(new SystemHelper(), "systemHelper");
        final long now = ComponentUtil.getSystemHelper().getCurrentTimeAsLong();
        // Inside REFRESH_MARGIN, so refresh() really attempts the silent acquisition.
        final IAuthenticationResult initial = authResult(new Date(now + 30 * 1000L), "access-token");

        final AtomicInteger scheduleCalls = new AtomicInteger();
        final CountDownLatch winnerIsAcquiring = new CountDownLatch(1);
        final CountDownLatch loserIsDone = new CountDownLatch(1);
        ComponentUtil.register(new EntraIdAuthenticator() {
            @Override
            public void scheduleUpdateMemberOf(final EntraIdUser user) {
                scheduleCalls.incrementAndGet();
            }

            @Override
            public IAuthenticationResult refreshTokenSilently(final EntraIdUser user) {
                // Hold the acquisition open the way a real MSAL4J round trip does, so the second
                // request reaches refresh() while this one is still inside it.
                winnerIsAcquiring.countDown();
                try {
                    loserIsDone.await(10L, TimeUnit.SECONDS);
                } catch (final InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                return authResult(new Date(now + 30 * 1000L), "renewed-access-token");
            }
        }, EntraIdAuthenticator.class.getCanonicalName());

        final EntraIdUser user = new EntraIdUser(initial);
        // The constructor schedules its own resolution once; only what refresh() adds is under test.
        scheduleCalls.set(0);

        final AtomicBoolean winnerResult = new AtomicBoolean();
        final Thread winner = new Thread(() -> winnerResult.set(user.refresh()));
        winner.start();
        assertTrue(winnerIsAcquiring.await(10L, TimeUnit.SECONDS));

        // The session's second concurrent request. Its token has not expired, so it must be let
        // through rather than blocked behind the acquisition, and it must not renew again. If the
        // refreshing CAS guard in refresh() were removed, this second call would reach
        // refreshTokenSilently (and, since the stub always answers "renewed", scheduleUpdateMemberOf)
        // concurrently with the winner instead of returning immediately, taking the count below to 2.
        assertTrue(user.refresh());
        loserIsDone.countDown();
        winner.join(10000L);

        assertTrue(winnerResult.get());
        assertEquals(1, scheduleCalls.get(), "a concurrent refresh must not schedule a second Microsoft Graph round trip");
        // Last-writer-wins used to be able to leave the older of the two results in place.
        assertEquals("renewed-access-token", user.getAuthenticationResult().accessToken());
    }

    @Test
    public void test_refresh_stillRenewsOnEveryRollover() throws Exception {
        // The counterpart of the test above: the guard must only suppress a *concurrent* renewal.
        // A sequential refresh has to keep re-reading the directory, otherwise a session would
        // never pick up a group change again, and the flag has to be released on the way out.
        // scheduleUpdateMemberOf is the seam refresh() now calls per rollover.
        ComponentUtil.register(new SystemHelper(), "systemHelper");
        final long now = ComponentUtil.getSystemHelper().getCurrentTimeAsLong();
        final IAuthenticationResult initial = authResult(new Date(now + 30 * 1000L), "access-token");

        final AtomicInteger scheduleCalls = new AtomicInteger();
        final AtomicReference<IAuthenticationResult> next = new AtomicReference<>();
        ComponentUtil.register(new EntraIdAuthenticator() {
            @Override
            public void scheduleUpdateMemberOf(final EntraIdUser user) {
                scheduleCalls.incrementAndGet();
            }

            @Override
            public IAuthenticationResult refreshTokenSilently(final EntraIdUser user) {
                return next.get();
            }
        }, EntraIdAuthenticator.class.getCanonicalName());

        final EntraIdUser user = new EntraIdUser(initial);
        scheduleCalls.set(0);

        next.set(authResult(new Date(now + 30 * 1000L), "second-access-token"));
        assertTrue(user.refresh());
        assertEquals(1, scheduleCalls.get(), "the first rollover must re-read the directory");

        next.set(authResult(new Date(now + 30 * 1000L), "third-access-token"));
        assertTrue(user.refresh());
        assertEquals(2, scheduleCalls.get(), "the guard must be released once the acquisition is over");
        assertEquals("third-access-token", user.getAuthenticationResult().accessToken());
    }

    @Test
    public void test_updateMemberOf_resetsThePermissionsCacheOnceGroupsResolve() throws Exception {
        // Under the new PENDING window, getPermissions() is very likely to be computed once before
        // updateMemberOf lands -- groups is still null, so only the user-scoped permission gets
        // cached. resetPermissions() inside updateMemberOf is now the only thing that clears that
        // cache once the real groups arrive; refresh() no longer calls it separately. If it
        // silently stopped firing, this stale, user-scoped-only array would pin for the rest of
        // the session.
        ComponentUtil.register(new SystemHelper(), "systemHelper");
        // updateMemberOf calls permissionChanged() at the end, and test_app.xml does not register
        // a real activityHelper (production's app.xml does).
        ComponentUtil.register(new ActivityHelper() {
            @Override
            public void permissionChanged(final OptionalThing<FessUserBean> user) {
                // no-op
            }
        }, "activityHelper");
        ComponentUtil.register(new EntraIdAuthenticator() {
            @Override
            public void scheduleUpdateMemberOf(final EntraIdUser user) {
                // keep the constructor off Graph; this test drives updateMemberOf itself
            }
        }, EntraIdAuthenticator.class.getCanonicalName());
        final EntraIdUser user = new EntraIdUser(authResult());

        final String[] beforePermissions = user.getPermissions();
        assertFalse("resolved-group must not be present before updateMemberOf runs: " + Arrays.toString(beforePermissions),
                Arrays.stream(beforePermissions).anyMatch(p -> p.contains("resolved-group")));

        final EntraIdAuthenticator resolvingAuthenticator = new EntraIdAuthenticator() {
            @Override
            protected boolean processDirectMemberOf(final EntraIdUser user, final List<String> groupList, final List<String> roleList,
                    final List<String> groupIdsForParentLookup, final String url) {
                groupList.add("resolved-group");
                return true;
            }

            @Override
            protected Boolean processUserType(final EntraIdUser user, final String url) {
                // not what this test is about; answers "not a member"
                return Boolean.FALSE;
            }
        };
        resolvingAuthenticator.updateMemberOf(user);

        final String[] afterPermissions = user.getPermissions();
        assertTrue("resolved-group missing from " + Arrays.toString(afterPermissions),
                Arrays.stream(afterPermissions).anyMatch(p -> p.contains("resolved-group")));
    }

    /**
     * Registers a SystemHelper whose clock the test drives, the way EntraIdAuthenticatorTest does.
     */
    private void registerClock(final AtomicLong clock) {
        ComponentUtil.register(new SystemHelper() {
            @Override
            public long getCurrentTimeAsLong() {
                return clock.get();
            }
        }, "systemHelper");
    }

    @Test
    public void test_refresh_attemptsARenewalWhenTheTokenHasExpired() {
        // FessBaseAction.godHandPrologue discards this result, so returning false without asking
        // MSAL4J for anything never ended the session: it left it holding a dead access token and
        // taking the same early exit on every later request, which is what stopped its group
        // memberships from ever being re-read again. MSAL4J's silent flow spends the cached
        // refresh token, which outlives the access token by hours, so an expired access token is
        // precisely the case worth one attempt.
        final AtomicLong clock = new AtomicLong(1_700_000_000_000L);
        registerClock(clock);
        final AtomicInteger acquisitions = new AtomicInteger();
        ComponentUtil.register(new EntraIdAuthenticator() {
            @Override
            public void scheduleUpdateMemberOf(final EntraIdUser user) {
                // the constructor must not reach Microsoft Graph. Overriding the scheduling and
                // not updateMemberOf: the base implementation hands a real task to TimeoutManager,
                // so overriding only the body still leaves a timer thread racing this test.
            }

            @Override
            public IAuthenticationResult refreshTokenSilently(final EntraIdUser user) {
                acquisitions.incrementAndGet();
                return null;
            }
        }, EntraIdAuthenticator.class.getCanonicalName());

        final EntraIdUser user = new EntraIdUser(authResult(new Date(clock.get() - 1L), "expired-access-token"));

        // The acquisition failed, so the token really is dead and refresh() says so.
        assertFalse(user.refresh());
        assertEquals(1, acquisitions.get(), "an expired access token must not be given up on without asking MSAL4J");
    }

    @Test
    public void test_refresh_recoversASessionWhoseTokenExpired() {
        // The user was idle across the expiry -- with REFRESH_MARGIN in place their last request
        // can easily have fallen before the renewal window -- and comes back. The cached refresh
        // token is still good, so the session carries on with a live token and re-read groups.
        final AtomicLong clock = new AtomicLong(1_700_000_000_000L);
        registerClock(clock);
        final AtomicInteger memberOfCalls = new AtomicInteger();
        ComponentUtil.register(new EntraIdAuthenticator() {
            @Override
            public void scheduleUpdateMemberOf(final EntraIdUser user) {
                // The renewal schedules the re-resolution rather than running it: refresh() is on
                // a request thread and updateMemberOf reaches Microsoft Graph. Counting the
                // scheduling is what pins that the re-read is requested at all.
                memberOfCalls.incrementAndGet();
            }

            @Override
            public IAuthenticationResult refreshTokenSilently(final EntraIdUser user) {
                return authResult(new Date(clock.get() + 60 * 60 * 1000L), "renewed-access-token");
            }
        }, EntraIdAuthenticator.class.getCanonicalName());

        final EntraIdUser user = new EntraIdUser(authResult(new Date(clock.get() - 1L), "expired-access-token"));
        // The constructor schedules the first resolution; only what refresh() adds is under test.
        memberOfCalls.set(0);

        assertTrue(user.refresh());
        assertEquals("renewed-access-token", user.getAuthenticationResult().accessToken());
        assertEquals(1, memberOfCalls.get(), "a recovered session must re-read its group memberships");
    }

    @Test
    public void test_refresh_holdsOffAFailingRenewalUntilTheThrottleLapses() {
        // An account a logout on another session evicted from the shared MSAL4J cache, and a
        // session restored on a node that did not handle the login, fail for good, and refresh()
        // runs on every action request. Retrying unconditionally would put back exactly the per-request round
        // trip REFRESH_MARGIN was introduced to remove.
        final AtomicLong clock = new AtomicLong(1_700_000_000_000L);
        registerClock(clock);
        final AtomicInteger acquisitions = new AtomicInteger();
        ComponentUtil.register(new EntraIdAuthenticator() {
            @Override
            public void scheduleUpdateMemberOf(final EntraIdUser user) {
                // the constructor must not reach Microsoft Graph. Overriding the scheduling and
                // not updateMemberOf: the base implementation hands a real task to TimeoutManager,
                // so overriding only the body still leaves a timer thread racing this test.
            }

            @Override
            public IAuthenticationResult refreshTokenSilently(final EntraIdUser user) {
                acquisitions.incrementAndGet();
                return null;
            }
        }, EntraIdAuthenticator.class.getCanonicalName());

        final EntraIdUser user = new EntraIdUser(authResult(new Date(clock.get() - 1L), "expired-access-token"));

        assertFalse(user.refresh());
        assertEquals(1, acquisitions.get(), "the first request after the expiry must attempt a renewal");

        // The rest of the requests this session makes inside the interval.
        assertFalse(user.refresh());
        clock.addAndGet(EntraIdUser.RENEWAL_THROTTLE_INTERVAL - 1L);
        assertFalse(user.refresh());
        assertEquals(1, acquisitions.get(), "a renewal that failed must not be retried on every request");

        // ... and the first one after it.
        clock.addAndGet(1L);
        assertFalse(user.refresh());
        assertEquals(2, acquisitions.get(), "the throttle must lapse rather than give up for good");
    }

    @Test
    public void test_refresh_doesNotStampedeWhenConcurrentRequestsFindAnExpiredToken() throws Exception {
        // The concurrency guard has to cover the expired token as well, not just the renewal
        // window: godHandPrologue calls refresh() on every action request, so the requests a
        // session has in flight when it comes back after the expiry arrive here together, and
        // each of them would otherwise run its own acquisition and its own synchronous Microsoft
        // Graph call behind updateMemberOf.
        final AtomicLong clock = new AtomicLong(1_700_000_000_000L);
        registerClock(clock);
        final AtomicInteger acquisitions = new AtomicInteger();
        final AtomicInteger memberOfCalls = new AtomicInteger();
        final CountDownLatch winnerIsAcquiring = new CountDownLatch(1);
        final CountDownLatch loserIsDone = new CountDownLatch(1);
        ComponentUtil.register(new EntraIdAuthenticator() {
            @Override
            public void scheduleUpdateMemberOf(final EntraIdUser user) {
                // The scheduling is what refresh() does -- it runs on a request thread and
                // updateMemberOf reaches Microsoft Graph. Counting the base implementation's
                // TimeoutManager task instead would race this assertion.
                memberOfCalls.incrementAndGet();
            }

            @Override
            public IAuthenticationResult refreshTokenSilently(final EntraIdUser user) {
                acquisitions.incrementAndGet();
                // Hold the acquisition open the way a real MSAL4J round trip does, so the second
                // request reaches refresh() while this one is still inside it.
                winnerIsAcquiring.countDown();
                try {
                    loserIsDone.await(10L, TimeUnit.SECONDS);
                } catch (final InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                return authResult(new Date(clock.get() + 60 * 60 * 1000L), "renewed-access-token");
            }
        }, EntraIdAuthenticator.class.getCanonicalName());

        final EntraIdUser user = new EntraIdUser(authResult(new Date(clock.get() - 1L), "expired-access-token"));
        memberOfCalls.set(0);

        final AtomicBoolean winnerResult = new AtomicBoolean();
        final Thread winner = new Thread(() -> winnerResult.set(user.refresh()));
        winner.start();
        assertTrue(winnerIsAcquiring.await(10L, TimeUnit.SECONDS));

        // The session's second concurrent request. It holds nothing valid, so it reports that,
        // but it must not start a second acquisition of its own.
        assertFalse(user.refresh());
        assertEquals(1, acquisitions.get(), "a concurrent refresh must not start a second silent acquisition");
        loserIsDone.countDown();
        winner.join(10000L);

        assertTrue(winnerResult.get());
        assertEquals(1, memberOfCalls.get(), "a concurrent refresh must not make a second Microsoft Graph round trip");
        assertEquals("renewed-access-token", user.getAuthenticationResult().accessToken());
    }

    @Test
    public void test_refresh_holdsOffAfterAnExceptionToo() {
        // The exception path has to back off as well, otherwise the failure it now reports at
        // WARN -- refreshTokenSilently swallows all but a refusal, so in production this is
        // updateMemberOf or the component lookup throwing -- is written once per request rather
        // than once per interval, which is exactly the noise the throttle is there to prevent.
        final AtomicLong clock = new AtomicLong(1_700_000_000_000L);
        registerClock(clock);
        final AtomicInteger acquisitions = new AtomicInteger();
        ComponentUtil.register(new EntraIdAuthenticator() {
            @Override
            public void scheduleUpdateMemberOf(final EntraIdUser user) {
                // the constructor must not reach Microsoft Graph. Overriding the scheduling and
                // not updateMemberOf: the base implementation hands a real task to TimeoutManager,
                // so overriding only the body still leaves a timer thread racing this test.
            }

            @Override
            public IAuthenticationResult refreshTokenSilently(final EntraIdUser user) {
                acquisitions.incrementAndGet();
                throw new IllegalStateException("the directory could not be reached");
            }
        }, EntraIdAuthenticator.class.getCanonicalName());

        final EntraIdUser user = new EntraIdUser(authResult(new Date(clock.get() - 1L), "expired-access-token"));

        assertFalse(user.refresh());
        assertFalse(user.refresh());
        assertEquals(1, acquisitions.get(), "a renewal that threw must not be retried on every request");

        clock.addAndGet(EntraIdUser.RENEWAL_THROTTLE_INTERVAL);
        assertFalse(user.refresh());
        assertEquals(2, acquisitions.get(), "the throttle must lapse rather than give up for good");
    }

    @Test
    public void test_isExpired_asksNothingWhileTheTokenIsNotNearExpiry() {
        // Fess asks this on every request, the searches and /api/v2 included, so until the token
        // is close to expiring it must not reach MSAL4J at all.
        final AtomicLong clock = new AtomicLong(1_700_000_000_000L);
        registerClock(clock);
        final AtomicInteger acquisitions = new AtomicInteger();
        ComponentUtil.register(new EntraIdAuthenticator() {
            @Override
            public void scheduleUpdateMemberOf(final EntraIdUser user) {
                // keep the constructor off Microsoft Graph
            }

            @Override
            public IAuthenticationResult refreshTokenSilently(final EntraIdUser user) {
                acquisitions.incrementAndGet();
                throw new MsalServiceException("AADSTS50057: The user account is disabled.", "invalid_grant");
            }
        }, EntraIdAuthenticator.class.getCanonicalName());

        final EntraIdUser user = new EntraIdUser(authResult(new Date(clock.get() + EntraIdUser.REFRESH_MARGIN + 1L), "access-token"));

        assertFalse(user.isExpired());
        assertEquals(0, acquisitions.get(), "a token that is not near expiry must not be renewed");

        // Once it is, the same call renews it -- for a request that never reaches refresh().
        clock.addAndGet(1L);
        assertTrue(user.isExpired());
        assertEquals(1, acquisitions.get());
    }

    @Test
    public void test_isExpired_doesNotWaitForARenewalAlreadyInProgress() throws Exception {
        // isExpired() runs on every request of the session. A request that finds another one
        // renewing must neither start a second acquisition nor wait for the first; until the
        // winner has an answer the session goes on.
        final AtomicLong clock = new AtomicLong(1_700_000_000_000L);
        registerClock(clock);
        final AtomicInteger acquisitions = new AtomicInteger();
        final CountDownLatch winnerIsAcquiring = new CountDownLatch(1);
        final CountDownLatch loserIsDone = new CountDownLatch(1);
        ComponentUtil.register(new EntraIdAuthenticator() {
            @Override
            public void scheduleUpdateMemberOf(final EntraIdUser user) {
                // keep the constructor off Microsoft Graph
            }

            @Override
            public IAuthenticationResult refreshTokenSilently(final EntraIdUser user) {
                acquisitions.incrementAndGet();
                winnerIsAcquiring.countDown();
                try {
                    loserIsDone.await(10L, TimeUnit.SECONDS);
                } catch (final InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                throw new MsalServiceException("AADSTS50173: The provided grant has expired due to it being revoked.", "invalid_grant");
            }
        }, EntraIdAuthenticator.class.getCanonicalName());

        final EntraIdUser user = new EntraIdUser(authResult(new Date(clock.get() + 30 * 1000L), "access-token"));

        final AtomicBoolean winnerResult = new AtomicBoolean();
        final Thread winner = new Thread(() -> winnerResult.set(user.isExpired()));
        winner.start();
        assertTrue(winnerIsAcquiring.await(10L, TimeUnit.SECONDS));

        assertFalse(user.isExpired());
        assertEquals(1, acquisitions.get(), "a concurrent request must not start a second silent acquisition");
        loserIsDone.countDown();
        winner.join(10000L);

        assertTrue(winnerResult.get());
        // The refusal the winner heard ends the session for every later request.
        assertTrue(user.isExpired());
        assertEquals(1, acquisitions.get());
    }

    @Test
    public void test_isExpired_leavesARestoredUserAlone() {
        // A user restored from the shared session on a node that did not handle the login holds no
        // access token, and that node's MSAL4J cache none for the account: a renewal there can only
        // miss the cache, so isExpired() -- asked on every request path -- must not attempt one,
        // nor log the WARN of the miss on searches and /api/v2.
        final AtomicLong clock = new AtomicLong(1_700_000_000_000L);
        registerClock(clock);
        final AtomicInteger acquisitions = new AtomicInteger();
        ComponentUtil.register(new EntraIdAuthenticator() {
            @Override
            public void scheduleUpdateMemberOf(final EntraIdUser user) {
                // the restore constructor schedules nothing, but keep Microsoft Graph out regardless
            }

            @Override
            public IAuthenticationResult refreshTokenSilently(final EntraIdUser user) {
                acquisitions.incrementAndGet();
                return null;
            }
        }, EntraIdAuthenticator.class.getCanonicalName());

        final EntraIdUser user = new EntraIdUser(
                new EntraIdSessionSerializers.RestoredAuthenticationResult(authResult().account(), new Date(clock.get() - 1L)), OBJECT_ID);

        final LogCapturingAppender logs = LogCapturingAppender.attach(EntraIdCredential.class);
        try {
            assertFalse(user.isExpired());
            assertFalse(user.isExpired());
            assertEquals(0, acquisitions.get(), "a restored user must not be renewed from isExpired()");
            assertTrue(logs.warnings().isEmpty(), logs.warnings().toString());
        } finally {
            logs.detach();
        }
    }

    /**
     * Registers a session store that records the predicates it is asked to write sessions for, and an activity helper
     * that does nothing, which updateMemberOf calls at the end.
     */
    private List<Predicate<Object>> registerSessionStore() {
        final List<Predicate<Object>> predicates = new CopyOnWriteArrayList<>();
        ComponentUtil.register(new SessionStore() {
            @Override
            public void persistHolding(final Predicate<Object> holds) {
                predicates.add(holds);
            }
        }, "sessionStore");
        ComponentUtil.register(new SystemHelper(), "systemHelper");
        ComponentUtil.register(new ActivityHelper() {
            @Override
            public void permissionChanged(final OptionalThing<FessUserBean> user) {
                // no-op
            }
        }, "activityHelper");
        return predicates;
    }

    /**
     * Puts back a session store that writes nothing: outside the web application it is not in use.
     */
    private void unregisterSessionStore() {
        ComponentUtil.register(new SessionStore(), "sessionStore");
    }

    /**
     * An authenticator whose membership lookup answers with the given group, and whose user type lookup answers "not
     * a member", without reaching Microsoft Graph.
     */
    private static EntraIdAuthenticator resolvingAuthenticator(final String group, final boolean resolved) {
        return new EntraIdAuthenticator() {
            @Override
            protected boolean processDirectMemberOf(final EntraIdUser user, final List<String> groupList, final List<String> roleList,
                    final List<String> groupIdsForParentLookup, final String url) {
                if (resolved) {
                    groupList.add(group);
                }
                return resolved;
            }

            @Override
            protected Boolean processUserType(final EntraIdUser user, final String url) {
                return Boolean.FALSE;
            }
        };
    }

    /**
     * A user restored from the shared session, the way EntraIdSessionSerializers builds it.
     */
    private static EntraIdUser restoredUser(final String username, final String homeAccountId, final PermissionState state,
            final String... groups) {
        final EntraIdUser user = new EntraIdUser(new EntraIdSessionSerializers.RestoredAuthenticationResult(
                new EntraIdSessionSerializers.RestoredAccount(username, homeAccountId, "login.microsoftonline.com"),
                new Date(Long.MAX_VALUE)), OBJECT_ID);
        user.setGroups(groups);
        user.setRoles(new String[0]);
        user.setPermissionState(state);
        user.markResolutionCompleted();
        return user;
    }

    @Test
    public void test_updateMemberOf_writesTheSessionOnceTheMembershipsAreSettled() {
        // A PENDING user is not written to the session store, so the session reaches the other nodes only when
        // something writes it after the resolution. A request does at its end, but the resolution is not part of one.
        final List<Predicate<Object>> predicates = registerSessionStore();
        try {
            final EntraIdUser user = newUser();
            assertEquals(PermissionState.PENDING, user.getPermissionState());

            resolvingAuthenticator("resolved-group", true).updateMemberOf(user);

            assertEquals(PermissionState.RESOLVED, user.getPermissionState());
            assertEquals(1, predicates.size());
            final Predicate<Object> holds = predicates.get(0);
            assertTrue(holds.test(new FessUserBean(user)));
            assertFalse(holds.test(user), "only the user bean is a session attribute that holds the user");
            assertFalse(holds.test("not a user bean"));
            assertFalse(
                    holds.test(
                            new FessUserBean(restoredUser("hanako@contoso.onmicrosoft.com", "home-account-id", PermissionState.PENDING))),
                    "another account must not be written");
        } finally {
            unregisterSessionStore();
        }
    }

    @Test
    public void test_updateMemberOf_writesTheSessionOfAFirstResolutionThatFailed() {
        // FAILED is written too, so that the other nodes do not wait for a result that is not coming.
        final List<Predicate<Object>> predicates = registerSessionStore();
        try {
            final EntraIdUser user = newUser();

            resolvingAuthenticator("resolved-group", false).updateMemberOf(user);

            assertEquals(PermissionState.FAILED, user.getPermissionState());
            assertEquals(1, predicates.size());
            assertTrue(predicates.get(0).test(new FessUserBean(user)));
        } finally {
            unregisterSessionStore();
        }
    }

    @Test
    public void test_updateMemberOf_doesNotWriteTheSessionWhenAReResolutionKeepsWhatItHad() {
        // Nothing changed: the memberships and the state the user logged in with are kept.
        final List<Predicate<Object>> predicates = registerSessionStore();
        try {
            final EntraIdUser user = newUser();
            resolvingAuthenticator("resolved-group", true).updateMemberOf(user);
            predicates.clear();

            resolvingAuthenticator("resolved-group", false).updateMemberOf(user);

            assertEquals(PermissionState.RESOLVED, user.getPermissionState());
            assertTrue(predicates.isEmpty(), "a re-resolution that kept the memberships must not write the session");
        } finally {
            unregisterSessionStore();
        }
    }

    @Test
    public void test_persistSession_swallowsAFailureOfTheSessionStore() {
        ComponentUtil.register(new SessionStore() {
            @Override
            public void persistHolding(final Predicate<Object> holds) {
                throw new IllegalStateException("the store is down");
            }
        }, "sessionStore");
        final LogCapturingAppender logs = LogCapturingAppender.attach(EntraIdAuthenticator.class);
        try {
            final EntraIdUser user = newUser();
            resolvingAuthenticator("resolved-group", true).persistSession(user);
            assertEquals(1, logs.warnings().size(), logs.warnings().toString());
        } finally {
            logs.detach();
            unregisterSessionStore();
        }
    }

    @Test
    public void test_scheduleUpdateMemberOf_writesTheSessionWhenTheBackstopMarksTheUserFailed() throws Exception {
        final List<Predicate<Object>> predicates = registerSessionStore();
        try {
            final EntraIdUser user = newUser();
            new EntraIdAuthenticator() {
                @Override
                public void updateMemberOf(final EntraIdUser user) {
                    throw new RuntimeException("boom");
                }
            }.scheduleUpdateMemberOf(user);

            final long deadline = System.currentTimeMillis() + 10_000L;
            while (predicates.isEmpty() && System.currentTimeMillis() < deadline) {
                Thread.sleep(100L);
            }

            assertEquals(PermissionState.FAILED, user.getPermissionState());
            assertEquals(1, predicates.size());
            assertTrue(predicates.get(0).test(new FessUserBean(user)));
        } finally {
            unregisterSessionStore();
        }
    }

    @Test
    public void test_takeResolutionOf_bringsARestoredCopyThatFailedUpToDate() {
        // The session was refreshed from the store while the resolution ran: it holds a copy, not the instance the
        // resolution wrote into.
        registerSessionStore();
        try {
            final EntraIdUser user = newUser();
            resolvingAuthenticator("resolved-group", true).updateMemberOf(user);
            final EntraIdUser copy = restoredUser("taro@contoso.onmicrosoft.com", "home-account-id", PermissionState.FAILED, "old-group");
            final String[] stalePermissions = copy.getPermissions();
            assertTrue(Arrays.toString(stalePermissions).contains("old-group"), Arrays.toString(stalePermissions));

            assertTrue(copy.takeResolutionOf(user));

            assertEquals(PermissionState.RESOLVED, copy.getPermissionState());
            assertSame(user.getGroupNames(), copy.getGroupNames());
            assertSame(user.getRoleNames(), copy.getRoleNames());
            assertTrue(copy.isResolutionCompleted());
            assertTrue(Arrays.toString(copy.getPermissions()).contains("resolved-group"), Arrays.toString(copy.getPermissions()));
            assertFalse(Arrays.toString(copy.getPermissions()).contains("old-group"), Arrays.toString(copy.getPermissions()));
            // asked again after the session store read the session once more
            assertTrue(copy.takeResolutionOf(user));
        } finally {
            unregisterSessionStore();
        }
    }

    @Test
    public void test_takeResolutionOf_leavesACopyThatSettledOtherwiseAlone() {
        registerSessionStore();
        try {
            final EntraIdUser user = newUser();
            resolvingAuthenticator("resolved-group", true).updateMemberOf(user);

            final EntraIdUser settled =
                    restoredUser("taro@contoso.onmicrosoft.com", "home-account-id", PermissionState.RESOLVED, "other-group");
            assertFalse(settled.takeResolutionOf(user));
            assertEquals("other-group", settled.getGroupNames()[0]);

            final EntraIdUser otherHome =
                    restoredUser("taro@contoso.onmicrosoft.com", "another-home-account-id", PermissionState.FAILED, "old-group");
            assertFalse(otherHome.takeResolutionOf(user));
            assertEquals(PermissionState.FAILED, otherHome.getPermissionState());

            final EntraIdUser otherName =
                    restoredUser("hanako@contoso.onmicrosoft.com", "home-account-id", PermissionState.FAILED, "old-group");
            assertFalse(otherName.takeResolutionOf(user));
            assertEquals(PermissionState.FAILED, otherName.getPermissionState());
        } finally {
            unregisterSessionStore();
        }
    }

    @Test
    public void test_takeResolutionOf_leavesAnotherLoginOfTheSameAccountAlone() {
        registerSessionStore();
        try {
            final EntraIdUser user = newUser();
            resolvingAuthenticator("resolved-group", true).updateMemberOf(user);
            // a second login of the account, whose memberships are still being resolved, and one whose resolution failed
            final EntraIdUser pending = newUser();
            final EntraIdUser failed = newUser();
            failed.setPermissionState(PermissionState.FAILED);

            assertFalse(pending.takeResolutionOf(user));
            assertFalse(failed.takeResolutionOf(user));

            assertEquals(PermissionState.PENDING, pending.getPermissionState());
            assertEquals(PermissionState.FAILED, failed.getPermissionState());
            assertFalse(Arrays.asList(pending.getGroupNames()).contains("resolved-group"));
            assertFalse(Arrays.asList(failed.getGroupNames()).contains("resolved-group"));
        } finally {
            unregisterSessionStore();
        }
    }

    @Test
    public void test_takeResolutionOf_takesNothingFromAUserThatIsStillPending() {
        final EntraIdUser pending = newUser();
        final EntraIdUser copy = restoredUser("taro@contoso.onmicrosoft.com", "home-account-id", PermissionState.FAILED, "old-group");

        assertFalse(copy.takeResolutionOf(pending));
        assertEquals(PermissionState.FAILED, copy.getPermissionState());
        assertEquals("old-group", copy.getGroupNames()[0]);
    }
}
