Microsoft Entra ID SSO Plugin for Fess
[![Java CI with Maven](https://github.com/codelibs/fess-sso-entraid/actions/workflows/maven.yml/badge.svg)](https://github.com/codelibs/fess-sso-entraid/actions/workflows/maven.yml)
======================================

Microsoft Entra ID single sign-on for [Fess](https://github.com/codelibs/fess).

This plugin provides the **SSO authenticator** behind `sso.type=entraid`: Fess acts as an OAuth
2.0 / OpenID Connect confidential client, sends the browser to Entra ID, exchanges the
authorization code for a token, and then resolves the user's group and role memberships through
Microsoft Graph so that role-based search applies to them.

It was part of the Fess distribution until 15.9. It moved here with MSAL4J and the Nimbus OAuth
2.0 SDK, which are about 2.5 MiB of jars that most installations never use.

## Installation

```
$ bin/fess-setup install plugin fess-sso-entraid
```

Or download the jar from [maven.codelibs.org](https://maven.codelibs.org/org/codelibs/fess/fess-sso-entraid/)
and put it in `app/WEB-INF/plugin`. Restart Fess afterwards: the components this plugin
contributes are read when the DI container is built.

## Configuration

Set these on the General page of the administration screen, or write them to
`app/WEB-INF/conf/system.properties`. A `-Dfess.system.<key>=...` on the JVM command line, or,
from Fess 15.10, the environment variable `FESS_SYSTEM_<KEY>` (`entraid.client.secret` is
`FESS_SYSTEM_ENTRAID_CLIENT_SECRET`), also works, but only for a key the file does not hold: the
file wins over both. Give a secret by the variable: an option is visible in the process list.
None of these are `fess_config.properties` keys.

First select this authenticator:

| Key | Value |
| --- | --- |
| `sso.type` | `entraid` |

`aad` is accepted as well: `SsoManager` maps the legacy value to `entraid`.

Then configure the application registered in Entra ID:

| Key | Value |
| --- | --- |
| `entraid.tenant` | the tenant, for example `contoso.onmicrosoft.com` (required); with the tenant ID (a GUID), the `tid` claim of every ID token has to be that tenant. `common`, `organizations` and `consumers` name no single tenant, so Fess does not limit logins to your tenant; a warning says so once per start |
| `entraid.client.id` | the application (client) ID (required) |
| `entraid.client.secret` | the client secret value (required) |
| `entraid.reply.url` | the redirect URI; the request URL is used when blank |
| `entraid.authority` | the authorization server (default `https://login.microsoftonline.com/`) |
| `entraid.response.mode` | `query` (the default) or `form_post` |
| `entraid.state.ttl` | how long an unanswered authorization request stays usable, in seconds (default `3600`) |
| `entraid.default.groups` | groups applied to every Entra ID user, comma-separated |
| `entraid.default.roles` | roles applied to every Entra ID user, comma-separated |
| `entraid.permission.fields` | group and role fields to add as permission values on top of the object ID, comma-separated (default `mail`) |
| `entraid.use.ds` | when `true` (the default), also add the local part of a `name@domain` permission value; for the user's own name, only when the account is a member of the tenant, not a guest |

Each key has a legacy `aad.*` spelling — `aad.tenant`, `aad.client.id` and so on — that is read
when the `entraid.*` one holds no value.

Six things are worth knowing before the first login:

* **`entraid.state.ttl` has to be positive.** A state that expires immediately is dropped before
  the user can finish signing in at Microsoft, and the callback then reports only "could not
  validate state", naming neither this setting nor the reason — no login on the server can
  succeed. A non-positive value is therefore refused: the default of 3600 seconds is used instead
  and a warning naming the key is logged.
* **`form_post` needs HTTPS.** Fess ships `tomcat.sameSiteCookies = lax`, and a Lax cookie is not
  sent on the cross-site POST that `form_post` produces, so the callback arrives without
  `JSESSIONID` and the login loops. Selecting `form_post` therefore also means setting
  `tomcat.sameSiteCookies = none`, and a `None` cookie requires the `Secure` attribute — so Fess
  has to be served over HTTPS.
* **A crawler has to write the object ID.** The user-level permission this plugin grants is built
  from the `oid` claim of the ID token, which is how Microsoft Graph names a user. A document ACL
  that names the user any other way is not matched.
* **`User.Read` is not optional.** Memberships are read from `/me/memberOf`, which
  `Group.Read.All` does not authorize. Grant `User.Read` (and `GroupMember.Read.All`, or
  `Group.Read.All` / `Directory.Read.All`, for the parent-group walk) on the app registration.
* **The user name is used exactly as Entra ID sends it.** One that contains a control character
  (a line break, a TAB, `U+0085`, and the like, or `U+2028` / `U+2029`) or an invisible format
  character (Unicode category `Cf`: `U+202E`, the zero-width space, `U+FEFF`, the soft
  hyphen, the tag characters, and the like) is not rewritten: the login is refused, with one warning
  that names the character and its position and not the value. The zero-width non-joiner and joiner
  (`U+200C`, `U+200D`), which some scripts need to spell a word, are accepted.
* **A group's mail address also grants its local part.** With the default
  `entraid.permission.fields=mail` and `entraid.use.ds=true`, the local part of the address becomes a
  permission. Whoever creates a Microsoft 365 group chooses that address, so it can equal the name of
  another group in a document ACL. Restrict who can create groups in the tenant, or set
  `entraid.use.ds=false`, which also drops the local part of the user's name.

See the [Entra ID SSO documentation](https://fess.codelibs.org/stable/config/sso-entraid.html)
for the app registration itself.

## Version

| Fess | Plugin |
| --- | --- |
| 15.11.x | 15.11.x |

Match the minor version. Installing this plugin into Fess 15.8 or earlier breaks SSO with a 500:
those versions register `entraidAuthenticator` in their own `fess_sso++.xml`, and a second
registration under the same name from this plugin makes `getComponent()` fail with
`TooManyRegistrationComponentException`.

## How it plugs in

Nothing here is wired by class name from Fess. The plugin ships one additive LastaDi file that
Fess merges from every jar on the class path:

* `fess_sso++.xml` registers `entraidAuthenticator`. `SsoManager.getAuthenticator()` resolves an
  authenticator as `<sso.type>Authenticator`, so the component name is what makes
  `sso.type=entraid` resolve. It is a singleton, because the authenticator registers that
  instance with `ssoManager` from its `init()`.

When Fess keeps its HTTP sessions in OpenSearch (`FESS_SESSION_STORE=opensearch`), the plugin also
registers the logged-in user and the state of the authorization requests with the session store, so a
login started on one node can end on another and a logged-in user is known to every node. No token and
no client secret is stored. Run the same plugins on every node: the stored format depends on the
registered classes, and a node with a different set does not read the sessions of the others. This needs
the plugin 15.10 on every node. Adding or removing an SSO plugin changes that set, so it invalidates the
stored sessions: users log in again. A user restored on another node keeps the memberships resolved at
login but cannot call Microsoft Graph from there, because the tokens stay with the node that handled the
login.

A user is shared only once the resolution of their group and role memberships has finished. Microsoft
Graph is asked on a background thread after the login; until it has answered, or the resolution has
failed, the memberships are `PENDING` and the user is not written to the store: the session is saved
without the user, and Fess logs a warning, once per node, that the session attribute holding the user is
not shared between nodes, naming `PENDING` as the reason. The node that handled the login keeps the user
and writes the session to the store as soon as the resolution has finished, whether it succeeded or
failed, without waiting for another request of that session. Until then, for as long as the Microsoft
Graph calls of the resolution take, every other node sees the session as not logged in, so with
round-robin load balancing the first request after the login (the page the login redirects to) can land
on another node and be served as anonymous. Configure session affinity (sticky sessions on the
`JSESSIONID` cookie) on the load balancer so that the requests of a session reach the node that logged
it in; the store then lets another node take over the session when that node is gone.

The `SsoAuthenticator` interface, `SsoManager`, `SsoAction` and the SSO section of the
administration screen remain in Fess; only this authenticator, the credential it hands to
`FessLoginAssist`, and the libraries they compile against ship here. MSAL4J and the Nimbus SDK
are shaded in without relocation: MSAL4J reads its own class names out of configuration and
resource files, and both this jar and MSAL4J name the Nimbus SDK.
