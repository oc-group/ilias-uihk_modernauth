<?php

/**
 * This file is part of ModernAuth Plugin for ILIAS,
 * developed by OC Open Consulting to bring modern authentication to ILIAS:
 * OAuth2 (XOAUTH2) mail transport and OpenID Connect login with ECDSA tokens.
 *
 * @author Vincenzo Padula <vincenzo@oc-group.eu>
 * @copyright 2026 OC Open Consulting SB Srl
 * @license http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

declare(strict_types=1);

namespace ModernAuth\Tests\Oidc;

use Jumbojett\OpenIDConnectClientException;
use ModernAuth\Tests\PluginTestCase;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;

require_once __DIR__ . "/../PluginTestCase.php";
require_once __DIR__ . "/FakeUserSync.php";

/**
 * The provider with the core settings, the OpenID Connect client and the
 * core account calls replaced: what a login does with the claims, and how
 * the client is configured.
 */
class OidcAuthProviderTest extends PluginTestCase
{
    /** @var string */
    private const SESSION_ID_TOKEN = "oidc_auth_idtoken";

    /** @var \ilOpenIdConnectSettings&MockObject */
    private \ilOpenIdConnectSettings $settings;

    /** @var \ilModernAuthEcdsaOidcClient&MockObject */
    private \ilModernAuthEcdsaOidcClient $client;

    /** @var \ilModernAuthOidcAuthProvider&object{client_requests: list<array{string, string, string}>, lookups: list<string>, sync: FakeUserSync|null}|null the last provider built */
    private ?\ilModernAuthOidcAuthProvider $provider = null;

    /** @var string|null internal login the account lookup finds */
    private ?string $account = null;

    /** @var array<string, string> plugin settings the provider reads */
    private array $plugin_values = [];

    /** @var \ilSetting|null the plugin store handed to the provider */
    private ?\ilSetting $plugin_store = null;

    /** @var array<string, string> the core "oidc" settings module */
    private array $core_values = [];

    /** @var int what the core settings return as logout scope */
    private int $logout_scope = \ilOpenIdConnectSettings::LOGOUT_SCOPE_LOCAL;

    /**
     * @return void
     */
    protected function setUp(): void
    {
        parent::setUp();

        $this->provider = null;
        $this->account = null;
        $this->plugin_values = [];
        $this->core_values = [];
        $this->logout_scope = \ilOpenIdConnectSettings::LOGOUT_SCOPE_LOCAL;

        $this->settings = $this->createMock(\ilOpenIdConnectSettings::class);
        $this->settings->method("getUidField")->willReturn("sub");
        $this->settings->method("getProvider")->willReturn("https://idp.example/oidc");
        $this->settings->method("getClientId")->willReturn("client-1");
        $this->settings->method("getSecret")->willReturn("s3cret");
        $this->settings->method("getAllScopes")->willReturn(["openid", "email", "profile"]);
        $this->settings->method("getLoginPromptType")->willReturn(\ilOpenIdConnectSettings::LOGIN_STANDARD);
        $this->settings->method("getLogoutScope")->willReturnCallback(fn (): int => $this->logout_scope);

        $this->client = $this->createMock(\ilModernAuthEcdsaOidcClient::class);
        $this->installPlugin();
    }

    // ---- handleUpdate(), through doAuthentication() ----------------------------------------

    /**
     * @return array<string, array{mixed}>
     */
    public static function invalidClaims(): array
    {
        return [
            "null" => [null],
            "string" => ["alice"],
            "array" => [["sub" => "alice"]],
            "false" => [false],
        ];
    }

    /**
     * @param mixed $claims
     * @return void
     */
    #[DataProvider("invalidClaims")]
    public function testFailsWhenTheClaimsAreNotAnObject(mixed $claims): void
    {
        $status = $this->authenticate($claims);

        $this->assertFailed($status, "err_wrong_login");
        $this->assertTrue($this->log->hasErrorThatContains("received invalid user credentials"));
        $this->assertSame([], $this->provider->lookups);
    }

    /**
     * @return array<string, array{\stdClass}>
     */
    public static function claimsWithoutUsableUid(): array
    {
        return [
            "no uid claim" => [(object) ["email" => "alice@example.org"]],
            "empty uid" => [(object) ["sub" => ""]],
            "uid is a number" => [(object) ["sub" => 42]],
            "uid is null" => [(object) ["sub" => null]],
            "uid is an array" => [(object) ["sub" => ["alice"]]],
        ];
    }

    /**
     * @param \stdClass $claims
     * @return void
     */
    #[DataProvider("claimsWithoutUsableUid")]
    public function testFailsWhenTheUidClaimIsMissingOrEmpty(\stdClass $claims): void
    {
        $status = $this->authenticate($claims);

        $this->assertFailed($status, "err_wrong_login");
        $this->assertTrue($this->log->hasErrorThatContains("no usable external account"));
        $this->assertSame([], $this->provider->lookups);
        $this->assertNull($this->provider->sync);
    }

    /**
     * @return void
     */
    public function testReadsTheExternalAccountFromTheConfiguredClaim(): void
    {
        $settings = $this->createMock(\ilOpenIdConnectSettings::class);
        $settings->method("getUidField")->willReturn("preferred_username");
        $this->account = "alice";

        $this->authenticate((object) ["sub" => "ignored", "preferred_username" => "alice@idp"], $settings);

        $this->assertSame(["alice@idp"], $this->provider->lookups);
    }

    /**
     * @return void
     */
    public function testAuthenticatesAsTheExistingAccount(): void
    {
        $this->account = "alice";

        $status = $this->authenticate((object) ["sub" => "ext-alice"], null, 42);

        $this->assertSame(\ilAuthStatus::STATUS_AUTHENTICATED, $status->getStatus());
        $this->assertSame(42, $status->getAuthenticatedUserId());
        $this->assertSame(["ext-alice"], $this->provider->lookups);
        $this->assertNotNull($this->provider->sync);
        $this->assertSame("ext-alice", $this->provider->sync->external);
        $this->assertSame("alice", $this->provider->sync->internal);
        $this->assertTrue($this->provider->sync->updated);
        $this->assertFalse($this->provider->sync->created);
    }

    /**
     * @return void
     */
    public function testRemembersTheExternalAuthModeInTheSession(): void
    {
        $this->account = "alice";

        $this->authenticate((object) ["sub" => "ext-alice"], null, 42);

        $this->assertSame(\ilAuthUtils::AUTH_OPENID_CONNECT, $_SESSION["used_external_auth_mode"]);
    }

    /**
     * @return void
     */
    public function testFailsAndCreatesNothingForAnUnknownAccountWhileSyncIsOff(): void
    {
        $this->settings->method("isSyncAllowed")->willReturn(false);

        $status = $this->authenticate((object) ["sub" => "ext-new"]);

        $this->assertFailed($status, "err_wrong_login");
        $this->assertNotNull($this->provider->sync);
        $this->assertSame("", $this->provider->sync->internal);
        $this->assertFalse($this->provider->sync->updated);
        $this->assertFalse($this->provider->sync->created);
        $this->assertSame(0, $status->getAuthenticatedUserId());
        $this->assertArrayNotHasKey("used_external_auth_mode", $_SESSION);
    }

    /**
     * @return void
     */
    public function testCreatesTheAccountForAnUnknownUserWhileSyncIsOn(): void
    {
        $this->settings->method("isSyncAllowed")->willReturn(true);

        $status = $this->authenticate((object) ["sub" => "ext-new"], null, 77);

        $this->assertSame(\ilAuthStatus::STATUS_AUTHENTICATED, $status->getStatus());
        $this->assertSame(77, $status->getAuthenticatedUserId());
        $this->assertNotNull($this->provider->sync);
        $this->assertSame("ext-new", $this->provider->sync->external);
        $this->assertSame("", $this->provider->sync->internal);
        $this->assertTrue($this->provider->sync->updated);
        $this->assertTrue($this->provider->sync->created);
        $this->assertSame(\ilAuthUtils::AUTH_OPENID_CONNECT, $_SESSION["used_external_auth_mode"]);
    }

    // ---- doAuthentication() ----------------------------------------------------------------

    /**
     * @return array<string, array{string}>
     */
    public static function clientFailures(): array
    {
        return [
            "signature" => ["Unable to verify signature"],
            "claims" => ["Unable to verify JWT claims"],
        ];
    }

    /**
     * @param string $message
     * @return void
     */
    #[DataProvider("clientFailures")]
    public function testFailsWithoutASessionWhenTheClientRejectsTheToken(string $message): void
    {
        $this->logout_scope = \ilOpenIdConnectSettings::LOGOUT_SCOPE_GLOBAL;
        $this->client->method("authenticate")->willThrowException(new OpenIDConnectClientException($message));

        $status = $this->makeStatus();
        $result = $this->makeProvider()->doAuthentication($status);

        $this->assertFalse($result);
        $this->assertSame(\ilAuthStatus::STATUS_AUTHENTICATION_FAILED, $status->getStatus());
        $this->assertSame("txt:auth_oidc_failed", $status->getTranslatedReason());
        $this->assertSame(0, $status->getAuthenticatedUserId());
        $this->assertTrue($this->log->hasWarningThatContains("ModernAuth OIDC login failed: " . $message));
        $this->assertArrayNotHasKey(self::SESSION_ID_TOKEN, $_SESSION);
        $this->assertArrayNotHasKey("used_external_auth_mode", $_SESSION);
        $this->assertNull($this->provider->sync);
    }

    /**
     * @return void
     */
    public function testFailsWhenTheVerifiedClaimsCannotBeRead(): void
    {
        $this->client->method("getVerifiedClaims")->willThrowException(new \RuntimeException("no claims"));

        $status = $this->makeStatus();

        $this->assertFalse($this->makeProvider()->doAuthentication($status));
        $this->assertSame(\ilAuthStatus::STATUS_AUTHENTICATION_FAILED, $status->getStatus());
        $this->assertTrue($this->log->hasWarningThatContains("no claims"));
    }

    /**
     * @return void
     */
    public function testBuildsTheClientFromTheCoreSettings(): void
    {
        $this->authenticate(null);

        $this->assertSame([["https://idp.example/oidc", "client-1", "s3cret"]], $this->provider->client_requests);
    }

    /**
     * @return void
     */
    public function testConfiguresTheClientWithTheRedirectUriPkceAndCoreScopes(): void
    {
        $this->client->expects($this->once())->method("setCodeChallengeMethod")->with("S256");
        $this->client->expects($this->once())->method("setRedirectURL")
            ->with(ILIAS_HTTP_PATH . "/" . self::PLUGIN_DIRECTORY . "/oidclogin.php");
        $this->client->expects($this->once())->method("addScope")->with(["email", "profile"]);
        $this->client->expects($this->never())->method("addAuthParam");
        $this->client->expects($this->never())->method("setHttpProxy");
        $this->client->expects($this->never())->method("setWellKnownConfigParameters");

        $this->authenticate(null);
    }

    /**
     * @return void
     */
    public function testAddsTheClientIdToTheScopesWhenSwitchedOn(): void
    {
        $this->plugin_values = ["oidc_scope_client_id" => "1"];
        $this->client->expects($this->once())->method("addScope")->with(["email", "profile", "client-1"]);

        $this->authenticate(null);
    }

    /**
     * @return void
     */
    public function testDoesNotAddTheClientIdTwice(): void
    {
        $settings = $this->createMock(\ilOpenIdConnectSettings::class);
        $settings->method("getClientId")->willReturn("client-1");
        $settings->method("getAllScopes")->willReturn(["openid", "client-1", "email"]);
        $this->plugin_values = ["oidc_scope_client_id" => "1"];
        $this->client->expects($this->once())->method("addScope")->with(["client-1", "email"]);

        $this->authenticate(null, $settings);
    }

    /**
     * @return void
     */
    public function testSendsTheDiscoveryParametersOnlyToTheDiscoveryBucket(): void
    {
        $this->plugin_values = ["oidc_wellknown_params" => '{"ui_locales":"it","authLogin":"aad"}'];
        $this->client->expects($this->once())->method("setWellKnownConfigParameters")
            ->with(["ui_locales" => "it", "authLogin" => "aad"]);
        $this->client->expects($this->never())->method("addAuthParam");

        $this->authenticate(null);
    }

    /**
     * @return void
     */
    public function testImportsTheCoreParametersOnTheFirstLogin(): void
    {
        $this->core_values = ["wellknown_params" => '{"authLogin":"aad"}'];
        $this->client->expects($this->once())->method("setWellKnownConfigParameters")->with(["authLogin" => "aad"]);

        $this->authenticate(null);

        $this->assertSame("1", $this->plugin_store->get("oidc_wellknown_imported"));
    }

    /**
     * @return void
     */
    public function testAsksForLoginWhenTheCorePromptIsEnforced(): void
    {
        $settings = $this->createMock(\ilOpenIdConnectSettings::class);
        $settings->method("getLoginPromptType")->willReturn(\ilOpenIdConnectSettings::LOGIN_ENFORCE);
        $this->client->expects($this->once())->method("addAuthParam")->with(["prompt" => "login"]);

        $this->authenticate(null, $settings);
    }

    /**
     * @return void
     */
    public function testSendsTheAuthorizationParametersOnlyToTheAuthorizationBucket(): void
    {
        $this->plugin_values = ["oidc_authorize_params" => '{"authLogin":"aad"}'];
        $this->client->expects($this->once())->method("addAuthParam")->with(["authLogin" => "aad"]);
        $this->client->expects($this->never())->method("setWellKnownConfigParameters");

        $this->authenticate(null);
    }

    /**
     * @return void
     */
    public function testKeepsTheTwoParameterListsApart(): void
    {
        $this->plugin_values = [
            "oidc_wellknown_params" => '{"ui_locales":"it"}',
            "oidc_authorize_params" => '{"authLogin":"aad"}',
        ];
        $this->client->expects($this->once())->method("setWellKnownConfigParameters")->with(["ui_locales" => "it"]);
        $this->client->expects($this->once())->method("addAuthParam")->with(["authLogin" => "aad"]);

        $this->authenticate(null);
    }

    /**
     * @return void
     */
    public function testAnEmptyAuthorizationListAddsNoAuthParam(): void
    {
        $this->plugin_values = ["oidc_authorize_params" => "{}"];
        $this->client->expects($this->never())->method("addAuthParam");

        $this->authenticate(null);
    }

    /**
     * @return void
     */
    public function testAStoredListWithAProtocolNameReachesNoRequest(): void
    {
        $this->plugin_values = ["oidc_authorize_params" => '{"authLogin":"aad","Redirect_URI":"https://evil.example"}'];
        $this->client->expects($this->never())->method("addAuthParam");

        $this->authenticate(null);
    }

    /**
     * @return void
     */
    public function testTheAuthorizationListFollowsTheEnforcedLoginPrompt(): void
    {
        $settings = $this->createMock(\ilOpenIdConnectSettings::class);
        $settings->method("getLoginPromptType")->willReturn(\ilOpenIdConnectSettings::LOGIN_ENFORCE);
        $this->plugin_values = ["oidc_authorize_params" => '{"authLogin":"aad"}'];
        $calls = [];
        $this->client->expects($this->exactly(2))->method("addAuthParam")
            ->willReturnCallback(static function (array $param) use (&$calls): void {
                $calls[] = $param;
            });

        $this->authenticate(null, $settings);

        $this->assertSame([["prompt" => "login"], ["authLogin" => "aad"]], $calls);
    }

    /**
     * The client merges the addAuthParam() calls in order with
     * array_merge(), so the later call wins: a prompt of the authorization
     * list overrides the enforced core prompt.
     *
     * @return void
     */
    public function testAPromptOfTheAuthorizationListOverridesTheCorePrompt(): void
    {
        $settings = $this->createMock(\ilOpenIdConnectSettings::class);
        $settings->method("getLoginPromptType")->willReturn(\ilOpenIdConnectSettings::LOGIN_ENFORCE);
        $this->plugin_values = ["oidc_authorize_params" => '{"prompt":"select_account"}'];
        $merged = [];
        $this->client->expects($this->exactly(2))->method("addAuthParam")
            ->willReturnCallback(static function (array $param) use (&$merged): void {
                $merged = array_merge($merged, $param);
            });

        $this->authenticate(null, $settings);

        $this->assertSame(["prompt" => "select_account"], $merged);
    }

    /**
     * @return void
     */
    public function testUsesTheCoreProxySettings(): void
    {
        $this->setService("ilSetting", $this->makeSettings([
            "proxy_status" => "1",
            "proxy_host" => "proxy.example",
            "proxy_port" => "3128",
        ]));
        $this->client->expects($this->once())->method("setHttpProxy")->with("proxy.example:3128");

        $this->authenticate(null);
    }

    /**
     * @return void
     */
    public function testStoresTheIdTokenOnlyForTheGlobalLogoutScope(): void
    {
        $this->logout_scope = \ilOpenIdConnectSettings::LOGOUT_SCOPE_GLOBAL;
        $this->account = "alice";

        $status = $this->authenticate((object) ["sub" => "ext-alice"], null, 42);

        $this->assertSame(\ilAuthStatus::STATUS_AUTHENTICATED, $status->getStatus());
        $this->assertSame("id-token-1", $_SESSION[self::SESSION_ID_TOKEN]);
    }

    /**
     * @return void
     */
    public function testKeepsTheIdTokenOutOfTheSessionForTheLocalLogoutScope(): void
    {
        $this->account = "alice";

        $status = $this->authenticate((object) ["sub" => "ext-alice"], null, 42);

        $this->assertSame(\ilAuthStatus::STATUS_AUTHENTICATED, $status->getStatus());
        $this->assertArrayNotHasKey(self::SESSION_ID_TOKEN, $_SESSION);
    }

    /**
     * @return void
     */
    public function testKeepsTheIdTokenOutOfTheSessionWhenTheLoginFailsEvenIfGlobal(): void
    {
        $this->logout_scope = \ilOpenIdConnectSettings::LOGOUT_SCOPE_GLOBAL;
        $this->settings->method("isSyncAllowed")->willReturn(false);

        $status = $this->authenticate((object) ["sub" => "ext-new"]);

        $this->assertSame(\ilAuthStatus::STATUS_AUTHENTICATION_FAILED, $status->getStatus());
        $this->assertArrayNotHasKey(self::SESSION_ID_TOKEN, $_SESSION);
    }

    /**
     * @return void
     */
    public function testReturnsWhetherTheUserIsAuthenticated(): void
    {
        $this->account = "alice";
        $this->client->method("getVerifiedClaims")->willReturn((object) ["sub" => "ext-alice"]);
        $this->client->method("getIdToken")->willReturn("id-token-1");

        $this->assertTrue($this->makeProvider(null, 42)->doAuthentication($this->makeStatus()));
    }

    // ---- helpers ---------------------------------------------------------------------------

    /**
     * Runs a login whose verified claims are the given value.
     *
     * @param mixed $claims
     * @param \ilOpenIdConnectSettings|null $settings replaces the default core settings
     * @param int $user_id the id the sync reports for the account
     * @return \ilAuthStatus
     */
    private function authenticate(mixed $claims, ?\ilOpenIdConnectSettings $settings = null, int $user_id = 1): \ilAuthStatus
    {
        $this->client->method("getVerifiedClaims")->willReturn($claims);
        $this->client->method("getIdToken")->willReturn("id-token-1");

        $status = $this->makeStatus();
        $this->makeProvider($settings, $user_id)->doAuthentication($status);

        return $status;
    }

    /**
     * Builds the provider, with the given settings as the core settings
     * singleton, as a subclass that overrides the protected methods
     * wrapping static core calls and records what it was asked in public
     * properties.
     *
     * @param \ilOpenIdConnectSettings|null $settings
     * @param int $user_id
     * @return \ilModernAuthOidcAuthProvider
     */
    private function makeProvider(?\ilOpenIdConnectSettings $settings = null, int $user_id = 1): \ilModernAuthOidcAuthProvider
    {
        $this->setOidcSettingsInstance($settings ?? $this->settings);
        $this->plugin_store = $this->makeSettings($this->plugin_values);
        $this->provider = new class (
            $this->createStub(\ilAuthCredentials::class),
            $settings ?? $this->settings,
            $this->client,
            $this->account,
            $user_id,
            new \ilModernAuthOidcSettings(
                $this->plugin_store,
                $this->makeSettings($this->core_values)
            )
        ) extends \ilModernAuthOidcAuthProvider {
            /** @var list<array{string, string, string}> arguments of createClient() */
            public array $client_requests = [];

            /** @var list<string> external accounts looked up */
            public array $lookups = [];

            /** @var FakeUserSync|null the sync built, if one was */
            public ?FakeUserSync $sync = null;

            /**
             * @param \ilAuthCredentials $credentials
             * @param \ilOpenIdConnectSettings $core_settings
             * @param \ilModernAuthEcdsaOidcClient $client
             * @param string|null $account internal login the lookup finds
             * @param int $user_id id the sync reports
             */
            public function __construct(
                \ilAuthCredentials $credentials,
                private \ilOpenIdConnectSettings $core_settings,
                private \ilModernAuthEcdsaOidcClient $client,
                private ?string $account,
                private int $user_id,
                private \ilModernAuthOidcSettings $plugin_settings
            ) {
                parent::__construct($credentials);
            }

            /** Records the request and returns the prepared client. */
            protected function createClient(string $provider, string $client_id, string $secret): \ilModernAuthEcdsaOidcClient
            {
                $this->client_requests[] = [$provider, $client_id, $secret];

                return $this->client;
            }

            /** Returns the settings of the test, with an in memory core store. */
            protected function createPluginSettings(): \ilModernAuthOidcSettings
            {
                return $this->plugin_settings;
            }

            /** Records the lookup and returns the prepared account. */
            protected function findAccount(string $external): ?string
            {
                $this->lookups[] = $external;

                return $this->account;
            }

            /** Builds the fake user sync instead of the core one. */
            protected function createUserSync(\stdClass $user_info): \ilOpenIdConnectUserSync
            {
                $this->sync = new FakeUserSync($this->core_settings, $this->user_id);

                return $this->sync;
            }
        };

        return $this->provider;
    }

    /**
     * @param \ilAuthStatus $status
     * @param string $reason language key
     * @return void
     */
    private function assertFailed(\ilAuthStatus $status, string $reason): void
    {
        $this->assertSame(\ilAuthStatus::STATUS_AUTHENTICATION_FAILED, $status->getStatus());
        $this->assertSame("txt:" . $reason, $status->getTranslatedReason());
        $this->assertSame(0, $status->getAuthenticatedUserId());
        $this->assertArrayNotHasKey(self::SESSION_ID_TOKEN, $_SESSION);
    }
}
