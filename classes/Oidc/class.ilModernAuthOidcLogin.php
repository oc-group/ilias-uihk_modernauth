<?php

/**
 * This file is part of ModernAuth Plugin for ILIAS,
 * developed by OC Open Consulting to bring modern authentication to ILIAS:
 * OAuth2 (XOAUTH2) mail transport and OpenID Connect login with ECDSA tokens.
 *
 * @author Dienifer Mendonca <dienifer@oc-group.eu>
 * @author Vincenzo Padula <vincenzo@oc-group.eu>
 * @copyright 2026 OC Open Consulting SB Srl
 * @license http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

declare(strict_types=1);

/**
 * Entry point of oidclogin.php, for both the start of the login and the
 * identity provider callback. Runs after ILIAS has been initialised.
 */
class ilModernAuthOidcLogin
{
    /** @var \ILIAS\DI\Container */
    private \ILIAS\DI\Container $dic;

    /** @var \ilLogger */
    private \ilLogger $logger;

    /**
     * @param \ILIAS\DI\Container $dic
     * @return void
     */
    public function __construct(\ILIAS\DI\Container $dic)
    {
        $this->dic = $dic;
        $this->logger = $dic->logger()->root();
    }

    /**
     * @return void
     */
    public function run(): void
    {
        $this->dic->ctrl()->setTargetScript("ilias.php");

        $plugin = $this->getActivePlugin();
        if ($plugin === null) {
            // A deactivated plugin must not authenticate anyone. The generic
            // failure of any refused login is shown, with no hint about why.
            $this->logger->warning("ModernAuth OIDC: login refused because the plugin is not active");
            $this->failWith($this->getFailureReason());
            return;
        }

        if (!(new ilModernAuthOidcSettings($plugin->getSettings()))->isEnabled()) {
            $this->logger->warning("ModernAuth OIDC: login refused because the interception is not enabled");
            $this->failWith($this->getFailureReason());
            return;
        }

        if (!$this->isCoreActive()) {
            $this->logger->warning("ModernAuth OIDC: login refused because core OpenID Connect is not active");
            $this->failWith($this->getFailureReason());
            return;
        }

        $problems = $this->contractProblems();
        if ($problems !== []) {
            $this->logger->error(
                "ModernAuth OIDC: core OpenID Connect client (jumbojett) is incompatible: "
                . implode("; ", $problems) . ". Check for an update of ModernAuth"
            );
            $this->failWith($this->getFailureReason());
            return;
        }

        [$status, $target] = $this->authenticateAtProvider();

        if ($status->getStatus() === ilAuthStatus::STATUS_AUTHENTICATED) {
            $is_valid = preg_match(ilModernAuthOidcSettings::TARGET_PATTERN, $target) === 1;
            $this->redirectToStart($is_valid ? $target : "");
            return;
        }

        if ($status->getTranslatedReason() !== "") {
            $this->failWith($status->getTranslatedReason());
            return;
        }

        $this->failWith($this->getFailureReason($status->getReason()));
    }

    /**
     * @return ilModernAuthPlugin
     */
    protected function resolvePlugin(): ilModernAuthPlugin
    {
        return ilModernAuthPlugin::getInstance();
    }

    /**
     * @return bool
     */
    protected function isCoreActive(): bool
    {
        return ilModernAuthOidcSettings::isCoreActive();
    }

    /**
     * @return string[] empty when the jumbojett client is compatible
     */
    protected function contractProblems(): array
    {
        return ilModernAuthJumbojettContract::getProblems();
    }

    /**
     * Runs the core authentication frontend with the plugin provider.
     *
     * @return array{0: ilAuthStatus, 1: string} status and redirection target
     */
    protected function authenticateAtProvider(): array
    {
        $credentials = new ilAuthFrontendCredentialsOpenIdConnect();
        $credentials->initFromRequest();

        $status = ilAuthStatus::getInstance();
        $factory = new ilAuthFrontendFactory();
        $factory->setContext(ilAuthFrontendFactory::CONTEXT_STANDARD_FORM);
        $frontend = $factory->getFrontend(
            $this->dic["ilAuthSession"],
            $status,
            $credentials,
            [new ilModernAuthOidcAuthProvider($credentials)]
        );
        $frontend->authenticate();

        return [$status, (string) $credentials->getRedirectionTarget()];
    }

    /**
     * @param string $target
     * @return void
     */
    protected function redirectToStart(string $target): void
    {
        ilInitialisation::redirectToStartingPage($target);
    }

    /**
     * @return ilModernAuthPlugin|null null if not installed or not active
     */
    private function getActivePlugin(): ?ilModernAuthPlugin
    {
        try {
            $plugin = $this->resolvePlugin();

            return $plugin->isActive() ? $plugin : null;
        } catch (\Throwable $e) {
            $this->logger->warning("ModernAuth OIDC: plugin state could not be read - " . $e->getMessage());

            return null;
        }
    }

    /**
     * @param string $reason language key of the "auth" module
     * @return string
     */
    private function getFailureReason(string $reason = ""): string
    {
        $this->dic->language()->loadLanguageModule("auth");

        return $this->dic->language()->txt($reason !== "" ? $reason : "err_wrong_login");
    }

    /**
     * @param string $text
     * @return void
     */
    private function failWith(string $text): void
    {
        $this->dic->ui()->mainTemplate()->setOnScreenMessage("failure", $text, true);
        $this->redirectToLogin();
    }

    /**
     * @return void
     */
    private function redirectToLogin(): void
    {
        $this->dic->ctrl()->redirectByClass(ilStartUpGUI::class, "showLoginPage");
    }
}
