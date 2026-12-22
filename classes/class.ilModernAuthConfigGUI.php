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

use ILIAS\UI\Component\Component;
use ILIAS\UI\Component\Panel\Sub;

/**
 * Plugin configuration GUI class. Reachable only through
 * ilObjComponentSettingsGUI, which already enforces admin access. No
 * separate RBAC check is needed here or in testSend().
 *
 * @ilCtrl_isCalledBy ilModernAuthConfigGUI: ilObjComponentSettingsGUI
 */
class ilModernAuthConfigGUI extends ilPluginConfigGUI implements ilCtrlSecurityInterface
{
    /** @var string */
    public const CMD_CONFIGURE = "configure";

    /** @var string */
    public const CMD_SAVE = "save";

    /** @var string */
    public const CMD_TEST_SEND = "testSend";

    /** @var string */
    public const CMD_SELF_CHECK = "selfCheck";

    /** @var string */
    public const TAB_CONFIGURE = "configuration";

    /** @var string write-only client secret placeholder, see populateConfigForm()/save() */
    private const SECRET_PLACEHOLDER = "********************";

    /** @var ilCtrlInterface */
    protected ilCtrlInterface $ctrl;

    /** @var ilGlobalTemplateInterface */
    protected ilGlobalTemplateInterface $tpl;

    /** @var ilLanguage */
    protected ilLanguage $lng;

    /** @var ilTabsGUI */
    protected ilTabsGUI $tabs;

    /** @var ilSetting */
    protected ilSetting $settings;

    /** @var ilMailMimeSenderSystem */
    protected ilMailMimeSenderSystem $mail_sender_system;

    /** @var ilModernAuthPlugin */
    protected ilModernAuthPlugin $plugin;

    /** @var ilModernAuthOidcSettings */
    protected ilModernAuthOidcSettings $oidc_settings;

    /** @var ilLogger */
    protected ilLogger $logger;

    /**
     * @return void
     */
    public function __construct()
    {
        global $DIC;

        $this->ctrl = $DIC->ctrl();
        $this->tpl = $DIC->ui()->mainTemplate();
        $this->lng = $DIC->language();
        $this->tabs = $DIC->tabs();
        $this->logger = $DIC->logger()->root();
        $this->mail_sender_system = $DIC->mail()->mime()->senderFactory()->system();

        $this->plugin = ilModernAuthPlugin::getInstance();
        $this->settings = $this->plugin->getSettings();
        $this->oidc_settings = new ilModernAuthOidcSettings($this->settings);
    }

    /**
     * Handles commands.
     *
     * @param string $cmd
     * @throws ilException if command is not known
     * @return void
     */
    public function performCommand(string $cmd): void
    {
        $this->setTabAndTitle();

        switch ($cmd) {
            case self::CMD_CONFIGURE:
            case self::CMD_SAVE:
            case self::CMD_TEST_SEND:
            case self::CMD_SELF_CHECK:
                $this->$cmd();
                break;

            default:
                throw new ilException("Unknown command: '$cmd'");
        }
    }

    /**
     * Commands that change state or start outbound requests must never run
     * without a valid token. All three arrive as a POST of the config form,
     * but the declaration covers the GET case too: a GET naming one of
     * them is refused by ilCtrl when it names this class, and by the
     * command itself otherwise (isWriteRequestAllowed()).
     *
     * @return string[]
     */
    public function getUnsafeGetCommands(): array
    {
        return [self::CMD_SAVE, self::CMD_TEST_SEND, self::CMD_SELF_CHECK];
    }

    /**
     * No form command is exempt from the token check.
     *
     * @return string[]
     */
    public function getSafePostCommands(): array
    {
        return [];
    }

    /**
     * Adds the configuration tabs and sets the plugin-specific
     * title, from performCommand() rather than an addTabs() hook.
     *
     * @return void
     */
    private function setTabAndTitle(): void
    {
        $this->tabs->addTab(
            self::TAB_CONFIGURE,
            $this->plugin->txt("tab_" . self::CMD_CONFIGURE),
            $this->ctrl->getLinkTarget($this, self::CMD_CONFIGURE)
        );
        $this->tabs->activateTab(self::TAB_CONFIGURE);

        $this->tpl->setTitle(
            $this->plugin->txt("plugin_title") . ": " . $this->plugin->txt("tab_" . self::CMD_CONFIGURE),
            false
        );
        $this->tpl->setDescription($this->plugin->txt("plugin_description"));
    }

    /**
     * @return void
     */
    public function configure(): void
    {
        $this->showConfigure("");
    }

    /**
     * @param string $before HTML shown above the form
     * @return void
     */
    protected function showConfigure(string $before): void
    {
        $form = $this->initConfigForm();
        $this->populateConfigForm($form);

        $this->addSystemSenderMismatchWarning();

        $this->tpl->setContent($before . $form->getHTML());
    }

    /**
     * Runs the self check of the OpenID Connect login and shows its
     * result above the configuration form. A POST with the session
     * token, because it makes the server send requests. It uses the
     * saved settings, not the values typed into the form.
     *
     * @return void
     */
    public function selfCheck(): void
    {
        global $DIC;

        if (!$this->isWriteRequestAllowed()) {
            $this->refuseWriteRequest();
            return;
        }

        $results = $this->createSelfCheck()->run();
        foreach ($results as $result) {
            $this->logger->info(sprintf(
                "ModernAuth self check: %s %s (%s)",
                $result["check"],
                $result["status"],
                $result["detail"]
            ));
        }

        $this->showConfigure($DIC->ui()->renderer()->render(
            $DIC->ui()->factory()->panel()->standard(
                $this->plugin->txt("selfcheck_title"),
                [
                    ...$this->renderSelfCheck($results),
                    $this->buildHttpsDiagnosis(),
                ]
            )
        ));
    }

    /**
     * @return ilModernAuthOidcSelfCheck
     */
    protected function createSelfCheck(): ilModernAuthOidcSelfCheck
    {
        return new ilModernAuthOidcSelfCheck(
            ilModernAuthOidcSelfCheck::buildLoginUrl(ILIAS_HTTP_PATH, CLIENT_ID),
            ilModernAuthOidcSettings::getEndpointPath(),
            ilOpenIdConnectSettings::getInstance()->getProvider(),
            $this->oidc_settings->getWellKnownParams(),
            ilModernAuthOidcSettings::getHttpProxy(),
            $this->oidc_settings->isEnabled()
        );
    }

    /**
     * The lines of the check result and the redirect URI, as KS
     * components. Values are escaped.
     *
     * @param list<array{
     *     check: string, status: string, detail: string, args: list<string>
     * }> $results
     * @return list<Component>
     */
    protected function renderSelfCheck(array $results): array
    {
        global $DIC;

        $factory = $DIC->ui()->factory();
        $lines = [];
        foreach ($results as $result) {
            $lines[self::escape($this->plugin->txt("selfcheck_label_" . $result["check"]))] =
                self::escape($this->plugin->txt("selfcheck_status_" . $result["status"]))
                . ": "
                . self::escape(vsprintf(
                    $this->plugin->txt($result["detail"]),
                    $result["args"] === [] ? [""] : $result["args"]
                ));
        }
        $lines[self::escape($this->plugin->txt("selfcheck_label_redirect_uri"))] =
            self::escape(ilModernAuthOidcSettings::getEndpointUrl());

        return [
            $factory->listing()->characteristicValue()->text($lines),
            $factory->messageBox()->info(self::escape($this->plugin->txt("selfcheck_redirect_note"))),
        ];
    }

    /**
     * Why the redirect URI has its scheme: a sub panel with the verdict,
     * the facts ILIAS decides it from and, when the scheme is not right,
     * the ilias.ini.php entries that fix it. Values are escaped.
     *
     * @return Sub
     */
    protected function buildHttpsDiagnosis(): Sub
    {
        global $DIC;

        $diagnosis = ilModernAuthHttpsDiagnosis::fromEnvironment(
            ilModernAuthOidcSettings::getEndpointUrl(),
            $this->oidc_settings->isForceHttps()
        );
        $verdict = $diagnosis->getVerdict();
        $text = self::escape($this->plugin->txt($verdict["key"]));
        $factory = $DIC->ui()->factory();
        $box = match ($verdict["level"]) {
            ilModernAuthHttpsDiagnosis::LEVEL_OK => $factory->messageBox()->success($text),
            ilModernAuthHttpsDiagnosis::LEVEL_WARNING => $factory->messageBox()->failure($text),
            default => $factory->messageBox()->info($text),
        };

        $facts = [];
        foreach ($diagnosis->getFacts() as $fact) {
            $value = $fact["value"];
            if (is_bool($value)) {
                $value = $this->plugin->txt($value ? "https_yes" : "https_no");
            } elseif ($value === null) {
                $value = $this->plugin->txt("https_not_set");
            }
            $facts[self::escape($this->plugin->txt($fact["key"]))] = self::escape($value);
        }

        $content = [$box, $factory->listing()->characteristicValue()->text($facts)];
        if ($verdict["level"] !== ilModernAuthHttpsDiagnosis::LEVEL_OK) {
            $hint = $this->plugin->getTemplate("default/tpl.https_ini_hint.html");
            $hint->setVariable("HINT", self::escape($this->plugin->txt("https_ini_hint")));
            $hint->setVariable("SNIPPET", self::escape(ilModernAuthHttpsDiagnosis::getIniSnippet()));
            $content[] = $factory->legacy()->content($hint->get());
        }

        return $factory->panel()->sub($this->plugin->txt("https_title"), $content);
    }

    /**
     * Warns on the configuration screen when ILIAS's system sender address
     * differs from the configured sending mailbox: the mailbox authenticates
     * the connection, but every outgoing mail still carries the system
     * sender as its From address, and a mismatch is rejected or spam-flagged
     * by providers such as Microsoft 365.
     *
     * @return void
     */
    private function addSystemSenderMismatchWarning(): void
    {
        $configured_mailbox = trim($this->settings->get("ms_sender_upn", ""));
        if ($configured_mailbox === "") {
            return;
        }

        $system_sender = trim($this->mail_sender_system->getFromAddress());

        if ($system_sender === "") {
            $this->tpl->setOnScreenMessage(
                "info",
                sprintf($this->plugin->txt("warn_system_sender_not_set"), self::escape($configured_mailbox)),
                false
            );
            return;
        }

        if (strcasecmp($system_sender, $configured_mailbox) === 0) {
            return;
        }

        $this->tpl->setOnScreenMessage(
            "info",
            sprintf(
                $this->plugin->txt("warn_system_sender_mismatch"),
                self::escape($system_sender),
                self::escape($configured_mailbox)
            ),
            false
        );
    }

    /**
     * Escapes a value before it reaches setOnScreenMessage(), which renders
     * its text unescaped; used here for the mail-server and exception
     * reasons in testSend(), which may embed attacker-influenced text.
     *
     * @param string $value
     * @return string
     */
    private static function escape(string $value): string
    {
        return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, "UTF-8");
    }

    /**
     * Whether the request carries the session's CSRF token. Needed because
     * ilCtrl only enforces the token when the request names a command
     * class, so each state-changing command checks it itself.
     *
     * @return bool
     */
    public static function hasValidToken(): bool
    {
        global $DIC;

        $query = $DIC->http()->wrapper()->query();
        if (!$query->has(ilCtrlInterface::PARAM_CSRF_TOKEN)) {
            return false;
        }

        try {
            $sent = $query->retrieve(
                ilCtrlInterface::PARAM_CSRF_TOKEN,
                $DIC->refinery()->kindlyTo()->string()
            );
        } catch (\Throwable $e) {
            return false;
        }

        return (new ilCtrlTokenRepository())->getToken()->verifyWith($sent);
    }

    /**
     * Whether the request was sent as a POST, which is how the commands
     * that write settings or start outbound requests must arrive.
     *
     * @return bool
     */
    protected function isPostRequest(): bool
    {
        global $DIC;

        return $DIC->http()->request()->getMethod() === "POST";
    }

    /**
     * Whether a command that writes settings or starts outbound requests
     * may run: it must be a POST carrying the session token.
     *
     * @return bool
     */
    private function isWriteRequestAllowed(): bool
    {
        return $this->isPostRequest() && self::hasValidToken();
    }

    /**
     * Refuses a write request with a message and goes back to the
     * configuration screen. The caller returns without any side effect.
     *
     * @return void
     */
    private function refuseWriteRequest(): void
    {
        $this->tpl->setOnScreenMessage("failure", $this->plugin->txt("err_invalid_token"), true);
        $this->ctrl->redirect($this, self::CMD_CONFIGURE);
    }

    /**
     * Sends a real test message using the saved configuration, calling
     * ilModernAuthTransport::send() directly (not via setDefaultTransport()).
     * Recipient is always the logged-in admin's own address. Never logs the
     * client secret or OAuth2 token. A POST with the session token, sent by
     * the "send test message" button of the configuration form; a GET or a
     * request without a valid token is refused before anything is sent.
     *
     * @return void
     */
    public function testSend(): void
    {
        global $DIC;

        if (!$this->isWriteRequestAllowed()) {
            $this->refuseWriteRequest();
            return;
        }

        if (!$DIC->settings()->get("mail_allow_external", "0")) {
            $this->tpl->setOnScreenMessage("failure", $this->plugin->txt("test_send_external_off"), false);
            $this->showConfigure("");
            return;
        }

        $recipient = $this->loadRecipient();
        if ($recipient === "") {
            $this->tpl->setOnScreenMessage("failure", $this->plugin->txt("test_send_no_recipient"), true);
            $this->ctrl->redirect($this, self::CMD_CONFIGURE);
        }

        $providers = new ilModernAuthProviderFactory($this->settings);

        try {
            $provider = $providers->getConfiguredProvider();
        } catch (ilModernAuthProviderException $e) {
            $this->tpl->setOnScreenMessage("failure", self::escape($e->getMessage()), true);
            $this->ctrl->redirect($this, self::CMD_CONFIGURE);
        }

        if ($provider === null) {
            $this->tpl->setOnScreenMessage("failure", $this->plugin->txt("test_send_not_configured"), true);
            $this->ctrl->redirect($this, self::CMD_CONFIGURE);
        }

        /*
         * Validate the token before sending: getOauth64() throws with
         * the provider's own specific reason, while a failure surfacing
         * later through PHPMailer's own connect step only reports its
         * generic message, the exact defect this command exists to
         * avoid. onBeforeSend() below asks the factory for a fresh
         * provider and fetches a second token; on this manual,
         * low-frequency action the extra round trip is accepted.
         */
        try {
            $provider->getOAuthTokenProvider()->getOauth64();
        } catch (\PHPMailer\PHPMailer\Exception $e) {
            $this->tpl->setOnScreenMessage(
                "failure",
                sprintf($this->plugin->txt("test_send_failure_with_reason"), self::escape($e->getMessage())),
                true
            );
            $this->ctrl->redirect($this, self::CMD_CONFIGURE);
        }

        $transport = new ilModernAuthTransport($DIC->settings(), $DIC->event(), $providers);

        $mail = new ilMimeMail();
        $mail->From($DIC->mail()->mime()->senderFactory()->system());
        $mail->To($recipient);
        $mail->Subject($this->plugin->txt("test_send_subject"));
        $mail->Body($this->plugin->txt("test_send_body"));

        $sent = $mail->Send($transport);

        if ($sent) {
            $this->tpl->setOnScreenMessage(
                "success",
                sprintf($this->plugin->txt("test_send_success"), self::escape($recipient)),
                true
            );
            $this->ctrl->redirect($this, self::CMD_CONFIGURE);
        }

        $reason = $transport->getLastErrorInfo();

        if ($reason !== "") {
            ilLoggerFactory::getLogger("mail")->warning("ModernAuth: {reason}", ["reason" => $reason]);
        }

        $this->tpl->setOnScreenMessage(
            "failure",
            $reason !== ""
                ? sprintf($this->plugin->txt("test_send_failure_with_reason"), self::escape($reason))
                : $this->plugin->txt("test_send_failure"),
            true
        );

        $this->ctrl->redirect($this, self::CMD_CONFIGURE);
    }

    /**
     * The address the test message goes to: the logged-in admin's own.
     * A method of its own so a test can stop the command at this point.
     *
     * @return string
     */
    protected function loadRecipient(): string
    {
        global $DIC;

        return trim((string) $DIC->user()->getEmail());
    }

    /**
     * @return void
     */
    public function save(): void
    {
        if (!$this->isWriteRequestAllowed()) {
            $this->refuseWriteRequest();
            return;
        }

        $form = $this->initConfigForm();

        if (!$form->checkInput()) {
            $form->setValuesByPost();
            $this->tpl->setContent($form->getHTML());
            return;
        }

        $params = ilModernAuthWellKnownParams::parse((string) $form->getInput("oidc_wellknown_params"));
        $authorize = ilModernAuthWellKnownParams::parse((string) $form->getInput("oidc_authorize_params"), true);
        $problem = $this->findInputProblem($form, $params["errors"], $authorize["errors"]);
        if ($problem !== null) {
            $item = $form->getItemByPostVar($problem[0]);
            if ($item !== null) {
                $item->setAlert($problem[1]);
            }
            $form->setValuesByPost();
            $this->tpl->setContent($form->getHTML());
            return;
        }

        $this->storeMailSettings($form);
        $this->oidc_settings->setEnabled((bool) $form->getInput("oidc_enabled"));
        $this->oidc_settings->setForceHttps((bool) $form->getInput("oidc_force_https"));
        $this->oidc_settings->setWellKnownParams($params["params"]);
        $this->oidc_settings->setAuthorizeParams($authorize["params"]);
        $this->oidc_settings->setClientIdScope((bool) $form->getInput("oidc_scope_client_id"));
        $this->logSaved(trim((string) $form->getInput("provider")), count($params["params"]), count($authorize["params"]));

        $this->tpl->setOnScreenMessage("success", $this->lng->txt("saved_successfully"), true);
        foreach (array_values(array_unique(array_merge($params["warnings"], $authorize["warnings"]))) as $warning) {
            $this->tpl->setOnScreenMessage("info", $this->plugin->txt($warning), true);
        }
        $this->ctrl->redirect($this, self::CMD_CONFIGURE);
    }

    /**
     * The first submitted value that cannot be saved.
     *
     * @param ilPropertyFormGUI $form
     * @param list<array{key: string, args: list<string>}> $errors
     * @param list<array{key: string, args: list<string>}> $authorize_errors
     * @return array{0: string, 1: string}|null post variable and alert text
     */
    private function findInputProblem(ilPropertyFormGUI $form, array $errors, array $authorize_errors): ?array
    {
        $enabled = (bool) $form->getInput("oidc_enabled");
        $oidc_problem = $enabled && !$this->oidc_settings->isEnabled() ? $this->getOidcEnableProblem() : "";
        if ($oidc_problem !== "") {
            return ["oidc_enabled", $oidc_problem];
        }

        if ($errors !== []) {
            return ["oidc_wellknown_params", implode(" ", array_map(
                fn (array $error): string => vsprintf($this->plugin->txt($error["key"]), $error["args"]),
                $errors
            ))];
        }

        if ($authorize_errors !== []) {
            return ["oidc_authorize_params", implode(" ", array_map(
                fn (array $error): string => vsprintf($this->plugin->txt($error["key"]), $error["args"]),
                $authorize_errors
            ))];
        }

        $needs_secret = trim((string) $form->getInput("provider")) === ilModernAuthProviderFactory::PROVIDER_MICROSOFT
            && trim($this->settings->get("ms_client_secret", "")) === ""
            && !$this->hasNewSecret($form);

        return $needs_secret ? ["ms_client_secret", $this->plugin->txt("err_client_secret_required")] : null;
    }

    /**
     * @param ilPropertyFormGUI $form
     * @return bool whether a new secret was typed, not the placeholder
     */
    private function hasNewSecret(ilPropertyFormGUI $form): bool
    {
        $submitted = (string) $form->getInput("ms_client_secret");

        return $submitted !== self::SECRET_PLACEHOLDER && trim($submitted) !== "";
    }

    /**
     * @param ilPropertyFormGUI $form
     * @return void
     */
    private function storeMailSettings(ilPropertyFormGUI $form): void
    {
        global $DIC;

        $this->settings->set("provider", trim((string) $form->getInput("provider")));
        $this->settings->set("ms_tenant_id", trim((string) $form->getInput("ms_tenant_id")));
        $this->settings->set("ms_client_id", trim((string) $form->getInput("ms_client_id")));
        $this->settings->set("ms_sender_upn", trim((string) $form->getInput("ms_sender_upn")));

        // Only overwrite the stored secret when a new value was typed; the
        // placeholder means "unchanged" and must not trigger re-encryption.
        if ($this->hasNewSecret($form)) {
            $this->settings->set(
                "ms_client_secret",
                ilModernAuthSecretCipher::encrypt(
                    trim((string) $form->getInput("ms_client_secret")),
                    $DIC->filesystem()->storage()
                )
            );
        }
    }

    /**
     * @param string $provider_id
     * @param int $param_count
     * @return void
     */
    private function logSaved(string $provider_id, int $param_count, int $authorize_count): void
    {
        global $DIC;

        $this->logger->info(sprintf(
            "ModernAuth: configuration saved by %s (%d). Mail provider: %s. OIDC interception: %s. "
            . "Discovery parameters: %d. Authorization parameters: %d. Client id as scope: %s. "
            . "Force https for the redirect URI: %s",
            $DIC->user()->getLogin(),
            $DIC->user()->getId(),
            $provider_id === "" ? "none" : $provider_id,
            $this->oidc_settings->isEnabled() ? "on" : "off",
            $param_count,
            $authorize_count,
            $this->oidc_settings->isClientIdScope() ? "on" : "off",
            $this->oidc_settings->isForceHttps() ? "on" : "off"
        ));
    }

    /**
     * Reason why the interception cannot be switched on, empty when it can.
     *
     * @return string
     */
    private function getOidcEnableProblem(): string
    {
        $core = ilOpenIdConnectSettings::getInstance();

        if ($core->getProvider() === "" || $core->getClientId() === "") {
            return $this->plugin->txt("err_oidc_core_not_configured");
        }

        return $core->getActive() ? "" : $this->plugin->txt("err_oidc_core_inactive");
    }

    /**
     * Builds the form structure without saved values; see
     * populateConfigForm() for filling it, and save()'s error path for why
     * building and filling are separate steps.
     *
     * @return ilPropertyFormGUI form object
     */
    public function initConfigForm(): ilPropertyFormGUI
    {
        $form = new ilPropertyFormGUI();
        $form->setTitle($this->plugin->txt("form_title"));
        $form->setFormAction($this->ctrl->getFormAction($this));

        // Radio group, not select: only the selected option's subitems
        // are shown/validated, which is what we need here.
        $provider = new ilRadioGroupInputGUI($this->plugin->txt("field_provider"), "provider");
        $provider->setInfo($this->plugin->txt("field_provider_info"));

        $none = new ilRadioOption($this->plugin->txt("provider_none"), "");
        $provider->addOption($none);

        $microsoft = new ilRadioOption(
            $this->plugin->txt("provider_microsoft"),
            ilModernAuthProviderFactory::PROVIDER_MICROSOFT
        );
        $this->addMicrosoftFields($microsoft);
        $provider->addOption($microsoft);

        $form->addItem($provider);

        $this->addOidcFields($form);

        $form->addCommandButton(self::CMD_SAVE, $this->lng->txt("save"));
        $form->addCommandButton(self::CMD_SELF_CHECK, $this->plugin->txt("cmd_self_check"));
        // Uses the saved settings: offered only once a provider is saved.
        if (trim($this->settings->get("provider", "")) !== "") {
            $form->addCommandButton(self::CMD_TEST_SEND, $this->plugin->txt("cmd_test_send"));
        }

        return $form;
    }

    /**
     * Adds the switch of the OpenID Connect login interception, with an
     * alert when the client bundled with ILIAS no longer fits the plugin.
     *
     * @param ilPropertyFormGUI $form
     * @return void
     */
    private function addOidcFields(ilPropertyFormGUI $form): void
    {
        $section = new ilFormSectionHeaderGUI();
        $section->setTitle($this->plugin->txt("section_oidc"));
        $form->addItem($section);

        $enabled = new ilCheckboxInputGUI($this->plugin->txt("field_oidc_enabled"), "oidc_enabled");
        $enabled->setInfo($this->plugin->txt("field_oidc_enabled_info"));

        $problems = ilModernAuthJumbojettContract::getProblems();
        if ($problems !== []) {
            $enabled->setAlert(sprintf(
                $this->plugin->txt("err_oidc_client_incompatible"),
                self::escape(implode("; ", $problems))
            ));
        }

        $form->addItem($enabled);

        $force_https = new ilCheckboxInputGUI($this->plugin->txt("field_oidc_force_https"), "oidc_force_https");
        $force_https->setInfo($this->plugin->txt("field_oidc_force_https_info"));
        $form->addItem($force_https);

        $wellknown = new ilTextAreaInputGUI(
            $this->plugin->txt("field_oidc_wellknown_params"),
            "oidc_wellknown_params"
        );
        $wellknown->setInfo($this->plugin->txt("field_oidc_wellknown_params_info"));
        $wellknown->setRows(4);
        $wellknown->setUseRte(false);
        $form->addItem($wellknown);

        $authorize = new ilTextAreaInputGUI(
            $this->plugin->txt("field_oidc_authorize_params"),
            "oidc_authorize_params"
        );
        $authorize->setInfo($this->plugin->txt("field_oidc_authorize_params_info"));
        $authorize->setRows(4);
        $authorize->setUseRte(false);
        $form->addItem($authorize);

        $client_scope = new ilCheckboxInputGUI(
            $this->plugin->txt("field_oidc_scope_client_id"),
            "oidc_scope_client_id"
        );
        $client_scope->setInfo($this->plugin->txt("field_oidc_scope_client_id_info"));
        $form->addItem($client_scope);
    }

    /**
     * Adds the four Microsoft-specific fields, required per
     * ilModernAuthProviderFactory::buildMicrosoftProvider().
     *
     * @param ilRadioOption $microsoft
     * @return void
     */
    private function addMicrosoftFields(ilRadioOption $microsoft): void
    {
        $tenant_id = new ilTextInputGUI($this->plugin->txt("field_tenant_id"), "ms_tenant_id");
        $tenant_id->setInfo($this->plugin->txt("field_tenant_id_info"));
        $tenant_id->setRequired(true);
        $tenant_id->setMaxLength(128);
        $microsoft->addSubItem($tenant_id);

        $client_id = new ilTextInputGUI($this->plugin->txt("field_client_id"), "ms_client_id");
        $client_id->setRequired(true);
        $client_id->setMaxLength(128);
        $microsoft->addSubItem($client_id);

        // Write-only: the real secret is never redisplayed
        // (SECRET_PLACEHOLDER). Required is enforced in save().
        $client_secret = new ilPasswordInputGUI($this->plugin->txt("field_client_secret"), "ms_client_secret");
        $client_secret->setInfo($this->plugin->txt("field_client_secret_info"));
        $client_secret->setRetype(false);
        $client_secret->setSkipSyntaxCheck(true);
        $client_secret->setUseStripSlashes(false);
        $client_secret->setDisableHtmlAutoComplete(true);
        $microsoft->addSubItem($client_secret);

        $sender_upn = new ilEMailInputGUI($this->plugin->txt("field_sender_upn"), "ms_sender_upn");
        $sender_upn->setInfo($this->plugin->txt("field_sender_upn_info"));
        $sender_upn->setRequired(true);
        $microsoft->addSubItem($sender_upn);
    }

    /**
     * Fills the form with the saved configuration. The secret is never
     * read back in the clear: SECRET_PLACEHOLDER stands for "a secret is
     * stored", same convention core uses for mail_smtp_password.
     *
     * @param ilPropertyFormGUI $form
     * @return void
     */
    private function populateConfigForm(ilPropertyFormGUI $form): void
    {
        $form->setValuesByArray([
            "provider" => $this->settings->get("provider", ""),
            "ms_tenant_id" => $this->settings->get("ms_tenant_id", ""),
            "ms_client_id" => $this->settings->get("ms_client_id", ""),
            "ms_client_secret" => $this->settings->get("ms_client_secret", "") !== ""
                ? self::SECRET_PLACEHOLDER
                : "",
            "ms_sender_upn" => $this->settings->get("ms_sender_upn", ""),
            "oidc_enabled" => $this->oidc_settings->isEnabled(),
            "oidc_force_https" => $this->oidc_settings->isForceHttps(),
            "oidc_wellknown_params" => ilModernAuthWellKnownParams::toText($this->oidc_settings->getWellKnownParams()),
            "oidc_authorize_params" => ilModernAuthWellKnownParams::toText($this->oidc_settings->getAuthorizeParams()),
            "oidc_scope_client_id" => $this->oidc_settings->isClientIdScope(),
        ]);
    }
}
