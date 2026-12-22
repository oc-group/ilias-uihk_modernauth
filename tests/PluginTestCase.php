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

namespace ModernAuth\Tests;

use ILIAS\DI\Container;
use Monolog\Handler\TestHandler;
use Monolog\Logger;
use PHPUnit\Framework\TestCase;

/**
 * Replaces the ILIAS container with an empty one for the duration of a
 * test, together with the process-wide state the plugin classes reach
 * through static calls: the plugin singleton, the logger factory, the
 * session, the proxy and the OpenID Connect settings. Everything is
 * restored afterwards.
 */
abstract class PluginTestCase extends TestCase
{
    /** @var string */
    protected const PLUGIN_DIRECTORY = "Customizing/global/plugins/Services/UIComponent/UserInterfaceHook/ModernAuth";

    /** @var Container */
    protected Container $dic;

    /** @var TestHandler collects everything logged through the root and the auth logger */
    protected TestHandler $log;

    /** @var mixed */
    private mixed $dic_backup = null;

    /** @var mixed */
    private mixed $session_backup = null;

    /** @var array<string, mixed> */
    private array $static_backup = [];

    /**
     * @return void
     */
    protected function setUp(): void
    {
        global $DIC;

        if (!defined("ILIAS_HTTP_PATH")) {
            define("ILIAS_HTTP_PATH", "https://ilias.example.org");
        }

        $this->dic_backup = $DIC ?? null;
        $this->dic = new Container();
        $DIC = $this->dic;

        $this->session_backup = $_SESSION ?? null;
        $_SESSION = [];

        $this->swapStatic(\ilLoggerFactory::class, "instance", null);
        $this->swapStatic(\ilModernAuthPlugin::class, "instance", null);
        $this->swapStatic(\ilProxySettings::class, "_instance", null);
        $this->swapStatic(\ilOpenIdConnectSettings::class, "instance", null);
        $this->swapStatic(\ilModernAuthUIHookGUI::class, "banner_added", false);

        $this->installLogger();
        $this->setService("lng", $this->makeLanguage());
        $this->setService("ilSetting", $this->makeSettings([]));
    }

    /**
     * @return void
     */
    protected function tearDown(): void
    {
        global $DIC;

        foreach ($this->static_backup as $key => $value) {
            [$class, $property] = explode("::", $key);
            (new \ReflectionProperty($class, $property))->setValue(null, $value);
        }
        $this->static_backup = [];

        $DIC = $this->dic_backup;
        $_SESSION = $this->session_backup;
    }

    /**
     * Registers a ready-made object as a container service. Wrapped in a
     * closure because the container would call an invokable object.
     *
     * @param string $name
     * @param mixed $service
     * @return void
     */
    protected function setService(string $name, mixed $service): void
    {
        unset($this->dic[$name]);
        $this->dic[$name] = static fn (Container $c): mixed => $service;
    }

    /**
     * A settings store backed by an array, as ilSetting is by the
     * database, without touching the database.
     *
     * @param array<string, string> $values
     * @return \ilSetting
     */
    protected function makeSettings(array $values): \ilSetting
    {
        return new class ($values) extends \ilSetting {
            /** @var array<string, string> */
            private array $store;

            /**
             * @param array<string, string> $values
             */
            public function __construct(array $values)
            {
                $this->store = $values;
            }

            /** Returns the stored value or the default, as ilSetting does. */
            public function get(string $a_keyword, ?string $a_default_value = null): ?string
            {
                return $this->store[$a_keyword] ?? $a_default_value;
            }

            /** Stores the value in memory only. */
            public function set(string $a_key, string $a_val): void
            {
                $this->store[$a_key] = $a_val;
            }
        };
    }

    /**
     * A language object whose txt() returns "txt:<key>".
     *
     * @return \ilLanguage
     */
    protected function makeLanguage(): \ilLanguage
    {
        $lng = $this->createStub(\ilLanguage::class);
        $lng->method("txt")->willReturnCallback(static fn (string $key): string => "txt:" . $key);

        return $lng;
    }

    /**
     * Installs a plugin object as the singleton that
     * ilModernAuthPlugin::getInstance() returns.
     *
     * @param array<string, string> $settings plugin settings by key
     * @param bool $active
     * @param string $directory what getRelativeDirectory() returns
     * @return \ilModernAuthPlugin
     */
    protected function installPlugin(
        array $settings = [],
        bool $active = true,
        string $directory = self::PLUGIN_DIRECTORY
    ): \ilModernAuthPlugin {
        $plugin = $this->createStub(\ilModernAuthPlugin::class);
        $plugin->method("getSettings")->willReturn($this->makeSettings($settings));
        $plugin->method("isActive")->willReturn($active);
        $plugin->method("getRelativeDirectory")->willReturn($directory);
        $plugin->method("txt")->willReturnCallback(static fn (string $key): string => "txt:" . $key . " %s");
        $this->setPluginInstance($plugin);

        return $plugin;
    }

    /**
     * @param \ilModernAuthPlugin $plugin
     * @return void
     */
    protected function setPluginInstance(\ilModernAuthPlugin $plugin): void
    {
        (new \ReflectionProperty(\ilModernAuthPlugin::class, "instance"))->setValue(null, $plugin);
    }

    /**
     * Installs a settings object as the singleton that
     * ilOpenIdConnectSettings::getInstance() returns.
     *
     * @param \ilOpenIdConnectSettings $settings
     * @return void
     */
    protected function setOidcSettingsInstance(\ilOpenIdConnectSettings $settings): void
    {
        (new \ReflectionProperty(\ilOpenIdConnectSettings::class, "instance"))->setValue(null, $settings);
    }

    /**
     * An authentication status in the initial state; the real class keeps
     * its state, which is what the code under test reads back.
     *
     * @return \ilAuthStatus
     */
    protected function makeStatus(): \ilAuthStatus
    {
        $status = $this->getMockBuilder(\ilAuthStatus::class)
            ->disableOriginalConstructor()
            ->onlyMethods([])
            ->getMock();
        (new \ReflectionProperty(\ilAuthStatus::class, "lng"))->setValue($status, $this->makeLanguage());

        return $status;
    }

    /**
     * Makes every logger the plugin classes reach record into $this->log.
     *
     * @return void
     */
    private function installLogger(): void
    {
        $this->log = new TestHandler();
        $logger = new \ilComponentLogger(new Logger("test", [$this->log]));

        $settings = $this->createStub(\ilLoggingSettings::class);
        $factory = \ilLoggerFactory::newInstance($settings);
        (new \ReflectionProperty(\ilLoggerFactory::class, "loggers"))
            ->setValue($factory, ["root" => $logger, "auth" => $logger]);

        $this->setService("ilLoggerFactory", $factory);
    }

    /**
     * Sets a static property for the test and remembers the old value.
     *
     * @param class-string $class
     * @param string $property
     * @param mixed $value
     * @return void
     */
    private function swapStatic(string $class, string $property, mixed $value): void
    {
        $reflection = new \ReflectionProperty($class, $property);
        $this->static_backup[$class . "::" . $property] ??= $reflection->getValue();
        $reflection->setValue(null, $value);
    }
}
