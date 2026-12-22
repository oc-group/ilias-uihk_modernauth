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

/**
 * The members of the OpenID Connect client bundled with ILIAS that
 * ilModernAuthEcdsaOidcClient overrides or calls. A signature that
 * differs from these makes PHP stop with a fatal error as soon as the
 * subclass is loaded, so the check runs before that class is touched.
 *
 * A contract with overridden set is a method the plugin redefines: it
 * must stay non-final and keep exactly this parameter list.
 *
 * @psalm-type Contract = array{
 *     visibility: string, types: list<string>, required: int,
 *     exact: bool, return: string|null, overridden: bool
 * }
 */
class ilModernAuthJumbojettContract
{
    /** @var string */
    public const CLIENT_CLASS = "Jumbojett\\OpenIDConnectClient";

    /** @var array<string, Contract> */
    private const METHODS = [
        "verifyJWTSignature" => [
            "visibility" => "public", "types" => ["string"], "required" => 1,
            "exact" => true, "return" => "bool", "overridden" => true,
        ],
        "getProviderConfigValue" => [
            "visibility" => "protected", "types" => ["string"], "required" => 1,
            "exact" => false, "return" => null, "overridden" => false,
        ],
        "fetchURL" => [
            "visibility" => "protected", "types" => ["string"], "required" => 1,
            "exact" => false, "return" => null, "overridden" => false,
        ],
        "getLeeway" => [
            "visibility" => "public", "types" => [], "required" => 0,
            "exact" => true, "return" => "int", "overridden" => false,
        ],
    ];

    /** @var string[]|null */
    private static ?array $problems = null;

    /**
     * Result for the client bundled with ILIAS, computed once per request.
     *
     * @return string[] empty when compatible
     */
    public static function getProblems(): array
    {
        if (self::$problems === null) {
            self::$problems = self::check(self::CLIENT_CLASS);
        }

        return self::$problems;
    }

    /**
     * @param string $class
     * @return string[] one entry per incompatibility, empty when compatible
     */
    public static function check(string $class): array
    {
        if (!class_exists($class)) {
            return [$class . " not found"];
        }

        $reflection = new \ReflectionClass($class);
        $problems = [];

        if ($reflection->isFinal()) {
            $problems[] = $class . " is final";
        }

        foreach (self::METHODS as $name => $contract) {
            $problem = self::checkMethod($reflection, $name, $contract);
            if ($problem !== null) {
                $problems[] = $problem;
            }
        }

        return $problems;
    }

    /**
     * @param \ReflectionClass<object> $reflection
     * @param string $name
     * @param Contract $contract
     * @return string|null
     */
    private static function checkMethod(\ReflectionClass $reflection, string $name, array $contract): ?string
    {
        if (!$reflection->hasMethod($name)) {
            return $name . "() not found";
        }

        $method = $reflection->getMethod($name);

        $problem = self::checkModifiers($method, $contract);
        $problem ??= self::checkParameters($method, $contract);
        $problem ??= self::checkReturnType($method, $contract);

        return $problem;
    }

    /**
     * @param \ReflectionMethod $method
     * @param Contract $contract
     * @return string|null
     */
    private static function checkModifiers(\ReflectionMethod $method, array $contract): ?string
    {
        $label = $method->getName() . "()";
        $visibility = $method->isPublic() ? "public" : ($method->isProtected() ? "protected" : "private");

        if ($visibility !== $contract["visibility"]) {
            return $label . " is " . $visibility . ", expected " . $contract["visibility"];
        }
        if ($method->isStatic() || $method->isAbstract()) {
            return $label . " is static or abstract";
        }

        return $contract["overridden"] && $method->isFinal() ? $label . " is final" : null;
    }

    /**
     * @param \ReflectionMethod $method
     * @param Contract $contract
     * @return string|null
     */
    private static function checkParameters(\ReflectionMethod $method, array $contract): ?string
    {
        $label = $method->getName() . "()";
        $count = $method->getNumberOfParameters();
        $required = $method->getNumberOfRequiredParameters();
        $expected = count($contract["types"]);
        $count_mismatch = $contract["exact"] ? $count !== $expected : $count < $expected;

        if ($count_mismatch || $required > $contract["required"]) {
            return $label . " has " . $count . " parameters (" . $required . " required), expected "
                . $expected . " (" . $contract["required"] . " required)";
        }

        foreach ($contract["types"] as $position => $expected_type) {
            $found = ltrim((string) $method->getParameters()[$position]->getType(), "?");
            if ($found !== $expected_type) {
                return $label . " parameter " . ($position + 1) . " is of type "
                    . ($found === "" ? "none" : $found) . ", expected " . $expected_type;
            }
        }

        return null;
    }

    /**
     * @param \ReflectionMethod $method
     * @param Contract $contract
     * @return string|null
     */
    private static function checkReturnType(\ReflectionMethod $method, array $contract): ?string
    {
        if ($contract["return"] === null) {
            return null;
        }

        $found = (string) $method->getReturnType();

        return $found === $contract["return"]
            ? null
            : $method->getName() . "() returns " . ($found === "" ? "no declared type" : $found)
                . ", expected " . $contract["return"];
    }
}
