<?php

declare(strict_types=1);

/*
 * Bootstrap for plugin-ci: the ILIAS root is 9 levels above tests/
 * (tests/ -> ModernAuth/ -> UserInterfaceHook/ -> UIComponent/
 * -> Services/ -> plugins/ -> global/ -> Customizing/ -> public/ -> root).
 */
chdir(dirname(__DIR__, 9));
require_once "vendor/composer/vendor/autoload.php";
