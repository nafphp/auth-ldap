<?php

declare(strict_types=1);

namespace Naf\Auth\Ldap;

use LDAP\Connection;

// Replace directory I/O and process-wide TLS settings in isolated tests.
final class LdapFixture
{
    public const USER_DN = 'uid=alice,dc=example,dc=test';

    public static array $binds    = [];
    public static string $entryDn = self::USER_DN;
}

function ldap_set_option(?Connection $connection, int $option, int|string $value): bool
{
    return $connection === null || \ldap_set_option($connection, $option, $value);
}

function ldap_bind(Connection $connection, string $dn = '', string $password = ''): bool
{
    LdapFixture::$binds[] = [$dn, $password];

    return ($dn === '' && $password === '')
        || ($dn === LdapFixture::USER_DN && $password === 'account-password');
}

function ldap_search(Connection $connection, string $baseDn, string $filter, array $attributes): bool
{
    return true;
}

function ldap_get_entries(Connection $connection, bool $result): array
{
    return [
        'count' => 1,
        ['dn' => LdapFixture::$entryDn, 'entryuuid' => ['immutable-uuid']],
    ];
}

function ldap_free_result(bool $result): void
{
}
