<?php

declare(strict_types=1);

namespace Naf\Auth\Ldap;

use LDAP\Connection;

// Replace directory I/O and process-wide TLS settings in isolated tests.
final class LdapFixture
{
    public const USER_DN = 'uid=alice,dc=example,dc=test';

    public static array $searches      = [];
    public static array $uids          = ['alice'];
    public static int $groupMatches    = 1;
    public static int $groupCode       = 0;
    public static bool $searchingGroup = false;
    public static int $freed           = 0;
    public static array $binds         = [];
    public static string $entryDn      = self::USER_DN;
}

function ldap_set_option(?Connection $connection, int $option, int|string $value): bool
{
    return $connection === null || \ldap_set_option($connection, $option, $value);
}

function ldap_bind(Connection $connection, string $dn = '', string $password = ''): bool
{
    LdapFixture::$binds[] = [$dn, $password];

    return ($dn === '' && $password === '')
        || ($dn === 'cn=service' && $password === 'fixture')
        || ($dn === LdapFixture::USER_DN && $password === 'account-password');
}

function ldap_search(Connection $connection, string $baseDn, string $filter, array $attributes): bool
{
    LdapFixture::$searches[]     = [$baseDn, $filter, $attributes];
    LdapFixture::$searchingGroup = $attributes === ['1.1'];

    return true;
}

function ldap_parse_result(Connection $connection, bool $result, ?int &$code): bool
{
    $code = LdapFixture::$searchingGroup ? LdapFixture::$groupCode : 0;

    return true;
}

function ldap_get_entries(Connection $connection, bool $result): array
{
    if (LdapFixture::$searchingGroup) {
        return ['count' => LdapFixture::$groupMatches, ['dn' => 'cn=team,ou=groups,dc=test']];
    }

    $entry = ['dn' => LdapFixture::$entryDn, 'entryuuid' => ['immutable-uuid']];
    if (LdapFixture::$uids !== []) {
        $entry['uid'] = ['count' => count(LdapFixture::$uids)] + LdapFixture::$uids;
    }

    return ['count' => 1, $entry];
}

function ldap_free_result(bool $result): void
{
    ++LdapFixture::$freed;
}
