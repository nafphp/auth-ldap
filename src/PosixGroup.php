<?php

declare(strict_types=1);

namespace Naf\Auth\Ldap;

use InvalidArgumentException;

/** An explicit POSIX group membership, independent of the account's primary gidNumber. */
final readonly class PosixGroup
{
    public function __construct(
        public string $baseDn,
        private string $name,
        private string $memberAttribute = 'memberUid',
    ) {
        if (trim($baseDn) === '' || trim($name) === '' || str_contains($baseDn . $name, "\0")) {
            throw new InvalidArgumentException('Provide both a group search base and a group name.');
        }

        if (!preg_match('/^[a-zA-Z][a-zA-Z0-9-]*$/D', $memberAttribute)) {
            throw new InvalidArgumentException('Invalid LDAP membership attribute.');
        }
    }

    public function filterForUid(string $uid): string
    {
        $group  = ldap_escape($this->name, '', LDAP_ESCAPE_FILTER);
        $member = ldap_escape($uid, '', LDAP_ESCAPE_FILTER);

        return "(&(objectClass=posixGroup)(cn=$group)($this->memberAttribute=$member))";
    }
}
