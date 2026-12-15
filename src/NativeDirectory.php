<?php

declare(strict_types=1);

namespace Naf\Auth\Ldap;

use InvalidArgumentException;
use LDAP\Connection;
use RuntimeException;
use SensitiveParameter;
use Throwable;

final class NativeDirectory implements DirectoryInterface
{
    public function __construct(
        private string $url,
        private string $baseDn,
        private string $bindDn,
        #[SensitiveParameter]
        private string $bindPassword,
        private string $caFile,
        private string $usernameAttribute = 'uid',
        private string $subjectAttribute = 'entryUUID',
        private string $allowedFilter = '(objectClass=inetOrgPerson)',
        private int $timeout = 5,
        private ?PosixGroup $requiredGroup = null,
    ) {
        $urlParts = parse_url($url);
        if (
            !$urlParts
            || !in_array($urlParts['scheme'] ?? '', ['ldap', 'ldaps'], true)
            || empty($urlParts['host'])
            || isset($urlParts['user'])
            || isset($urlParts['pass'])
            || isset($urlParts['query'])
            || isset($urlParts['fragment'])
            || !in_array($urlParts['path'] ?? '', ['', '/'], true)
        ) {
            throw new InvalidArgumentException('Use one explicit ldap:// or ldaps:// server URL.');
        }

        if ($baseDn === '') {
            throw new InvalidArgumentException('LDAP requires a search base.');
        }

        if (($bindDn === '') !== ($bindPassword === '')) {
            throw new InvalidArgumentException(
                'Set both LDAP search credentials or leave both empty for anonymous search.',
            );
        }

        if (!is_file($caFile) || !is_readable($caFile)) {
            throw new InvalidArgumentException('A readable trusted LDAP CA file is required.');
        }

        foreach ([$usernameAttribute, $subjectAttribute] as $attribute) {
            if (!preg_match('/^[a-zA-Z][a-zA-Z0-9-]*$/D', $attribute)) {
                throw new InvalidArgumentException('Invalid LDAP attribute.');
            }
        }

        if ($timeout < 1 || $timeout > 30) {
            throw new InvalidArgumentException('LDAP timeout must be 1–30 seconds.');
        }

        if (!str_starts_with($allowedFilter, '(') || !str_ends_with($allowedFilter, ')')) {
            throw new InvalidArgumentException('Configure an explicit allowed-account filter.');
        }
    }

    public function authenticate(string $username, #[SensitiveParameter] string $password): ?string
    {
        if (
            $username === ''
            || $password === ''
            || strlen($username) > 254
            || strlen($password) > 1024
        ) {
            return null;
        }

        $connection = $this->connect();

        try {
            $entry  = $this->search($connection, $this->usernameAttribute, $username);
            $userDn = $entry['dn'] ?? null;
            if (!is_string($userDn) || $userDn === '') {
                return null;
            }

            if (!@ldap_bind($connection, $userDn, $password)) {
                return null;
            }

            $subject = $entry[strtolower($this->subjectAttribute)][0] ?? null;

            return is_string($subject) && $subject !== '' ? $subject : null;
        } finally {
            ldap_unbind($connection);
        }
    }

    public function hasSubject(string $subject): bool
    {
        if ($subject === '' || strlen($subject) > 190) {
            return false;
        }

        $connection = $this->connect();

        try {
            return $this->search($connection, $this->subjectAttribute, $subject) !== null;
        } finally {
            ldap_unbind($connection);
        }
    }

    private function connect(): Connection
    {
        // PHP/OpenLDAP initializes TLS context globally. Never weaken certificate verification.
        $tlsOptions = [
            LDAP_OPT_X_TLS_REQUIRE_CERT => LDAP_OPT_X_TLS_DEMAND,
            LDAP_OPT_X_TLS_CACERTFILE   => $this->caFile,
        ];

        foreach ($tlsOptions as $option => $value) {
            if (!ldap_set_option(null, $option, $value)) {
                throw new RuntimeException('Cannot configure LDAP TLS.');
            }
        }

        $connection = ldap_connect($this->url);
        if (!$connection) {
            throw new RuntimeException('Cannot initialize LDAP.');
        }

        try {
            $connectionOptions = [
                LDAP_OPT_PROTOCOL_VERSION => 3,
                LDAP_OPT_REFERRALS        => 0,
                LDAP_OPT_NETWORK_TIMEOUT  => $this->timeout,
                LDAP_OPT_TIMELIMIT        => $this->timeout,
            ];

            foreach ($connectionOptions as $option => $value) {
                if (!ldap_set_option($connection, $option, $value)) {
                    throw new RuntimeException('Cannot configure LDAP connection.');
                }
            }

            if (str_starts_with($this->url, 'ldap://') && !@ldap_start_tls($connection)) {
                throw new RuntimeException('LDAP TLS negotiation failed.');
            }

            if (!@ldap_bind($connection, $this->bindDn, $this->bindPassword)) {
                throw new RuntimeException('LDAP search bind failed.');
            }

            return $connection;
        } catch (Throwable $exception) {
            ldap_unbind($connection);

            throw $exception;
        }
    }

    private function search(Connection $connection, string $attribute, string $value): ?array
    {
        $escapedValue = ldap_escape($value, '', LDAP_ESCAPE_FILTER);
        $filter       = '(&' . $this->allowedFilter . '(' . $attribute . '=' . $escapedValue . '))';

        $attributes = [$this->subjectAttribute];
        if ($this->requiredGroup !== null && strtolower($this->subjectAttribute) !== 'uid') {
            $attributes[] = 'uid';
        }

        $entry = $this->findOne($connection, $this->baseDn, $filter, $attributes);
        if ($entry === null || $this->requiredGroup === null) {
            return $entry;
        }

        // Resolve membership as the search account, before binding as the user.
        // Login aliases and immutable session subjects need the same canonical uid.
        $uid = $entry['uid'][0] ?? null;
        if (($entry['uid']['count'] ?? 0) !== 1 || !is_string($uid) || $uid === '') {
            return null;
        }

        $group = $this->findOne(
            $connection,
            $this->requiredGroup->baseDn,
            $this->requiredGroup->filterForUid($uid),
            ['1.1'], // Only test existence. Never fetch the membership list.
        );

        return $group === null ? null : $entry;
    }

    /** @param list<string> $attributes */
    private function findOne(Connection $connection, string $baseDn, string $filter, array $attributes): ?array
    {
        $result = @ldap_search(
            $connection,
            $baseDn,
            $filter,
            $attributes,
            0,
            2,
            $this->timeout,
        );
        if (!$result) {
            throw new RuntimeException('LDAP search failed.');
        }

        try {
            // Size or time limits can return a partial result with just one entry.
            if (!ldap_parse_result($connection, $result, $code) || $code !== 0) {
                throw new RuntimeException('LDAP search incomplete.');
            }

            $entries = ldap_get_entries($connection, $result);
            if (!is_array($entries) || ($entries['count'] ?? 0) !== 1) {
                return null;
            }

            return $entries[0];
        } finally {
            ldap_free_result($result);
        }
    }
}
